//! Configuration loading and validation.
//!
//! TOML and the environment both deserialize into the raw form (`RawConfig`/`RawReflector`),
//! which is then validated into [`Config`].
//!
//! Reflectors nest under `[reflectors.<name>]` rather than top-level tables to keep
//! the deserializer off `#[serde(flatten)]`, which would discard the line/column of
//! every value error.

mod conflict;
mod env;
mod error;
mod raw;
mod value;

pub(crate) use self::error::ConfigError;
pub(crate) use self::value::{
    AddressFamily, GroupList, LogLevel, LogTarget, PeerList, PortList, Principal, ReflectorName,
    RunAs,
};

use std::net::IpAddr;
use std::num::NonZeroU16;
use std::path::Path;
use std::str::FromStr;
use std::time::Duration;

use serde::Deserialize;

use self::conflict::check_conflicts;
use self::raw::{RawConfig, RawReflector};
use crate::interface::InterfaceName;
use crate::net::mac::MacSet;
use crate::net::mdns::services::ServiceList;
use crate::unique_list::{ListRule, UniqueList};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Wol {
    pub(crate) ports: PortList,
}

const WOL_DEFAULT_PORTS: [NonZeroU16; 2] =
    [NonZeroU16::new(7).unwrap(), NonZeroU16::new(9).unwrap()];

impl Wol {
    fn default_ports() -> PortList {
        PortList::try_from(WOL_DEFAULT_PORTS.to_vec()).expect("two distinct ports")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UdpRelay {
    pub(crate) ports: PortList,
    /// Multicast groups to join and relay on those ports.
    pub(crate) groups: Option<GroupList>,
    pub(crate) broadcast: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Mdns {
    /// The DNS-SD service types to reflect; `None` reflects every one.
    pub(crate) services: Option<ServiceList>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Ssdp {
    pub(crate) dial: bool,
    /// Relay advertisements and search replies from the device's own address, not the egress's.
    pub(crate) keep_source: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Wsd {
    pub(crate) proxy: bool,
}

/// One reflector: bridges `source_if` → `target_if` for the enabled protocols.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Reflector {
    pub(crate) name: ReflectorName,
    pub(crate) source_if: InterfaceName,
    /// Never equal to `source_if`.
    pub(crate) target_if: InterfaceName,
    /// The hosts behind `source_if` / `target_if` when that interface has no broadcast domain:
    /// a group or broadcast re-emitted there goes to each of them as unicast instead.
    pub(crate) source_peers: Option<PeerList>,
    pub(crate) target_peers: Option<PeerList>,
    /// Device allow-filter; `None` matches any device.
    pub(crate) macs: Option<MacSet>,
    pub(crate) address_family: AddressFamily,
    pub(crate) wol: Option<Wol>,
    pub(crate) mdns: Option<Mdns>,
    pub(crate) ssdp: Option<Ssdp>,
    pub(crate) wsd: Option<Wsd>,
    pub(crate) bidirectional: bool,
    pub(crate) udp: Option<UdpRelay>,
}

impl Reflector {
    /// The second leg of a bidirectional entry.
    pub(crate) fn reversed(&self) -> Reflector {
        Reflector {
            source_if: self.target_if.clone(),
            target_if: self.source_if.clone(),
            source_peers: self.target_peers.clone(),
            target_peers: self.source_peers.clone(),
            ..self.clone()
        }
    }
}

fn peer_of_unused_family(raw: &RawReflector) -> Option<IpAddr> {
    [&raw.source_peers, &raw.target_peers]
        .into_iter()
        .flat_map(|peers| peers.as_deref().unwrap_or(&[]))
        .find(|peer| !raw.address_family.uses(**peer))
        .copied()
}

fn check_peers(raw: &RawReflector, name: &ReflectorName) -> Result<(), ConfigError> {
    if let Some(peer) = peer_of_unused_family(raw) {
        return Err(ConfigError::PeerFamily {
            name: name.clone(),
            peer,
        });
    }
    Ok(())
}

/// `dial` and `wsd_proxy` need their discovery protocol, and IPv4: the proxy is IPv4-only.
fn check_proxies(raw: &RawReflector, name: &ReflectorName) -> Result<(), ConfigError> {
    let name = name.clone();
    if raw.dial && !raw.ssdp {
        return Err(ConfigError::DialWithoutSsdp { name });
    }
    if raw.dial && !raw.address_family.uses_ipv4() {
        return Err(ConfigError::DialRequiresIpv4 { name });
    }
    if raw.wsd_proxy && !raw.wsd {
        return Err(ConfigError::WsdProxyWithoutWsd { name });
    }
    if raw.wsd_proxy && !raw.address_family.uses_ipv4() {
        return Err(ConfigError::WsdProxyRequiresIpv4 { name });
    }
    Ok(())
}

impl TryFrom<(String, RawReflector)> for Reflector {
    type Error = ConfigError;

    fn try_from((key, mut raw): (String, RawReflector)) -> Result<Self, ConfigError> {
        let name = match raw.name.take() {
            Some(name) => name,
            None => ReflectorName::from_str(&key)
                .map_err(|_| ConfigError::EmptyReflectorName { key: key.clone() })?,
        };
        check_peers(&raw, &name)?;
        check_proxies(&raw, &name)?;

        let source_if = raw.source_if;
        let target_if = raw.target_if;
        if source_if == target_if {
            return Err(ConfigError::SameInterface {
                name,
                value: source_if,
            });
        }

        // The relay's own checks come first: an entry that sets only udp_groups is a relay
        // missing its ports, not an entry with no protocol.
        let udp = match (raw.udp_ports, raw.udp_groups, raw.udp_broadcast) {
            (None, None, false) => None,
            (None, _, _) => return Err(ConfigError::UdpRelayWithoutPorts { name }),
            (Some(_), None, false) => return Err(ConfigError::UdpRelayNoDestination { name }),
            (Some(ports), groups, broadcast) => {
                if broadcast && !raw.address_family.uses_ipv4() {
                    return Err(ConfigError::UdpBroadcastFamily { name });
                }
                let foreign = groups
                    .as_deref()
                    .unwrap_or(&[])
                    .iter()
                    .find(|group| !raw.address_family.uses(**group));
                if let Some(group) = foreign {
                    return Err(ConfigError::UdpGroupFamily {
                        name,
                        group: *group,
                    });
                }
                Some(UdpRelay {
                    ports,
                    groups,
                    broadcast,
                })
            }
        };
        if !raw.wol && !raw.mdns && !raw.ssdp && !raw.wsd && udp.is_none() {
            return Err(ConfigError::NoProtocol { name });
        }
        if raw.wol_ports.is_some() && !raw.wol {
            return Err(ConfigError::WolPortsWithoutWol { name });
        }
        if raw.mdns_services.is_some() && !raw.mdns {
            return Err(ConfigError::MdnsServicesWithoutMdns { name });
        }
        if raw.ssdp_keep_source && !raw.ssdp {
            return Err(ConfigError::SsdpKeepSourceWithoutSsdp { name });
        }
        if raw.macs.is_some() && !raw.wol && !raw.mdns && !raw.ssdp && !raw.wsd {
            return Err(ConfigError::MacsUnused { name });
        }

        let wol = if raw.wol {
            let ports = raw.wol_ports.unwrap_or_else(Wol::default_ports);
            Some(Wol { ports })
        } else {
            None
        };

        let reflector = Reflector {
            name,
            source_if,
            target_if,
            source_peers: raw.source_peers,
            target_peers: raw.target_peers,
            macs: raw.macs,
            address_family: raw.address_family,
            wol,
            mdns: raw.mdns.then_some(Mdns {
                services: raw.mdns_services,
            }),
            ssdp: raw.ssdp.then_some(Ssdp {
                dial: raw.dial,
                keep_source: raw.ssdp_keep_source,
            }),
            wsd: raw.wsd.then_some(Wsd {
                proxy: raw.wsd_proxy,
            }),
            bidirectional: raw.bidirectional,
            udp,
        };
        if let Some((protocol, port)) = reflector.relay_duplicates() {
            return Err(ConfigError::UdpRelayDuplicates {
                name: reflector.name,
                port,
                protocol,
            });
        }
        Ok(reflector)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Config {
    /// The account to run as once the captures are open; `None` keeps the starting account.
    pub(crate) user: Option<RunAs>,
    pub(crate) debug_memory_interval: Option<Duration>,
    pub(crate) counter_interval: Option<Duration>,
    pub(crate) reflectors: Vec<Reflector>,
}

impl Config {
    /// Environment globals override the file's; reflectors from both sources are combined.
    ///
    /// # Errors
    /// Any [`ConfigError`]: malformed TOML, a bad environment variable, or a failed validation rule.
    pub(crate) fn from_sources(
        toml_text: Option<&str>,
        env: impl IntoIterator<Item = (String, String)>,
    ) -> Result<Self, ConfigError> {
        let mut raw: RawConfig = match toml_text {
            Some(text) => toml::from_str(text)?,
            None => RawConfig::default(),
        };
        raw.merge_env(env::parse_env(env)?)?;
        Config::try_from(raw)
    }

    /// For a host without IPv6: an entry on the default family becomes IPv4-only and drops its
    /// IPv6 relay groups and peers, leaving an entry the validation would accept. `dual` and
    /// `ipv6` entries ask for IPv6 outright and still fail to build.
    ///
    /// # Errors
    /// [`ConfigError::Ipv6OnlyRelay`] or [`ConfigError::Ipv6OnlyPeers`]: without its IPv6
    /// addresses the entry has nowhere left to send.
    pub(crate) fn fall_back_to_ipv4(&mut self) -> Result<(), ConfigError> {
        for reflector in &mut self.reflectors {
            if reflector.address_family != AddressFamily::Default {
                continue;
            }
            reflector.address_family = AddressFamily::Ipv4;
            if let Some(udp) = &mut reflector.udp
                && let Some(groups) = &udp.groups
            {
                udp.groups = ipv4_part(groups);
                if udp.groups.is_none() && !udp.broadcast {
                    return Err(ConfigError::Ipv6OnlyRelay {
                        name: reflector.name.clone(),
                    });
                }
            }
            for (field, peers) in [
                ("source_peers", &mut reflector.source_peers),
                ("target_peers", &mut reflector.target_peers),
            ] {
                if let Some(list) = peers {
                    *peers = Some(ipv4_part(list).ok_or_else(|| ConfigError::Ipv6OnlyPeers {
                        name: reflector.name.clone(),
                        field,
                    })?);
                }
            }
        }
        Ok(())
    }
}

impl TryFrom<RawConfig> for Config {
    type Error = ConfigError;

    fn try_from(raw: RawConfig) -> Result<Self, ConfigError> {
        let mut reflectors = Vec::with_capacity(raw.reflectors.len());
        for (key, raw_reflector) in raw.reflectors {
            let reflector = Reflector::try_from((key, raw_reflector))?;
            log::debug!(
                "reflector {}: {} {} {} [{}] family={:?}",
                reflector.name,
                reflector.source_if,
                if reflector.bidirectional { "<->" } else { "->" },
                reflector.target_if,
                protocol_list(&reflector),
                reflector.address_family,
            );
            reflectors.push(reflector);
        }
        if reflectors.is_empty() {
            return Err(ConfigError::NoReflectors);
        }
        check_conflicts(&reflectors)?;

        Ok(Config {
            user: raw.user,
            debug_memory_interval: interval_from(
                raw.debug_memory_interval_secs,
                "debug_memory_interval_secs",
            )?,
            counter_interval: interval_from(raw.counters_interval_secs, "counters_interval_secs")?,
            reflectors,
        })
    }
}

/// `None` when every address is IPv6.
fn ipv4_part<R: ListRule<Item = IpAddr>>(list: &UniqueList<R>) -> Option<UniqueList<R>> {
    let v4: Vec<IpAddr> = list.iter().copied().filter(IpAddr::is_ipv4).collect();
    (!v4.is_empty()).then(|| UniqueList::try_from(v4).expect("a subset of a valid list"))
}

/// One year. Beyond this is a typo, and a value large enough to overflow the reporter's
/// `Instant + Duration` deadline would panic at startup.
const MAX_INTERVAL_SECS: u64 = 60 * 60 * 24 * 365;

/// # Errors
/// [`ConfigError::IntervalTooLarge`] when `secs` exceeds [`MAX_INTERVAL_SECS`].
fn interval_from(secs: Option<u64>, field: &'static str) -> Result<Option<Duration>, ConfigError> {
    match secs {
        Some(s) if s > MAX_INTERVAL_SECS => Err(ConfigError::IntervalTooLarge {
            field,
            secs: s,
            max: MAX_INTERVAL_SECS,
        }),
        Some(s) if s > 0 => Ok(Some(Duration::from_secs(s))),
        _ => Ok(None),
    }
}

/// Only the top-level logging keys, and no `deny_unknown_fields` on purpose: [`resolve_logging`]
/// must not trip on the reflector tables.
#[derive(Deserialize)]
struct LoggingProbe {
    #[serde(default)]
    log_level: Option<LogLevel>,
    #[serde(default)]
    log_target: Option<LogTarget>,
}

/// How the running daemon logs, resolved ahead of the rest of the configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Logging {
    pub(crate) level: LogLevel,
    pub(crate) target: LogTarget,
}

/// Takes a `Path` so a non-UTF-8 path (valid on Unix) still reads; only the error message renders
/// it lossily.
pub(crate) fn read_config_file(path: &Path) -> Result<String, ConfigError> {
    std::fs::read_to_string(path).map_err(|source| ConfigError::ReadFile {
        path: path.display().to_string(),
        source,
    })
}

/// The log level and target alone, resolved before the full parse so the rest of loading logs at
/// the configured verbosity and to the configured place. Environment overrides the file, which
/// overrides the default, key by key. Reads nothing but `NETFLECTOR_LOG_LEVEL`,
/// `NETFLECTOR_LOG_TARGET` and the file's matching top-level keys, so a reflector error surfaces
/// (logged) from the full parse rather than here.
///
/// # Errors
/// [`ConfigError::Parse`] for malformed TOML, [`ConfigError::EnvBadValue`] for a bad
/// `NETFLECTOR_LOG_LEVEL` or `NETFLECTOR_LOG_TARGET`.
pub(crate) fn resolve_logging(
    toml_text: Option<&str>,
    env: &[(String, String)],
) -> Result<Logging, ConfigError> {
    let (env_level, env_target) = env::logging_from_env(env)?;
    let file = match toml_text {
        Some(text) => toml::from_str(text)?,
        None => LoggingProbe {
            log_level: None,
            log_target: None,
        },
    };
    Ok(Logging {
        level: env_level.or(file.log_level).unwrap_or_default(),
        target: env_target.or(file.log_target).unwrap_or_default(),
    })
}

fn protocol_list(reflector: &Reflector) -> String {
    let mut protocols: Vec<String> = Vec::new();
    if let Some(wol) = &reflector.wol {
        let ports: Vec<String> = wol.ports.iter().map(ToString::to_string).collect();
        protocols.push(format!("wol({})", ports.join(",")));
    }
    if let Some(mdns) = &reflector.mdns {
        protocols.push(match &mdns.services {
            Some(services) => {
                let services: Vec<String> = services.iter().map(ToString::to_string).collect();
                format!("mdns({})", services.join(","))
            }
            None => "mdns".to_owned(),
        });
    }
    if let Some(ssdp) = &reflector.ssdp {
        let mut ssdp_label = "ssdp".to_owned();
        if ssdp.dial {
            ssdp_label.push_str("+dial");
        }
        if ssdp.keep_source {
            ssdp_label.push_str("+keep_source");
        }
        protocols.push(ssdp_label);
    }
    if let Some(wsd) = &reflector.wsd {
        protocols.push(if wsd.proxy {
            "wsd+proxy".to_owned()
        } else {
            "wsd".to_owned()
        });
    }
    if let Some(udp) = &reflector.udp {
        let ports: Vec<String> = udp.ports.iter().map(ToString::to_string).collect();
        let groups = udp.groups.as_deref().unwrap_or(&[]);
        let mut destinations: Vec<String> = groups.iter().map(ToString::to_string).collect();
        if udp.broadcast {
            destinations.push("broadcast".to_owned());
        }
        protocols.push(format!(
            "udp({} on {})",
            ports.join(","),
            destinations.join(",")
        ));
    }
    protocols.join(", ")
}

#[cfg(test)]
mod tests;
