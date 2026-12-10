//! Environment-variable configuration (`NETFLECTOR_*`), parsed into the same [`RawConfig`] as
//! the TOML so validation is shared.

use std::collections::BTreeMap;
use std::str::FromStr;

use super::error::{ConfigError, ParseBoolError, ParseValueError, RequiredField};
use super::raw::{RawConfig, RawReflector};
use super::value::{
    AddressFamily, GroupList, LogLevel, LogTarget, PeerList, PortList, ReflectorName, RunAs,
};
use crate::interface::InterfaceName;
use crate::net::mac::MacSet;
use crate::net::mdns::services::ServiceList;

/// A reflector's fields as they arrive, one `NETFLECTOR_<tag>_<param>` variable at a time.
#[derive(Debug, Default)]
struct PartialReflector {
    name: Option<ReflectorName>,
    source_if: Option<InterfaceName>,
    target_if: Option<InterfaceName>,
    source_peers: Option<PeerList>,
    target_peers: Option<PeerList>,
    macs: Option<MacSet>,
    wol: Option<bool>,
    mdns: Option<bool>,
    mdns_services: Option<ServiceList>,
    ssdp: Option<bool>,
    dial: Option<bool>,
    ssdp_keep_source: Option<bool>,
    wsd: Option<bool>,
    wsd_proxy: Option<bool>,
    bidirectional: Option<bool>,
    wol_ports: Option<PortList>,
    udp_ports: Option<PortList>,
    udp_groups: Option<GroupList>,
    udp_broadcast: Option<bool>,
    address_family: Option<AddressFamily>,
}

impl PartialReflector {
    fn set(&mut self, param: &str, value: &str, var: &str) -> Result<(), ConfigError> {
        // Write-once slots: params fold case-insensitively, so two case-variant variables land in
        // the same slot, and environ order must not pick a silent winner.
        fn put<T>(
            slot: &mut Option<T>,
            value: T,
            param: &str,
            var: &str,
        ) -> Result<(), ConfigError> {
            if slot.is_some() {
                return Err(ConfigError::EnvDuplicateParam {
                    var: var.to_owned(),
                    param: param.to_owned(),
                });
            }
            *slot = Some(value);
            Ok(())
        }
        match param {
            "name" => put(&mut self.name, env_value(value, var)?, param, var),
            "source_if" => put(&mut self.source_if, env_value(value, var)?, param, var),
            "target_if" => put(&mut self.target_if, env_value(value, var)?, param, var),
            "source_peers" => put(&mut self.source_peers, env_value(value, var)?, param, var),
            "target_peers" => put(&mut self.target_peers, env_value(value, var)?, param, var),
            "macs" => put(&mut self.macs, env_value(value, var)?, param, var),
            "wol_ports" => put(&mut self.wol_ports, env_value(value, var)?, param, var),
            "address_family" => put(&mut self.address_family, env_value(value, var)?, param, var),
            "wol" => put(&mut self.wol, env_bool(value, var)?, param, var),
            "mdns" => put(&mut self.mdns, env_bool(value, var)?, param, var),
            "mdns_services" => put(&mut self.mdns_services, env_value(value, var)?, param, var),
            "ssdp" => put(&mut self.ssdp, env_bool(value, var)?, param, var),
            "dial" => put(&mut self.dial, env_bool(value, var)?, param, var),
            "ssdp_keep_source" => put(
                &mut self.ssdp_keep_source,
                env_bool(value, var)?,
                param,
                var,
            ),
            "wsd" => put(&mut self.wsd, env_bool(value, var)?, param, var),
            "wsd_proxy" => put(&mut self.wsd_proxy, env_bool(value, var)?, param, var),
            "bidirectional" => put(&mut self.bidirectional, env_bool(value, var)?, param, var),
            "udp_ports" => put(&mut self.udp_ports, env_value(value, var)?, param, var),
            "udp_groups" => put(&mut self.udp_groups, env_value(value, var)?, param, var),
            "udp_broadcast" => put(&mut self.udp_broadcast, env_bool(value, var)?, param, var),
            _ => Err(ConfigError::EnvUnknownParam {
                var: var.to_owned(),
                param: param.to_owned(),
            }),
        }
    }

    fn into_raw(self, name: &str) -> Result<RawReflector, ConfigError> {
        Ok(RawReflector {
            name: self.name,
            source_if: self.source_if.ok_or_else(|| ConfigError::EnvMissingField {
                name: name.to_owned(),
                field: RequiredField::SourceIf,
            })?,
            target_if: self.target_if.ok_or_else(|| ConfigError::EnvMissingField {
                name: name.to_owned(),
                field: RequiredField::TargetIf,
            })?,
            source_peers: self.source_peers,
            target_peers: self.target_peers,
            macs: self.macs,
            wol: self.wol.unwrap_or(false),
            mdns: self.mdns.unwrap_or(false),
            mdns_services: self.mdns_services,
            ssdp: self.ssdp.unwrap_or(false),
            dial: self.dial.unwrap_or(false),
            ssdp_keep_source: self.ssdp_keep_source.unwrap_or(false),
            wsd: self.wsd.unwrap_or(false),
            wsd_proxy: self.wsd_proxy.unwrap_or(false),
            bidirectional: self.bidirectional.unwrap_or(false),
            wol_ports: self.wol_ports,
            udp_ports: self.udp_ports,
            udp_groups: self.udp_groups,
            udp_broadcast: self.udp_broadcast.unwrap_or(false),
            address_family: self.address_family.unwrap_or_default(),
        })
    }
}

pub(super) fn parse_env(
    vars: impl IntoIterator<Item = (String, String)>,
) -> Result<RawConfig, ConfigError> {
    let mut user = None;
    let mut debug_memory_interval_secs = None;
    let mut counters_interval_secs = None;
    let mut partials: BTreeMap<String, PartialReflector> = BTreeMap::new();

    for (key, value) in vars {
        let Some(rest) = key.strip_prefix("NETFLECTOR_") else {
            continue;
        };
        match rest {
            "LOG_LEVEL" => {
                log::trace!("env {key} = {value}");
                // Validated here so `--check-config` rejects a bad level; the value itself is
                // read by `logging_from_env` before the full parse.
                env_value::<LogLevel>(&value, &key)?;
                continue;
            }
            "LOG_TARGET" => {
                log::trace!("env {key} = {value}");
                env_value::<LogTarget>(&value, &key)?;
                continue;
            }
            "USER" => {
                log::trace!("env {key} = {value}");
                user = Some(env_value::<RunAs>(&value, &key)?);
                continue;
            }
            "DEBUG_MEMORY_INTERVAL_SECS" => {
                log::trace!("env {key} = {value}");
                debug_memory_interval_secs = Some(env_value(&value, &key)?);
                continue;
            }
            "COUNTERS_INTERVAL_SECS" => {
                log::trace!("env {key} = {value}");
                counters_interval_secs = Some(env_value(&value, &key)?);
                continue;
            }
            _ => {}
        }

        let (tag, param) = rest
            .split_once('_')
            .ok_or_else(|| ConfigError::EnvMalformedVar { var: key.clone() })?;
        if tag.is_empty() || !tag.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Err(ConfigError::EnvInvalidTag {
                var: key.clone(),
                tag: tag.to_owned(),
            });
        }
        let tag = tag.to_ascii_lowercase();
        if tag == "log" || tag == "debug" || tag == "counters" {
            return Err(ConfigError::EnvReservedTag { var: key.clone() });
        }
        let param = param.to_ascii_lowercase();
        log::trace!("env {key}: reflector {tag} {param} = {value}");
        partials.entry(tag).or_default().set(&param, &value, &key)?;
    }

    let mut reflectors = BTreeMap::new();
    for (name, partial) in partials {
        let raw = partial.into_raw(&name)?;
        reflectors.insert(name, raw);
    }
    Ok(RawConfig {
        _log_level: None,
        _log_target: None,
        user,
        debug_memory_interval_secs,
        counters_interval_secs,
        reflectors,
    })
}

pub(super) fn logging_from_env(
    vars: &[(String, String)],
) -> Result<(Option<LogLevel>, Option<LogTarget>), ConfigError> {
    fn find<T>(vars: &[(String, String)], var: &str) -> Result<Option<T>, ConfigError>
    where
        T: FromStr,
        T::Err: Into<ParseValueError>,
    {
        vars.iter()
            .find(|(key, _)| key == var)
            .map(|(key, value)| env_value::<T>(value, key))
            .transpose()
    }
    Ok((
        find(vars, "NETFLECTOR_LOG_LEVEL")?,
        find(vars, "NETFLECTOR_LOG_TARGET")?,
    ))
}

fn env_value<T>(value: &str, var: &str) -> Result<T, ConfigError>
where
    T: FromStr,
    T::Err: Into<ParseValueError>,
{
    value.parse::<T>().map_err(|e| ConfigError::EnvBadValue {
        var: var.to_owned(),
        value: value.to_owned(),
        source: e.into(),
    })
}

fn env_bool(value: &str, var: &str) -> Result<bool, ConfigError> {
    let parsed = match value.to_ascii_lowercase().as_str() {
        "true" | "1" => true,
        "false" | "0" => false,
        _ => {
            return Err(ConfigError::EnvBadValue {
                var: var.to_owned(),
                value: value.to_owned(),
                source: ParseBoolError.into(),
            });
        }
    };
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use crate::config::conflict::Protocol;
    use crate::config::error::{ParseValueError, RequiredField};
    use crate::config::{Config, ConfigError, LogLevel, LogTarget, Ssdp, Wsd};

    fn env(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|&(k, v)| (k.to_owned(), v.to_owned()))
            .collect()
    }

    fn from_env(pairs: &[(&str, &str)]) -> Result<Config, ConfigError> {
        Config::from_sources(None, env(pairs))
    }

    #[test]
    fn env_only_minimal_reflector() {
        let cfg = from_env(&[
            ("NETFLECTOR_TV_SOURCE_IF", "lan"),
            ("NETFLECTOR_TV_TARGET_IF", "iot"),
            ("NETFLECTOR_TV_MDNS", "true"),
            ("PATH", "/usr/bin"), // non-NETFLECTOR vars are ignored
        ])
        .unwrap();
        assert_eq!(cfg.reflectors.len(), 1);
        let r = &cfg.reflectors[0];
        assert_eq!(r.name.as_str(), "tv");
        assert_eq!(r.source_if.as_str(), "lan");
        assert_eq!(r.target_if.as_str(), "iot");
        assert!(r.mdns.is_some());
    }

    #[test]
    fn a_case_variant_env_param_is_rejected_not_last_wins() {
        let err = from_env(&[
            ("NETFLECTOR_TV_SOURCE_IF", "eth0"),
            ("NETFLECTOR_TV_source_if", "eth1"),
            ("NETFLECTOR_TV_TARGET_IF", "iot"),
        ])
        .unwrap_err();
        assert!(matches!(
            err,
            ConfigError::EnvDuplicateParam { var, param }
                if var == "NETFLECTOR_TV_source_if" && param == "source_if"
        ));
    }

    #[test]
    fn env_globals_and_bool_forms() {
        let cfg = from_env(&[
            ("NETFLECTOR_LOG_LEVEL", "debug"),
            ("NETFLECTOR_DEBUG_MEMORY_INTERVAL_SECS", "30"),
            ("NETFLECTOR_COUNTERS_INTERVAL_SECS", "45"),
            ("NETFLECTOR_TV_SOURCE_IF", "a"),
            ("NETFLECTOR_TV_TARGET_IF", "b"),
            ("NETFLECTOR_TV_WOL", "1"),
            ("NETFLECTOR_TV_MDNS", "false"),
        ])
        .unwrap();
        assert_eq!(
            cfg.debug_memory_interval,
            Some(std::time::Duration::from_secs(30))
        );
        assert_eq!(
            cfg.counter_interval,
            Some(std::time::Duration::from_secs(45))
        );
        let r = &cfg.reflectors[0];
        assert!(r.wol.is_some());
        assert!(r.mdns.is_none());
    }

    #[test]
    fn env_peer_lists() {
        let cfg = from_env(&[
            ("NETFLECTOR_ROON_SOURCE_IF", "lan"),
            ("NETFLECTOR_ROON_TARGET_IF", "wg0"),
            ("NETFLECTOR_ROON_MDNS", "true"),
            ("NETFLECTOR_ROON_TARGET_PEERS", "10.10.10.2, 10.10.10.3"),
        ])
        .unwrap();
        let peers = cfg.reflectors[0].target_peers.as_deref().unwrap();
        assert_eq!(peers.len(), 2);
        assert!(cfg.reflectors[0].source_peers.is_none());
    }

    #[test]
    fn env_udp_relay_fields() {
        let cfg = from_env(&[
            ("NETFLECTOR_ROON_SOURCE_IF", "lan"),
            ("NETFLECTOR_ROON_TARGET_IF", "iot"),
            ("NETFLECTOR_ROON_UDP_PORTS", "9003,9004"),
            ("NETFLECTOR_ROON_UDP_GROUPS", "239.255.90.90"),
            ("NETFLECTOR_ROON_UDP_BROADCAST", "1"),
        ])
        .unwrap();
        let udp = cfg.reflectors[0].udp.as_ref().unwrap();
        assert_eq!(
            udp.ports.iter().map(|p| p.get()).collect::<Vec<_>>(),
            [9003, 9004]
        );
        assert_eq!(udp.groups.as_ref().unwrap().len(), 1);
        assert!(udp.broadcast);
    }

    #[test]
    fn env_bidirectional_flag() {
        let cfg = from_env(&[
            ("NETFLECTOR_LAN_SOURCE_IF", "lan"),
            ("NETFLECTOR_LAN_TARGET_IF", "iot"),
            ("NETFLECTOR_LAN_MDNS", "1"),
            ("NETFLECTOR_LAN_BIDIRECTIONAL", "true"),
        ])
        .unwrap();
        assert!(cfg.reflectors[0].bidirectional);
    }

    #[test]
    fn env_wsd_flag() {
        let cfg = from_env(&[
            ("NETFLECTOR_CAMS_SOURCE_IF", "lan"),
            ("NETFLECTOR_CAMS_TARGET_IF", "cams"),
            ("NETFLECTOR_CAMS_WSD", "true"),
        ])
        .unwrap();
        assert_eq!(cfg.reflectors[0].wsd, Some(Wsd { proxy: false }));
    }

    #[test]
    fn env_wsd_proxy_flag() {
        let cfg = from_env(&[
            ("NETFLECTOR_NAS_SOURCE_IF", "lan"),
            ("NETFLECTOR_NAS_TARGET_IF", "servers"),
            ("NETFLECTOR_NAS_WSD", "true"),
            ("NETFLECTOR_NAS_WSD_PROXY", "true"),
        ])
        .unwrap();
        assert_eq!(cfg.reflectors[0].wsd, Some(Wsd { proxy: true }));
    }

    #[test]
    fn env_ssdp_keep_source_flag() {
        let cfg = from_env(&[
            ("NETFLECTOR_ROKU_SOURCE_IF", "phones"),
            ("NETFLECTOR_ROKU_TARGET_IF", "tvs"),
            ("NETFLECTOR_ROKU_SSDP", "true"),
            ("NETFLECTOR_ROKU_SSDP_KEEP_SOURCE", "true"),
        ])
        .unwrap();
        assert_eq!(
            cfg.reflectors[0].ssdp,
            Some(Ssdp {
                dial: false,
                keep_source: true
            })
        );
    }

    #[test]
    fn env_name_overrides_label_not_key() {
        let cfg = from_env(&[
            ("NETFLECTOR_TV_SOURCE_IF", "a"),
            ("NETFLECTOR_TV_TARGET_IF", "b"),
            ("NETFLECTOR_TV_MDNS", "true"),
            ("NETFLECTOR_TV_NAME", "Living Room"),
        ])
        .unwrap();
        // NAME sets the display name (canonicalized lowercase), overriding the `TV` tag.
        assert_eq!(cfg.reflectors[0].name.as_str(), "living room");
    }

    #[test]
    fn env_wol_ports_csv() {
        let cfg = from_env(&[
            ("NETFLECTOR_TV_SOURCE_IF", "a"),
            ("NETFLECTOR_TV_TARGET_IF", "b"),
            ("NETFLECTOR_TV_WOL", "true"),
            ("NETFLECTOR_TV_WOL_PORTS", "7, 9, 4000"),
        ])
        .unwrap();
        let ports: Vec<u16> = cfg.reflectors[0]
            .wol
            .as_ref()
            .unwrap()
            .ports
            .iter()
            .map(|p| p.get())
            .collect();
        assert_eq!(ports, [7, 9, 4000]);
    }

    #[test]
    fn env_mdns_services_csv() {
        let cfg = from_env(&[
            ("NETFLECTOR_TV_SOURCE_IF", "a"),
            ("NETFLECTOR_TV_TARGET_IF", "b"),
            ("NETFLECTOR_TV_MDNS", "true"),
            ("NETFLECTOR_TV_MDNS_SERVICES", "_ipp._tcp, _hap._udp"),
        ])
        .unwrap();
        let services: Vec<String> = cfg.reflectors[0]
            .mdns
            .as_ref()
            .and_then(|mdns| mdns.services.as_deref())
            .unwrap()
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(services, ["_ipp._tcp", "_hap._udp"]);
        assert!(matches!(
            from_env(&[("NETFLECTOR_TV_MDNS_SERVICES", "ipp")]).unwrap_err(),
            ConfigError::EnvBadValue {
                source: ParseValueError::Services(_),
                ..
            }
        ));
    }

    #[test]
    fn env_macs_csv() {
        let cfg = from_env(&[
            ("NETFLECTOR_TV_SOURCE_IF", "a"),
            ("NETFLECTOR_TV_TARGET_IF", "b"),
            ("NETFLECTOR_TV_MDNS", "true"),
            ("NETFLECTOR_TV_MACS", "00:00:00:00:00:01, 00:00:00:00:00:02"),
        ])
        .unwrap();
        let macs = cfg.reflectors[0].macs.as_ref().unwrap();
        // Parsed in order; CSV whitespace trimmed.
        let addrs: Vec<String> = macs.iter().map(ToString::to_string).collect();
        assert_eq!(addrs, ["00:00:00:00:00:01", "00:00:00:00:00:02"]);
    }

    #[test]
    fn env_legacy_mac_param_is_now_unknown() {
        // `mac` was replaced by `macs` in 0.9.0.
        assert!(matches!(
            from_env(&[
                ("NETFLECTOR_TV_SOURCE_IF", "a"),
                ("NETFLECTOR_TV_TARGET_IF", "b"),
                ("NETFLECTOR_TV_MDNS", "true"),
                ("NETFLECTOR_TV_MAC", "02:42:ac:11:00:09"),
            ])
            .unwrap_err(),
            ConfigError::EnvUnknownParam { param, .. } if param == "mac"
        ));
    }

    #[test]
    fn env_reuses_cross_field_validation() {
        let e = from_env(&[
            ("NETFLECTOR_TV_SOURCE_IF", "a"),
            ("NETFLECTOR_TV_TARGET_IF", "a"),
            ("NETFLECTOR_TV_MDNS", "true"),
        ])
        .unwrap_err();
        assert!(matches!(e, ConfigError::SameInterface { value, .. } if value.as_str() == "a"));
    }

    #[test]
    fn a_bad_log_target_in_the_environment_is_rejected() {
        let vars = env(&[
            ("NETFLECTOR_LOG_TARGET", "journald"),
            ("NETFLECTOR_TV_SOURCE_IF", "a"),
            ("NETFLECTOR_TV_TARGET_IF", "b"),
            ("NETFLECTOR_TV_MDNS", "true"),
        ]);
        let bad = |e: &ConfigError| {
            matches!(
                e,
                ConfigError::EnvBadValue {
                    source: ParseValueError::LogTarget(_),
                    ..
                }
            )
        };
        assert!(bad(&Config::from_sources(None, vars.clone()).unwrap_err()));
        assert!(bad(&super::super::resolve_logging(None, &vars).unwrap_err()));
    }

    #[test]
    fn env_overrides_file_globals() {
        let toml = r#"
            log_level = "info"
            user = "netflector"
            debug_memory_interval_secs = 10
            [reflectors.tv]
            source_if = "a"
            target_if = "b"
            mdns = true
        "#;
        let vars = env(&[
            ("NETFLECTOR_LOG_LEVEL", "error"),
            ("NETFLECTOR_LOG_TARGET", "syslog"),
            ("NETFLECTOR_USER", "65534:65534"),
            ("NETFLECTOR_DEBUG_MEMORY_INTERVAL_SECS", "20"),
        ]);
        assert_eq!(
            super::super::resolve_logging(Some(toml), &vars).unwrap(),
            super::super::Logging {
                level: LogLevel::Error,
                target: LogTarget::Syslog,
            }
        );
        let cfg = Config::from_sources(Some(toml), vars).unwrap();
        assert_eq!(
            cfg.debug_memory_interval,
            Some(std::time::Duration::from_secs(20))
        );
        assert_eq!(cfg.user, Some("65534:65534".parse().unwrap()));
    }

    #[test]
    fn env_adds_reflector_alongside_file() {
        let toml = r#"
            [reflectors.tv]
            source_if = "a"
            target_if = "b"
            mdns = true
        "#;
        let cfg = Config::from_sources(
            Some(toml),
            env(&[
                ("NETFLECTOR_RADIO_SOURCE_IF", "c"),
                ("NETFLECTOR_RADIO_TARGET_IF", "d"),
                ("NETFLECTOR_RADIO_MDNS", "true"),
            ]),
        )
        .unwrap();
        let mut names: Vec<&str> = cfg.reflectors.iter().map(|r| r.name.as_str()).collect();
        names.sort_unstable();
        assert_eq!(names, ["radio", "tv"]);
    }

    #[test]
    fn duplicate_reflector_across_sources_rejected() {
        let toml = r#"
            [reflectors.tv]
            source_if = "a"
            target_if = "b"
            mdns = true
        "#;
        // Lowercased env tag "TV" collides with file key "tv".
        let e = Config::from_sources(
            Some(toml),
            env(&[
                ("NETFLECTOR_TV_SOURCE_IF", "c"),
                ("NETFLECTOR_TV_TARGET_IF", "d"),
                ("NETFLECTOR_TV_MDNS", "true"),
            ]),
        )
        .unwrap_err();
        assert!(matches!(e, ConfigError::DuplicateReflector { tag } if tag == "tv"));
    }

    #[test]
    fn duplicate_reflector_across_sources_rejected_case_insensitively() {
        // A verbatim file key "TV" and the lowercased env tag "tv" name the same reflector; the
        // duplicate guard must fold case (and whitespace) to catch it.
        let toml = r#"
            [reflectors.TV]
            source_if = "a"
            target_if = "b"
            mdns = true
        "#;
        let e = Config::from_sources(
            Some(toml),
            env(&[
                ("NETFLECTOR_TV_SOURCE_IF", "c"),
                ("NETFLECTOR_TV_TARGET_IF", "d"),
                ("NETFLECTOR_TV_MDNS", "true"),
            ]),
        )
        .unwrap_err();
        assert!(matches!(e, ConfigError::DuplicateReflector { tag } if tag == "tv"));
    }

    #[test]
    fn env_malformed_var_rejected() {
        // No underscore to split into <tag>_<param>.
        assert!(matches!(
            from_env(&[("NETFLECTOR_TV", "x")]).unwrap_err(),
            ConfigError::EnvMalformedVar { .. }
        ));
    }

    #[test]
    fn env_invalid_tag_rejected() {
        // Empty tag.
        assert!(matches!(
            from_env(&[("NETFLECTOR__SOURCE_IF", "x")]).unwrap_err(),
            ConfigError::EnvInvalidTag { .. }
        ));
        // Non-alphanumeric tag.
        assert!(matches!(
            from_env(&[("NETFLECTOR_T-V_SOURCE_IF", "x")]).unwrap_err(),
            ConfigError::EnvInvalidTag { tag, .. } if tag == "T-V"
        ));
    }

    #[test]
    fn env_reserved_tag_rejected() {
        for var in [
            "NETFLECTOR_LOG_SOMETHING",
            "NETFLECTOR_DEBUG_SOMETHING",
            "NETFLECTOR_COUNTERS_SOURCE_IF",
        ] {
            assert!(matches!(
                from_env(&[(var, "x")]).unwrap_err(),
                ConfigError::EnvReservedTag { .. }
            ));
        }
    }

    #[test]
    fn user_is_still_an_entry_tag() {
        let cfg = from_env(&[
            ("NETFLECTOR_USER", "65534:65534"),
            ("NETFLECTOR_USER_SOURCE_IF", "a"),
            ("NETFLECTOR_USER_TARGET_IF", "b"),
            ("NETFLECTOR_USER_MDNS", "true"),
        ])
        .unwrap();
        assert_eq!(cfg.user, Some("65534:65534".parse().unwrap()));
        assert_eq!(cfg.reflectors[0].name.as_str(), "user");
    }

    #[test]
    fn env_unknown_param_rejected() {
        assert!(matches!(
            from_env(&[
                ("NETFLECTOR_TV_SOURCE_IF", "a"),
                ("NETFLECTOR_TV_BOGUS", "1"),
            ])
            .unwrap_err(),
            ConfigError::EnvUnknownParam { param, .. } if param == "bogus"
        ));
    }

    #[test]
    fn env_bad_value_is_structured() {
        assert!(matches!(
            from_env(&[
                ("NETFLECTOR_TV_SOURCE_IF", ""),
                ("NETFLECTOR_TV_TARGET_IF", "b"),
                ("NETFLECTOR_TV_MDNS", "true"),
            ])
            .unwrap_err(),
            ConfigError::EnvBadValue {
                source: ParseValueError::Interface(_),
                ..
            }
        ));
        assert!(matches!(
            from_env(&[("NETFLECTOR_TV_MACS", "zz")]).unwrap_err(),
            ConfigError::EnvBadValue {
                source: ParseValueError::Macs(_),
                ..
            }
        ));
        assert!(matches!(
            from_env(&[("NETFLECTOR_TV_WOL", "maybe")]).unwrap_err(),
            ConfigError::EnvBadValue {
                value,
                source: ParseValueError::Bool(_),
                ..
            } if value == "maybe"
        ));
        assert!(matches!(
            from_env(&[("NETFLECTOR_COUNTERS_INTERVAL_SECS", "soon")]).unwrap_err(),
            ConfigError::EnvBadValue {
                source: ParseValueError::Integer(_),
                ..
            }
        ));
        // The account's form is checked with the rest of the config; the account itself is
        // looked up only at startup.
        assert!(matches!(
            from_env(&[("NETFLECTOR_USER", "a:b:c")]).unwrap_err(),
            ConfigError::EnvBadValue {
                source: ParseValueError::RunAs(_),
                ..
            }
        ));
    }

    #[test]
    fn env_reflector_missing_required_field() {
        assert!(matches!(
            from_env(&[
                ("NETFLECTOR_TV_TARGET_IF", "b"),
                ("NETFLECTOR_TV_MDNS", "true"),
            ])
            .unwrap_err(),
            ConfigError::EnvMissingField {
                field: RequiredField::SourceIf,
                ..
            }
        ));
    }

    #[test]
    fn env_only_no_reflectors_rejected() {
        assert!(matches!(
            Config::from_sources(None, env(&[("NETFLECTOR_LOG_LEVEL", "info")])).unwrap_err(),
            ConfigError::NoReflectors
        ));
    }

    #[test]
    fn env_name_is_trimmed_and_lowercased() {
        let cfg = from_env(&[
            ("NETFLECTOR_TV_SOURCE_IF", "a"),
            ("NETFLECTOR_TV_TARGET_IF", "b"),
            ("NETFLECTOR_TV_MDNS", "true"),
            ("NETFLECTOR_TV_NAME", "  Living Room  "),
        ])
        .unwrap();
        assert_eq!(cfg.reflectors[0].name.as_str(), "living room");
    }

    #[test]
    fn conflict_detected_across_sources() {
        let toml = r#"
            [reflectors.tv]
            source_if = "lan"
            target_if = "iot"
            mdns = true
        "#;
        // Env reflector "radio" bridges the same interfaces with mDNS.
        let e = Config::from_sources(
            Some(toml),
            env(&[
                ("NETFLECTOR_RADIO_SOURCE_IF", "lan"),
                ("NETFLECTOR_RADIO_TARGET_IF", "iot"),
                ("NETFLECTOR_RADIO_MDNS", "true"),
            ]),
        )
        .unwrap_err();
        assert!(matches!(
            e,
            ConfigError::ConflictingReflectors {
                protocol: Protocol::Mdns,
                ..
            }
        ));
    }

    #[test]
    fn env_whitespace_name_rejected() {
        assert!(matches!(
            from_env(&[
                ("NETFLECTOR_TV_SOURCE_IF", "a"),
                ("NETFLECTOR_TV_TARGET_IF", "b"),
                ("NETFLECTOR_TV_MDNS", "true"),
                ("NETFLECTOR_TV_NAME", "   "),
            ])
            .unwrap_err(),
            ConfigError::EnvBadValue {
                source: ParseValueError::ReflectorName(_),
                ..
            }
        ));
    }
}
