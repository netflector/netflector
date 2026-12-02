//! Scaffolding shared by the unit tests: privileged-resource probes that self-skip, and stand-in
//! handlers.

use std::fmt;
use std::io;
use std::num::NonZeroU32;
use std::sync::LazyLock;

use crate::capture::Capture;
use crate::dispatch::{CaptureKey, PacketDispatcher};
use crate::interface::{Interface, InterfaceName, if_index_checked};
use crate::reactor::{Handler, Reactor, ReadyEvent};

/// Something a test needs from the host and not every host offers. A test that finds one missing
/// skips with a note, unless `NETFLECTOR_TEST_REQUIRE` (a comma-separated list of the names
/// below) lists it: then the test fails, so a CI lane set up to provide the facility cannot go
/// green without it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Capability {
    /// A raw capture on the loopback interface: `CAP_NET_RAW`, or access to `/dev/bpf`.
    Capture,
    /// `MCAST_JOIN_GROUP` on the loopback interface; QEMU user mode refuses it.
    Membership,
    /// A connected interface pair (veth, feth, epair): root and the platform's tooling.
    Pair,
    /// A tun device: root and `/dev/net/tun`.
    #[cfg(target_os = "linux")]
    Tun,
    /// `::1` usable.
    Ipv6,
    /// The interface monitor's socket; some sandboxes deny it.
    Monitor,
    /// A `WireGuard` interface: root and wg(8).
    #[cfg(any(target_os = "freebsd", target_os = "linux"))]
    WireGuard,
    /// A real account switch, run in a child process: root, and a test binary that can spawn
    /// itself.
    Drop,
}

impl Capability {
    fn name(self) -> &'static str {
        match self {
            Self::Capture => "capture",
            Self::Membership => "membership",
            Self::Pair => "pair",
            #[cfg(target_os = "linux")]
            Self::Tun => "tun",
            Self::Ipv6 => "ipv6",
            Self::Monitor => "monitor",
            #[cfg(any(target_os = "freebsd", target_os = "linux"))]
            Self::WireGuard => "wireguard",
            Self::Drop => "drop",
        }
    }

    fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "capture" => Self::Capture,
            "membership" => Self::Membership,
            "pair" => Self::Pair,
            #[cfg(target_os = "linux")]
            "tun" => Self::Tun,
            "ipv6" => Self::Ipv6,
            "monitor" => Self::Monitor,
            #[cfg(any(target_os = "freebsd", target_os = "linux"))]
            "wireguard" => Self::WireGuard,
            "drop" => Self::Drop,
            _ => return None,
        })
    }
}

impl fmt::Display for Capability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// The capabilities `NETFLECTOR_TEST_REQUIRE` lists. A name this platform does not know is a
/// misconfigured lane and panics.
fn required_capabilities() -> &'static [Capability] {
    static REQUIRED: LazyLock<Vec<Capability>> = LazyLock::new(|| {
        let list = match std::env::var("NETFLECTOR_TEST_REQUIRE") {
            Ok(list) => list,
            Err(std::env::VarError::NotPresent) => return Vec::new(),
            Err(e) => panic!("NETFLECTOR_TEST_REQUIRE: {e}"),
        };
        list.split(',')
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .map(|name| {
                Capability::from_name(name).unwrap_or_else(|| {
                    panic!("NETFLECTOR_TEST_REQUIRE: unknown capability {name:?}")
                })
            })
            .collect()
    });
    &REQUIRED
}

/// Note that the test skips for want of `cap`, or fail it when the lane requires `cap`.
pub(crate) fn skip(cap: Capability, reason: impl fmt::Display) {
    assert!(
        !required_capabilities().contains(&cap),
        "{cap} is required by NETFLECTOR_TEST_REQUIRE: {reason}"
    );
    eprintln!("skip {cap}: {reason}");
}

/// Resolve `name` and read its addresses, as startup does.
///
/// # Errors
/// [`io::ErrorKind::NotFound`] for a name no interface bears, or a resolution failure.
pub(crate) fn open_interface(name: &InterfaceName) -> io::Result<(Interface, NonZeroU32)> {
    let ifindex = if_index_checked(name)?.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!("interface {name} not found"),
        )
    })?;
    Ok((Interface::open(name, ifindex)?, ifindex))
}

/// A capture on `name`, opened as startup opens one.
///
/// # Errors
/// As [`open_interface`], or the capture failing to open.
pub(crate) fn open_capture(name: &InterfaceName) -> io::Result<Capture> {
    let (interface, ifindex) = open_interface(name)?;
    Capture::open(&interface, ifindex)
}

/// Open a capture on `if_name`, or `Ok(None)` (skip) when the host can't: no BPF access /
/// `CAP_NET_RAW`, or the interface is absent. Other errors propagate for the caller to `?`.
pub(crate) fn open_or_skip(if_name: &InterfaceName) -> io::Result<Option<Capture>> {
    skip_unless_captured(if_name, open_capture(if_name))
}

/// [`open_or_skip`] into `dispatcher`, which keeps the capture.
pub(crate) fn open_capture_or_skip(
    dispatcher: &mut PacketDispatcher,
    if_name: &InterfaceName,
) -> io::Result<Option<CaptureKey>> {
    skip_unless_captured(if_name, dispatcher.open_capture(if_name))
}

/// A loopback capture in `dispatcher`, or `None` (skip) without `CAP_NET_RAW`.
pub(crate) fn open_loopback_or_skip(dispatcher: &mut PacketDispatcher) -> Option<CaptureKey> {
    open_capture_or_skip(dispatcher, &InterfaceName::loopback())
        .expect("unexpected loopback capture open failure")
}

fn skip_unless_captured<T>(
    if_name: &InterfaceName,
    opened: io::Result<T>,
) -> io::Result<Option<T>> {
    match opened {
        Ok(opened) => Ok(Some(opened)),
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::PermissionDenied | io::ErrorKind::NotFound
            ) =>
        {
            skip(
                Capability::Capture,
                format_args!("cannot capture on {if_name} ({e})"),
            );
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

/// The tests that open a capture on the loopback interface hold this for their duration: every
/// descriptor attached there sees every frame, and the kernel's small double buffer drops what
/// a concurrent test's traffic leaves no room for.
pub(crate) fn loopback_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// A handler that does nothing: a placeholder the reactor hands registrations and a key out for.
pub(crate) struct NoopHandler;

impl Handler for NoopHandler {
    fn on_readable(&mut self, _event: ReadyEvent, _reactor: &mut Reactor) {}
}

/// A reply transform that replaces the payload wholesale, standing in for a DIAL rewrite that
/// spliced in the proxy's own listener.
pub(crate) struct ReplaceRewrite;

impl crate::reflector::ReplyRewrite for ReplaceRewrite {
    fn rewrite<'a>(
        &'a mut self,
        _: &crate::net::packet::Packet,
        _: crate::dispatch::CaptureKey,
        _: &mut crate::dispatch::PacketDispatcher,
        _: &mut Reactor,
    ) -> crate::reflector::Rewrite<'a> {
        crate::reflector::Rewrite::Replaced(b"REWRITTEN")
    }

    /// Stands in for DIAL's rewrite, which names our own listener.
    fn keeps_advertised_addresses(&self) -> bool {
        false
    }
}

/// DNS messages in wire form, uncompressed, for the mDNS tests.
pub(crate) mod dns {
    pub(crate) const TYPE_A: u16 = 1;
    pub(crate) const TYPE_PTR: u16 = 12;
    pub(crate) const TYPE_TXT: u16 = 16;
    pub(crate) const TYPE_SRV: u16 = 33;

    /// `text` in wire form; empty labels (a trailing dot) are skipped.
    pub(crate) fn name(text: &str) -> Vec<u8> {
        let mut wire = Vec::new();
        for label in text.split('.').filter(|label| !label.is_empty()) {
            wire.push(u8::try_from(label.len()).unwrap());
            wire.extend_from_slice(label.as_bytes());
        }
        wire.push(0);
        wire
    }

    /// A header for a response (`qr`) or query with `qd` questions and `an` answers.
    pub(crate) fn header(qr: bool, qd: usize, an: usize) -> Vec<u8> {
        let mut m = vec![0u8; 12];
        m[2] = if qr { 0x84 } else { 0 };
        m[4..6].copy_from_slice(&u16::try_from(qd).unwrap().to_be_bytes());
        m[6..8].copy_from_slice(&u16::try_from(an).unwrap().to_be_bytes());
        m
    }

    /// A query asking a PTR question for each of `names`.
    pub(crate) fn query(names: &[&str]) -> Vec<u8> {
        let mut m = header(false, names.len(), 0);
        for n in names {
            m.extend(name(n));
            m.extend_from_slice(&TYPE_PTR.to_be_bytes());
            m.extend_from_slice(&[0x00, 0x01]);
        }
        m
    }

    /// A response whose answer section holds `records`: `(owner, type, rdata)`, IN with the
    /// cache-flush bit, TTL 120.
    pub(crate) fn response(records: &[(&str, u16, Vec<u8>)]) -> Vec<u8> {
        response_with_additional(records, &[])
    }

    /// A response with `answers` in the answer section and `additional` in the additional one.
    pub(crate) fn response_with_additional(
        answers: &[(&str, u16, Vec<u8>)],
        additional: &[(&str, u16, Vec<u8>)],
    ) -> Vec<u8> {
        let records = |records: &[(&str, u16, Vec<u8>)]| -> Vec<Vec<u8>> {
            records
                .iter()
                .map(|(owner, rtype, rdata)| record(owner, *rtype, rdata))
                .collect()
        };
        raw_response(&records(answers), &records(additional))
    }

    /// A response carrying `answers` and `additional`, records already in wire form.
    pub(crate) fn raw_response(answers: &[Vec<u8>], additional: &[Vec<u8>]) -> Vec<u8> {
        let mut m = header(true, 0, answers.len());
        m[10..12].copy_from_slice(&u16::try_from(additional.len()).unwrap().to_be_bytes());
        for record in answers.iter().chain(additional) {
            m.extend_from_slice(record);
        }
        m
    }

    /// `owner`'s record of `rtype`: IN with the cache-flush bit, TTL 120.
    pub(crate) fn record(owner: &str, rtype: u16, rdata: &[u8]) -> Vec<u8> {
        let mut r = name(owner);
        r.extend_from_slice(&rtype.to_be_bytes());
        r.extend_from_slice(&[0x80, 0x01, 0, 0, 0, 120]);
        r.extend_from_slice(&u16::try_from(rdata.len()).unwrap().to_be_bytes());
        r.extend_from_slice(rdata);
        r
    }

    /// SRV rdata for port 631 on `target`.
    pub(crate) fn srv(target: &str) -> Vec<u8> {
        let mut rdata = vec![0, 0, 0, 0, 0x02, 0x77];
        rdata.extend(name(target));
        rdata
    }
}

/// Whole-datagram frames, as the egress builds one that fits the MTU, with identification 0.
pub(crate) mod frame {
    use std::net::{SocketAddrV4, SocketAddrV6};

    use crate::net::frame::{FrameError, LinkHeader, UdpFrames};
    use crate::net::mac::MacAddr;

    fn ipv4(
        link: LinkHeader,
        src: SocketAddrV4,
        dst: SocketAddrV4,
        ttl: u8,
        payload: &[u8],
        out: &mut [u8],
    ) -> Result<usize, FrameError> {
        UdpFrames::ipv4(link, src, dst, ttl, 0, payload, usize::MAX)?.write(0, out)
    }

    fn ipv6(
        link: LinkHeader,
        src: SocketAddrV6,
        dst: SocketAddrV6,
        hop_limit: u8,
        payload: &[u8],
        out: &mut [u8],
    ) -> Result<usize, FrameError> {
        UdpFrames::ipv6(link, src, dst, hop_limit, 0, payload, usize::MAX)?.write(0, out)
    }

    pub(crate) fn ethernet_ipv4_udp(
        dst_mac: MacAddr,
        src_mac: MacAddr,
        src: SocketAddrV4,
        dst: SocketAddrV4,
        ttl: u8,
        payload: &[u8],
        out: &mut [u8],
    ) -> Result<usize, FrameError> {
        let link = LinkHeader::Ethernet {
            dst: dst_mac,
            src: src_mac,
        };
        ipv4(link, src, dst, ttl, payload, out)
    }

    pub(crate) fn ethernet_ipv6_udp(
        dst_mac: MacAddr,
        src_mac: MacAddr,
        src: SocketAddrV6,
        dst: SocketAddrV6,
        hop_limit: u8,
        payload: &[u8],
        out: &mut [u8],
    ) -> Result<usize, FrameError> {
        let link = LinkHeader::Ethernet {
            dst: dst_mac,
            src: src_mac,
        };
        ipv6(link, src, dst, hop_limit, payload, out)
    }

    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    pub(crate) fn dlt_null_ipv4_udp(
        src: SocketAddrV4,
        dst: SocketAddrV4,
        ttl: u8,
        payload: &[u8],
        out: &mut [u8],
    ) -> Result<usize, FrameError> {
        ipv4(LinkHeader::DltNull, src, dst, ttl, payload, out)
    }

    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    pub(crate) fn dlt_null_ipv6_udp(
        src: SocketAddrV6,
        dst: SocketAddrV6,
        hop_limit: u8,
        payload: &[u8],
        out: &mut [u8],
    ) -> Result<usize, FrameError> {
        ipv6(LinkHeader::DltNull, src, dst, hop_limit, payload, out)
    }

    /// The bare datagram a Linux raw IP link carries.
    #[cfg(target_os = "linux")]
    pub(crate) fn ipv4_udp(
        src: SocketAddrV4,
        dst: SocketAddrV4,
        ttl: u8,
        payload: &[u8],
        out: &mut [u8],
    ) -> Result<usize, FrameError> {
        ipv4(LinkHeader::RawIp, src, dst, ttl, payload, out)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn ipv6_udp(
        src: SocketAddrV6,
        dst: SocketAddrV6,
        hop_limit: u8,
        payload: &[u8],
        out: &mut [u8],
    ) -> Result<usize, FrameError> {
        ipv6(LinkHeader::RawIp, src, dst, hop_limit, payload, out)
    }
}

/// The addresses fixtures give host interfaces: TEST-NET-3 (RFC 5737) and the IPv6 documentation
/// prefix (RFC 3849). The v4 /24 is cut into /29 slots; pairs number theirs from 1, the rest take
/// the fixed slots above them.
pub(crate) mod addr {
    use std::net::{Ipv4Addr, Ipv6Addr};

    const NET: [u8; 3] = [203, 0, 113];
    pub(crate) const LAST_PAIR_SLOT: u8 = 23;
    pub(crate) const DRAIN_SLOT: u8 = 24;
    #[cfg(target_os = "linux")]
    pub(crate) const VLAN_SLOT: u8 = 25;
    #[cfg(any(target_os = "freebsd", target_os = "linux"))]
    pub(crate) const WG_LINK_SLOT: u8 = 26;
    #[cfg(any(target_os = "freebsd", target_os = "linux"))]
    pub(crate) const WG_PEERS_SLOT: u8 = 27;
    #[cfg(target_os = "linux")]
    pub(crate) const TUN_PEERS_SLOT: u8 = 28;
    #[cfg(target_os = "linux")]
    pub(crate) const TUN_SOURCE_PEERS_SLOT: u8 = 29;
    #[cfg(target_os = "linux")]
    pub(crate) const TUN_STARTUP_SLOT: u8 = 30;
    #[cfg(target_os = "linux")]
    pub(crate) const TUN_SEARCH_SLOT: u8 = 31;

    /// Host `host` (1 to 6) of the /29 at `slot`.
    pub(crate) const fn v4(slot: u8, host: u8) -> Ipv4Addr {
        assert!(slot < 32 && host >= 1 && host <= 6, "outside the /29 plan");
        Ipv4Addr::new(NET[0], NET[1], NET[2], slot * 8 + host)
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn holds(addr: Ipv4Addr) -> bool {
        addr.octets()[..3] == NET
    }

    /// Host `host` of the /64 at `slot`.
    pub(crate) const fn v6(slot: u8, host: u16) -> Ipv6Addr {
        Ipv6Addr::new(0x2001, 0xdb8, 0, slot as u16, 0, 0, 0, host)
    }
}

/// Removes the fixture interfaces a killed test run left behind. Fixtures tag what they create with
/// the owning process, in the name on Linux and in the description on FreeBSD, whose cloners pick
/// the names. macOS feths take no tag: there every feth holding a plan address or a fixed unit
/// goes, a concurrent run's included.
pub(crate) mod sweep {
    use std::process::Command;
    use std::sync::Once;

    #[cfg(target_os = "linux")]
    use crate::interface::InterfaceName;

    #[cfg(any(target_os = "freebsd", target_os = "linux"))]
    const TAG: &str = "nft";

    /// The feth units bare fixtures name; pairs take kernel-assigned ones from 0.
    #[cfg(target_os = "macos")]
    pub(crate) const FIXED_FETH_UNITS: std::ops::RangeFrom<u16> = 900..;

    /// A Linux fixture interface's name: the tag, the owning pid, then `role`.
    #[cfg(target_os = "linux")]
    pub(crate) fn ifname_owned_by(pid: u32, role: &str) -> InterfaceName {
        format!("{TAG}{pid}{role}")
            .parse()
            .expect("a valid interface name")
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn ifname(role: &str) -> InterfaceName {
        ifname_owned_by(std::process::id(), role)
    }

    /// The command that tags the FreeBSD interface `name` with its owning pid.
    #[cfg(target_os = "freebsd")]
    pub(crate) fn tag_owned_by(name: &str, pid: u32) -> String {
        format!("ifconfig {name} description {TAG}{pid}")
    }

    #[cfg(target_os = "freebsd")]
    pub(crate) fn tag(name: &str) -> String {
        tag_owned_by(name, std::process::id())
    }

    /// [`run`], once per process: before its first fixture interface.
    pub(crate) fn once() {
        static SWEPT: Once = Once::new();
        SWEPT.call_once(run);
    }

    pub(crate) fn run() {
        for name in leftovers() {
            #[cfg(target_os = "linux")]
            let remove = ["ip", "link", "del", &name];
            #[cfg(any(target_os = "macos", target_os = "freebsd"))]
            let remove = ["ifconfig", &name, "destroy"];
            if Command::new(remove[0])
                .args(&remove[1..])
                .status()
                .is_ok_and(|status| status.success())
            {
                eprintln!("removed {name}, left by a killed test run");
            }
        }
    }

    #[cfg(target_os = "linux")]
    fn leftovers() -> Vec<String> {
        let Ok(entries) = std::fs::read_dir("/sys/class/net") else {
            return Vec::new();
        };
        entries
            .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
            .filter(|name| owner(name).is_some_and(|pid| !alive(pid)))
            .collect()
    }

    #[cfg(target_os = "linux")]
    fn owner(name: &str) -> Option<libc::pid_t> {
        let rest = name.strip_prefix(TAG)?;
        let digits = rest.find(|c: char| !c.is_ascii_digit())?;
        rest[..digits].parse().ok()
    }

    #[cfg(target_os = "freebsd")]
    fn leftovers() -> Vec<String> {
        blocks(&ifconfig())
            .into_iter()
            .filter(|(_, details)| {
                details.iter().any(|line| {
                    line.trim()
                        .strip_prefix("description: ")
                        .and_then(|description| description.strip_prefix(TAG))
                        .and_then(|pid| pid.parse().ok())
                        .is_some_and(|pid| !alive(pid))
                })
            })
            .map(|(name, _)| name.to_owned())
            .collect()
    }

    #[cfg(target_os = "macos")]
    fn leftovers() -> Vec<String> {
        fixture_feths(&ifconfig())
            .into_iter()
            .map(str::to_owned)
            .collect()
    }

    /// The fixture feths in an `ifconfig` listing.
    #[cfg(target_os = "macos")]
    fn fixture_feths(listing: &str) -> Vec<&str> {
        let planned = |line: &&str| {
            line.trim()
                .strip_prefix("inet ")
                .and_then(|rest| rest.split_whitespace().next())
                .and_then(|addr| addr.parse().ok())
                .is_some_and(super::addr::holds)
        };
        blocks(listing)
            .into_iter()
            .filter(|(name, details)| {
                name.strip_prefix("feth").is_some_and(|unit| {
                    unit.parse()
                        .is_ok_and(|unit| FIXED_FETH_UNITS.contains(&unit))
                        || details.iter().any(planned)
                })
            })
            .map(|(name, _)| name)
            .collect()
    }

    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    fn ifconfig() -> String {
        Command::new("ifconfig")
            .output()
            .map(|output| String::from_utf8_lossy(&output.stdout).into_owned())
            .unwrap_or_default()
    }

    /// Each interface in an `ifconfig` listing with the lines that follow its header.
    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    fn blocks(listing: &str) -> Vec<(&str, Vec<&str>)> {
        let mut blocks: Vec<(&str, Vec<&str>)> = Vec::new();
        for line in listing.lines() {
            if line.starts_with(char::is_whitespace) {
                if let Some((_, details)) = blocks.last_mut() {
                    details.push(line);
                }
            } else if let Some((name, _)) = line.split_once(": flags=") {
                blocks.push((name, Vec::new()));
            }
        }
        blocks
    }

    #[cfg(any(target_os = "freebsd", target_os = "linux"))]
    fn alive(pid: libc::pid_t) -> bool {
        // SAFETY: signal 0 delivers nothing; it only checks that the process exists.
        let found = unsafe { libc::kill(pid, 0) } == 0;
        found || std::io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
    }

    #[cfg(test)]
    mod tests {
        #[cfg(target_os = "macos")]
        #[test]
        fn the_macos_sweep_takes_only_fixture_feths() {
            let listing = "\
feth0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tether 7a:00:00:00:00:01
\tinet 203.0.113.9 netmask 0xfffffff8 broadcast 203.0.113.15
feth1: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tinet 192.168.7.2 netmask 0xffffff00 broadcast 192.168.7.255
feth900: flags=8802<BROADCAST,SIMPLEX,MULTICAST> mtu 1500
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tinet 203.0.113.1 netmask 0xffffff00 broadcast 203.0.113.255
";
            assert_eq!(super::fixture_feths(listing), ["feth0", "feth900"]);
        }
    }
}

/// A tun device attached to this process: its kernel side is a raw IP link, `far_end` the other
/// side, where a packet written arrives on the link and one sent on the link comes out. Gone
/// when the file closes. For the raw IP link tests.
#[cfg(target_os = "linux")]
pub(crate) struct Tun {
    pub(crate) far_end: std::fs::File,
    pub(crate) name: InterfaceName,
}

#[cfg(target_os = "linux")]
impl Tun {
    /// `None`, with a note, where the test can't run: no root, no `/dev/net/tun`, or a kernel
    /// (user-mode QEMU) that refuses the attach.
    pub(crate) fn create() -> Option<Self> {
        use std::os::fd::AsRawFd;

        // A `%d` template asks for a kernel-assigned name, written back by the ioctl.
        const TEMPLATE: &[u8] = b"nftun%d";
        // SAFETY: geteuid takes no arguments and cannot fail.
        if unsafe { libc::geteuid() } != 0 {
            skip(Capability::Tun, "creating a tun device requires root");
            return None;
        }
        let far_end = match std::fs::File::options()
            .read(true)
            .write(true)
            .open("/dev/net/tun")
        {
            Ok(file) => file,
            Err(e) => {
                skip(Capability::Tun, format_args!("/dev/net/tun: {e}"));
                return None;
            }
        };
        // SAFETY: an all-zero `ifreq` is valid (a zeroed name and union).
        let mut ifr: libc::ifreq = unsafe { core::mem::zeroed() };
        // SAFETY: the template fits `ifr_name` with the terminator the zeroed `ifr` provides.
        unsafe {
            std::ptr::copy_nonoverlapping(
                TEMPLATE.as_ptr(),
                ifr.ifr_name.as_mut_ptr().cast::<u8>(),
                TEMPLATE.len(),
            );
        }
        ifr.ifr_ifru.ifru_flags =
            libc::c_short::try_from(libc::IFF_TUN | libc::IFF_NO_PI).expect("tun flags fit");
        // SAFETY: TUNSETIFF reads the flags and name template, and writes the name back.
        if unsafe { libc::ioctl(far_end.as_raw_fd(), libc::TUNSETIFF, &raw mut ifr) } < 0 {
            skip(
                Capability::Tun,
                format_args!("TUNSETIFF: {}", std::io::Error::last_os_error()),
            );
            return None;
        }
        // SAFETY: the kernel wrote a NUL-terminated name into `ifr_name`.
        let name: InterfaceName = unsafe { std::ffi::CStr::from_ptr(ifr.ifr_name.as_ptr()) }
            .to_string_lossy()
            .parse()
            .expect("the kernel assigned a valid name");
        let up = std::process::Command::new("ip")
            .args(["link", "set", "dev", &name, "up"])
            .status()
            .is_ok_and(|status| status.success());
        if !up {
            skip(
                Capability::Tun,
                format_args!("cannot bring {name} up (no ip(8)?)"),
            );
            return None;
        }
        Some(Self { far_end, name })
    }

    /// Give the device an address, `cidr` as `ip address add` takes it. IPv6 skips duplicate
    /// address detection, so the address is usable at once.
    pub(crate) fn add_address(&self, cidr: &str) -> bool {
        let mut args = vec!["address", "add", cidr, "dev", &self.name];
        if cidr.contains(':') {
            args.push("nodad");
        }
        std::process::Command::new("ip")
            .args(args)
            .status()
            .is_ok_and(|status| status.success())
    }

    /// The next packet out of the far end, or `None` once `deadline` passes.
    pub(crate) fn next_packet(
        &self,
        deadline: std::time::Instant,
    ) -> std::io::Result<Option<Vec<u8>>> {
        use std::io::Read as _;
        use std::os::fd::AsRawFd;

        let Some(left) = deadline.checked_duration_since(std::time::Instant::now()) else {
            return Ok(None);
        };
        let mut pfd = libc::pollfd {
            fd: self.far_end.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let timeout = libc::c_int::try_from(left.as_millis()).unwrap_or(libc::c_int::MAX);
        // SAFETY: one `pollfd`, as declared.
        match unsafe { libc::poll(&raw mut pfd, 1, timeout) } {
            0 => return Ok(None),
            n if n < 0 => return Err(std::io::Error::last_os_error()),
            _ => {}
        }
        // One packet per read (`IFF_NO_PI`: no header).
        let mut buf = [0u8; crate::net::MAX_FRAME_LEN];
        let n = (&self.far_end).read(&mut buf)?;
        Ok(Some(buf[..n].to_vec()))
    }

    /// Whether a packet equal to `want` comes out of the far end within two seconds.
    pub(crate) fn read_until(&self, want: &[u8]) -> std::io::Result<bool> {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while let Some(packet) = self.next_packet(deadline)? {
            if packet == want {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

/// A capture from `testdata/wsd` (see its README), as `(file name, bytes)`.
macro_rules! wsd_capture {
    ($name:literal) => {
        (
            $name,
            &include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/wsd/", $name))[..],
        )
    };
}
pub(crate) use wsd_capture;

#[cfg(test)]
mod tests {
    use super::*;

    // Forces the parse on every lane, so a misspelled name fails even where nothing skips.
    #[test]
    fn require_list_parses() {
        required_capabilities();
    }
}
