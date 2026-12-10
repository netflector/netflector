//! Interface-pair tests: inject through the production build/send path on one end of a connected
//! virtual pair and observe on the other, so the capture backend, frame builders, per-scope source
//! selection, and multicast joins run against a real non-loopback interface. The pair fixture is
//! the only platform-specific piece (veth on Linux, feth on macOS, epair on FreeBSD); the tests are
//! shared. Interface creation needs root, so every test skips with a note otherwise: run with
//! `sudo cargo test pair_` (or a container with `NET_ADMIN`).

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
#[cfg(target_os = "linux")]
use std::num::NonZeroU32;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::process::Command;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use crate::capture::{Capture, Read};
use crate::interface::{Interface, InterfaceAddresses, InterfaceName, Ipv6Scope, if_index};
use crate::net::MAX_FRAME_LEN;
use crate::net::packet::{Packet, Parsed};
use crate::reactor::Reactor;
use crate::reflector::{Delivery, Emit, NoRewrite, ReplyRewrite, SimpleReflector, Verdict};
use crate::sys::setsockopt;
#[cfg(target_os = "linux")]
use crate::sys::sockaddr_for;
use crate::test_support::{
    Capability, ReplaceRewrite, addr, open_capture, open_interface, skip, sweep,
};

use super::datagram::{DatagramSource, build_udp, ethernet_dst};
use super::interface_table::{InterfaceTable, Presence, Step};
use super::lifecycle::InterfaceLifecycle;
use super::multicast::tests::{BEST_EFFORT, REQUIRED};
use super::multicast::{Gone, JoinError, Memberships, Target, Wait};
use super::reassembly::Reassembler;
use super::{CaptureKey, MessageType, Outcome, PacketDispatcher, PacketHandler};

const INJECT_SRC_PORT: u16 = 40000;
const INJECT_DST_PORT: u16 = 40009;
const WAIT_BUDGET: Duration = Duration::from_secs(3);
const POLL_SLICE: Duration = Duration::from_millis(50);
/// Run `command` through the shell, succeeding only on exit 0; output is discarded.
fn run(command: &str) -> bool {
    Command::new("sh")
        .args(["-ec", command])
        .output()
        .is_ok_and(|output| output.status.success())
}

/// Run `command` and return its trimmed stdout, or `None` on failure or empty output. Captures
/// the interface name `ifconfig feth/epair create` prints.
#[cfg(any(target_os = "macos", target_os = "freebsd"))]
fn run_capture(command: &str) -> Option<String> {
    let output = Command::new("sh").args(["-ec", command]).output().ok()?;
    if !output.status.success() {
        return None;
    }
    let name = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    (!name.is_empty()).then_some(name)
}

/// Serializes the pair tests' interface create/destroy. They run in parallel and the feth/epair
/// fixtures take kernel-assigned names, so one test's destroy frees a name a parallel test's
/// create-by-name (in [`recreate`](InterfacePair::recreate)) then collides with. One creator at a
/// time keeps the naming deterministic. Poison is ignored: a panicking test must not wedge the rest.
static PAIR_LOCK: Mutex<()> = Mutex::new(());

/// A connected virtual-interface pair for the test's lifetime. `create` returns `None` (with a
/// skip note) without root or when the platform tooling refuses; `Drop` destroys only interfaces
/// this fixture created.
struct InterfacePair {
    inject: InterfaceName,
    receive: InterfaceName,
    /// This pair's slot in the per-pair address plan.
    subnet: u8,
}

// The address plan. Pairs run concurrently in one network stack (there is no namespace), so
// every pair gets its own v4 slot and v6 prefix, keyed by `subnet`: an address shared between
// pairs would make the observer's join-by-address ambiguous and the source asserts unstable.
// The link-locals can repeat -- `fe80::` is scoped per link by definition.
impl InterfacePair {
    fn inject_v4(&self) -> Ipv4Addr {
        addr::v4(self.subnet, 1)
    }
    fn receive_v4(&self) -> Ipv4Addr {
        addr::v4(self.subnet, 2)
    }
    fn inject_routable_v6(&self) -> Ipv6Addr {
        addr::v6(self.subnet, 1)
    }
}

impl InterfacePair {
    fn create() -> Option<Self> {
        use std::sync::atomic::{AtomicU8, Ordering};
        static NEXT_SUBNET: AtomicU8 = AtomicU8::new(1);
        if !can_create_interfaces() {
            return None;
        }
        // Held through create + settle so no parallel pair test creates an interface concurrently
        // (see PAIR_LOCK); released when this returns, before the test body runs.
        let _serialize = PAIR_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
        let subnet = NEXT_SUBNET.fetch_add(1, Ordering::Relaxed);
        assert!(
            subnet <= addr::LAST_PAIR_SLOT,
            "the address plan has no slot left"
        );
        let pair = Self::create_platform(subnet)?;
        pair.settle();
        Some(pair)
    }

    /// Wait until both ends are up+running with their address plans resolved. A pair we just
    /// created as root not coming up is an anomaly, not a missing precondition -- it must fail
    /// the test (the panic unwinds through Drop, so the interfaces are still torn down), never
    /// skip it. Needed because a fresh pair drops frames until the carrier settles (with no
    /// retransmit), and manually-assigned v6 addresses are tentative until DAD completes (the
    /// resolver filters unusable ones). Tests can then open interfaces and use addresses
    /// without per-test settling logic.
    fn settle(&self) {
        let deadline = Instant::now() + WAIT_BUDGET;
        while !(link_running(&self.inject) && link_running(&self.receive))
            && Instant::now() < deadline
        {
            std::thread::sleep(POLL_SLICE);
        }
        assert!(
            link_running(&self.inject) && link_running(&self.receive),
            "{}/{} not up+running after {WAIT_BUDGET:?}",
            self.inject,
            self.receive
        );
        let (mut inject, _) = open_interface(&self.inject).expect("resolve the inject interface");
        assert!(
            wait_for_source(&mut inject, |iface| {
                iface.addrs.has_v4()
                    && iface
                        .addrs
                        .v6(Ipv6Scope::LinkLocal)
                        .is_some_and(|addr| addr.is_unicast_link_local())
                    && iface
                        .addrs
                        .v6(Ipv6Scope::Routable)
                        .is_some_and(|addr| !addr.is_unicast_link_local())
            }),
            "{} never resolved its v4 + link-local + routable v6 plan",
            self.inject
        );
        let (mut receive, _) =
            open_interface(&self.receive).expect("resolve the receive interface");
        assert!(
            wait_for_source(&mut receive, |iface| iface.addrs.has_v4()
                && iface.addrs.has_v6()),
            "{} never resolved its v4 + link-local plan",
            self.receive
        );
    }

    /// Destroy and recreate the pair's interfaces under the same names -- fresh kernel identities,
    /// as an operator's `PPPoE` reconnect or bridge rebuild would produce -- then reconfigure and
    /// settle. Panics on failure, like [`settle`](Self::settle): the pair was created, configured,
    /// and brought up once already, so the tooling and privileges are known good; a relink or
    /// reconfigure that fails now is an anomaly to surface, not a precondition to skip on.
    fn recreate(&self) {
        // Serialize against every other pair test's create/recreate (see PAIR_LOCK): the destroy
        // here frees a kernel-assigned name that a concurrent create-by-name would otherwise grab.
        let _serialize = PAIR_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
        assert!(
            self.relink() && self.configure(),
            "recreating {}/{} failed after a successful create",
            self.inject,
            self.receive
        );
        self.settle();
    }

    /// Read back: macOS ifconfig exits 0 on a refused MTU.
    fn set_mtu(&self, mtu: usize) -> bool {
        [&self.inject, &self.receive].into_iter().all(|name| {
            #[cfg(target_os = "linux")]
            let command = format!("ip link set {name} mtu {mtu}");
            #[cfg(any(target_os = "macos", target_os = "freebsd"))]
            let command = format!("ifconfig {name} mtu {mtu}");
            run(&command)
                && open_interface(name).is_ok_and(|(iface, _)| iface.mtu == u32::try_from(mtu).ok())
        })
    }

    /// Linux: veth names are caller-chosen, so derive them from the pid and a counter -- unique
    /// against other processes and against this process's concurrently-running tests.
    #[cfg(target_os = "linux")]
    fn create_platform(subnet: u8) -> Option<Self> {
        let inject = sweep::ifname(&format!("p{subnet}a"));
        let receive = sweep::ifname(&format!("p{subnet}b"));
        if !run(&format!(
            "ip link add {inject} type veth peer name {receive}"
        )) {
            skip(Capability::Pair, "could not create a veth pair");
            return None;
        }
        let pair = Self {
            inject,
            receive,
            subnet,
        }; // Drop cleans up from here on
        if !pair.configure() {
            skip(Capability::Pair, "could not configure the veth pair");
            return None;
        }
        Some(pair)
    }

    /// Assign the pair's address plan and bring both ends up. Manual link-locals with nodad so
    /// both ends are usable immediately, no DAD wait.
    #[cfg(target_os = "linux")]
    fn configure(&self) -> bool {
        run(&format!(
            "ip addr add {}/29 dev {}",
            self.inject_v4(),
            self.inject
        )) && run(&format!(
            "ip -6 addr add fe80::1/64 dev {} nodad",
            self.inject
        )) && run(&format!(
            "ip -6 addr add {}/64 dev {} nodad",
            self.inject_routable_v6(),
            self.inject
        )) && run(&format!(
            "ip addr add {}/29 dev {}",
            self.receive_v4(),
            self.receive
        )) && run(&format!(
            "ip -6 addr add fe80::2/64 dev {} nodad",
            self.receive
        )) && run(&format!("ip link set {} up", self.inject))
            && run(&format!("ip link set {} up", self.receive))
            // Both ends sit in one stack, so every wire-crossing v4 packet carries a local
            // source address, and Linux's fib_validate_source drops those as martians before
            // socket delivery (tcpdump still sees them below IP). accept_local admits them;
            // the BSDs have no such gate. It is an ORCONF sysctl (conf/all OR conf/<iface>), so
            // a preset conf/all already covers every interface, including ones created later:
            // skip the per-interface write then, since it needs a writable /proc/sys, which
            // docker mounts read-only (docker_test.sh presets `all` via --sysctl instead of
            // unmasking /proc).
            && (Self::accept_local_preset()
                || (run(&format!(
                    "echo 1 > /proc/sys/net/ipv4/conf/{}/accept_local",
                    self.inject
                )) && run(&format!(
                    "echo 1 > /proc/sys/net/ipv4/conf/{}/accept_local",
                    self.receive
                ))))
    }

    /// Whether `net.ipv4.conf.all.accept_local` is already 1. Reading /proc/sys works even where
    /// writing it doesn't, so this lets a caller preset the ORCONF `all` knob out of band (the
    /// docker dev container does, via `--sysctl`) and keep /proc/sys read-only.
    #[cfg(target_os = "linux")]
    fn accept_local_preset() -> bool {
        std::fs::read_to_string("/proc/sys/net/ipv4/conf/all/accept_local")
            .is_ok_and(|value| value.trim() == "1")
    }

    /// Destroy the pair and recreate it under the same names (deleting one veth end removes
    /// both; the names are caller-chosen, so the re-add reuses them).
    #[cfg(target_os = "linux")]
    fn relink(&self) -> bool {
        run(&format!("ip link del {}", self.inject))
            && run(&format!(
                "ip link add {} type veth peer name {}",
                self.inject, self.receive
            ))
    }

    /// macOS: feth units are kernel-assigned (`ifconfig feth create` prints the name), so two
    /// creations never collide with an existing interface or a concurrent test.
    #[cfg(target_os = "macos")]
    fn create_platform(subnet: u8) -> Option<Self> {
        let Some(inject) = run_capture("ifconfig feth create") else {
            skip(Capability::Pair, "could not create a feth");
            return None;
        };
        let Some(receive) = run_capture("ifconfig feth create") else {
            run(&format!("ifconfig {inject} destroy"));
            skip(Capability::Pair, "could not create the second feth");
            return None;
        };
        let pair = Self {
            inject: inject.parse().expect("the kernel assigned a valid name"),
            receive: receive.parse().expect("the kernel assigned a valid name"),
            subnet,
        }; // Drop cleans up from here on
        if !pair.configure() {
            skip(Capability::Pair, "could not configure the feth pair");
            return None;
        }
        Some(pair)
    }

    /// Peer the two feths, assign the pair's address plan, and bring both ends up. feth has no
    /// automatic IPv6 link-local, so assign one on each end explicitly.
    #[cfg(target_os = "macos")]
    fn configure(&self) -> bool {
        run(&format!("ifconfig {} peer {}", self.inject, self.receive))
            && run(&format!(
                "ifconfig {} inet {}/29 up",
                self.inject,
                self.inject_v4()
            ))
            && run(&format!(
                "ifconfig {} inet6 fe80::1 prefixlen 64",
                self.inject
            ))
            && run(&format!(
                "ifconfig {} inet6 {} prefixlen 64",
                self.inject,
                self.inject_routable_v6()
            ))
            && run(&format!("ifconfig {} up", self.receive))
            && run(&format!(
                "ifconfig {} inet {}/29",
                self.receive,
                self.receive_v4()
            ))
            && run(&format!(
                "ifconfig {} inet6 fe80::2 prefixlen 64",
                self.receive
            ))
    }

    /// Destroy both feths and recreate them under the same names: a specific unit can be
    /// created by naming it (`ifconfig fethN create`), unlike the first create, which lets
    /// the kernel pick.
    #[cfg(target_os = "macos")]
    fn relink(&self) -> bool {
        run(&format!("ifconfig {} destroy", self.inject))
            && run(&format!("ifconfig {} destroy", self.receive))
            && run(&format!("ifconfig {} create", self.inject))
            && run(&format!("ifconfig {} create", self.receive))
    }

    /// FreeBSD: `ifconfig epair create` mints a connected pair and prints the `a` end; the peer
    /// is the same name with a trailing `b`. Destroying the `a` end removes both.
    #[cfg(target_os = "freebsd")]
    fn create_platform(subnet: u8) -> Option<Self> {
        let Some(inject) = run_capture("ifconfig epair create") else {
            skip(Capability::Pair, "could not create an epair");
            return None;
        };
        if !inject.ends_with('a') {
            run(&format!("ifconfig {inject} destroy"));
            skip(
                Capability::Pair,
                format_args!("unexpected epair name {inject}"),
            );
            return None;
        }
        let receive = format!("{}b", &inject[..inject.len() - 1]);
        let pair = Self {
            inject: inject.parse().expect("the kernel assigned a valid name"),
            receive: receive.parse().expect("the kernel assigned a valid name"),
            subnet,
        }; // Drop cleans up from here on
        if !pair.configure() {
            skip(Capability::Pair, "could not configure the epair");
            return None;
        }
        Some(pair)
    }

    /// Tag the pair, assign its address plan and bring both ends up.
    #[cfg(target_os = "freebsd")]
    fn configure(&self) -> bool {
        run(&sweep::tag(&self.inject))
            && run(&format!(
                "ifconfig {} inet {}/29 up",
                self.inject,
                self.inject_v4()
            ))
            && run(&format!(
                "ifconfig {} inet6 fe80::1 prefixlen 64",
                self.inject
            ))
            && run(&format!(
                "ifconfig {} inet6 {} prefixlen 64",
                self.inject,
                self.inject_routable_v6()
            ))
            && run(&format!("ifconfig {} up", self.receive))
            && run(&format!(
                "ifconfig {} inet {}/29",
                self.receive,
                self.receive_v4()
            ))
            && run(&format!(
                "ifconfig {} inet6 fe80::2 prefixlen 64",
                self.receive
            ))
    }

    /// Destroy the epair (removing both ends) and recreate it under the same names: the
    /// cloner accepts a specific unit (`ifconfig epairN create` mints `epairNa`+`epairNb`),
    /// unlike the first create, which lets the kernel pick.
    #[cfg(target_os = "freebsd")]
    fn relink(&self) -> bool {
        let base = &self.inject[..self.inject.len() - 1]; // "epairNa" -> "epairN"
        run(&format!("ifconfig {} destroy", self.inject)) && run(&format!("ifconfig {base} create"))
    }
}

impl Drop for InterfacePair {
    fn drop(&mut self) {
        #[cfg(target_os = "linux")]
        run(&format!("ip link del {}", self.inject)); // removes both ends
        #[cfg(target_os = "macos")]
        {
            run(&format!("ifconfig {} destroy", self.inject));
            run(&format!("ifconfig {} destroy", self.receive));
        }
        #[cfg(target_os = "freebsd")]
        run(&format!("ifconfig {} destroy", self.inject)); // removes both ends
    }
}

/// A freshly created interface, down and with no address of either family. `Drop` destroys it.
struct BareInterface {
    name: InterfaceName,
}

impl BareInterface {
    /// `unit` names the macOS feth: each test keeps its own, because a destroyed feth's name gets
    /// the same kernel interface back, with what it last held, including memberships
    /// mDNSResponder took. Linux and FreeBSD name theirs by process and kernel.
    fn create(unit: u16) -> Option<Self> {
        if !can_create_interfaces() {
            return None;
        }
        let Some(name) = Self::create_platform(unit) else {
            skip(Capability::Pair, "could not create an interface");
            return None;
        };
        Some(Self {
            name: name.parse().expect("the kernel assigned a valid name"),
        })
    }

    #[cfg(target_os = "linux")]
    fn create_platform(_unit: u16) -> Option<String> {
        let name = sweep::ifname("b");
        run(&format!("ip link add {name} type veth peer name {name}p")).then(|| name.to_string())
    }

    #[cfg(target_os = "macos")]
    fn create_platform(unit: u16) -> Option<String> {
        assert!(
            sweep::FIXED_FETH_UNITS.contains(&unit),
            "feth{unit} is not a fixed unit"
        );
        let name = format!("feth{unit}");
        run(&format!("ifconfig {name} create")).then_some(name)
    }

    #[cfg(target_os = "freebsd")]
    fn create_platform(_unit: u16) -> Option<String> {
        let name = run_capture("ifconfig epair create")?;
        run(&sweep::tag(&name));
        Some(name)
    }

    /// macOS joins a group only on an interface with the group's address family attached, which
    /// an address does and its removal leaves in place.
    #[cfg(target_os = "macos")]
    fn attach_families(&self) -> bool {
        let name = &self.name;
        run(&format!(
            "ifconfig {name} inet 192.0.2.1/32 && ifconfig {name} inet 192.0.2.1 -alias && \
             ifconfig {name} inet6 fe80::1 prefixlen 64 && \
             for a in $(ifconfig {name} | awk '$1 == \"inet6\" {{ sub(/%.*/, \"\", $2); print $2 }}'); \
             do ifconfig {name} inet6 \"$a\" -alias; done"
        ))
    }

    fn destroy(&self) {
        #[cfg(target_os = "linux")]
        run(&format!("ip link del {}", self.name));
        #[cfg(any(target_os = "macos", target_os = "freebsd"))]
        run(&format!("ifconfig {} destroy", self.name));
    }
}

impl Drop for BareInterface {
    fn drop(&mut self) {
        self.destroy();
    }
}

#[cfg(any(target_os = "freebsd", target_os = "linux"))]
#[test]
fn the_sweep_removes_a_dead_process_interface_and_keeps_a_live_one() {
    if !can_create_interfaces() {
        return;
    }
    let _serialize = PAIR_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let mut child = Command::new("true").spawn().expect("spawn true");
    child.wait().expect("reap true");
    let left = plant_owned_by(child.id());
    let kept = plant_owned_by(std::process::id());
    sweep::run();
    let (left_gone, kept_there) = (if_index(&left).is_none(), if_index(&kept).is_some());
    for name in [&left, &kept] {
        #[cfg(target_os = "linux")]
        run(&format!("ip link del {name}"));
        #[cfg(target_os = "freebsd")]
        run(&format!("ifconfig {name} destroy"));
    }
    assert!(left_gone, "the sweep left {left}, whose owner is dead");
    assert!(kept_there, "the sweep removed {kept}, whose owner runs");
}

#[cfg(target_os = "linux")]
fn plant_owned_by(pid: u32) -> InterfaceName {
    let name = sweep::ifname_owned_by(pid, "s");
    assert!(
        run(&format!("ip link add {name} type veth peer name {name}p")),
        "could not create {name}"
    );
    name
}

#[cfg(target_os = "freebsd")]
fn plant_owned_by(pid: u32) -> InterfaceName {
    let name = run_capture("ifconfig epair create").expect("create an epair");
    assert!(
        run(&sweep::tag_owned_by(&name, pid)),
        "could not tag {name}"
    );
    name.parse().expect("the kernel assigned a valid name")
}

/// Root; skips with a note otherwise.
fn can_create_interfaces() -> bool {
    // SAFETY: geteuid takes no arguments and cannot fail.
    if unsafe { libc::geteuid() } != 0 {
        skip(Capability::Pair, "interface creation requires root");
        return false;
    }
    sweep::once();
    true
}

/// True once `name` is administratively up with a running link layer. `getifaddrs` is portable
/// across all three platforms and the flags repeat on each of an interface's entries, so one
/// matching entry suffices.
fn link_running(name: &InterfaceName) -> bool {
    let mut addrs: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs fills a heap-allocated list; freed below with freeifaddrs.
    if unsafe { libc::getifaddrs(&raw mut addrs) } != 0 {
        return false;
    }
    let mut running = false;
    let mut cursor = addrs;
    while !cursor.is_null() {
        // SAFETY: `cursor` walks the list getifaddrs returned; entries stay valid until the
        // freeifaddrs below.
        let entry = unsafe { &*cursor };
        if !entry.ifa_name.is_null() {
            // SAFETY: ifa_name is a NUL-terminated string owned by the list.
            let ifa_name = unsafe { std::ffi::CStr::from_ptr(entry.ifa_name) };
            if ifa_name.to_bytes() == name.as_bytes() {
                let up_and_running =
                    libc::IFF_UP.cast_unsigned() | libc::IFF_RUNNING.cast_unsigned();
                running = entry.ifa_flags & up_and_running == up_and_running;
                break;
            }
        }
        cursor = entry.ifa_next;
    }
    // SAFETY: `addrs` came from getifaddrs and is freed exactly once.
    unsafe { libc::freeifaddrs(addrs) };
    running
}

/// Re-resolve `iface` until `ready` holds, waiting out IPv6 DAD (a freshly-assigned address is
/// briefly tentative and filtered from resolution). False if the budget elapses.
fn wait_for_source(iface: &mut Interface, ready: impl Fn(&Interface) -> bool) -> bool {
    let deadline = Instant::now() + WAIT_BUDGET;
    loop {
        if ready(iface) {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(POLL_SLICE);
        if let Some(ifindex) = if_index(&iface.name) {
            iface.refresh(ifindex).ok();
        }
    }
}

/// A parsed frame copied out of the capture's reused buffer, so assertions outlive the read.
struct CapturedDatagram {
    source: SocketAddr,
    dest: SocketAddr,
    payload: Vec<u8>,
}

/// Drain `peer` until it captures the datagram injected by this test (matched by source port and
/// destination address) or the budget runs out -- interfaces carry unrelated traffic too.
fn capture_injected(peer: &mut Capture, dest: IpAddr) -> io::Result<Option<CapturedDatagram>> {
    let link = peer.link_type();
    let deadline = Instant::now() + WAIT_BUDGET;
    while Instant::now() < deadline {
        match peer.next_frame()? {
            Some(Read::Oversized) => {}
            Some(Read::Frame(frame)) => {
                let Ok(Parsed::Datagram(packet)) = Parsed::parse(link, frame) else {
                    continue; // unrelated non-UDP, fragmented or malformed traffic
                };
                if packet.source.port() == INJECT_SRC_PORT && packet.dest.ip() == dest {
                    return Ok(Some(CapturedDatagram {
                        source: packet.source,
                        dest: packet.dest,
                        payload: packet.payload.to_vec(),
                    }));
                }
            }
            None => std::thread::sleep(POLL_SLICE),
        }
    }
    Ok(None)
}

/// Build a datagram with the production builder (the egress's own addresses and MAC, per-scope
/// v6 source) into `scratch`, returning its length.
fn build_injected(
    addrs: &InterfaceAddresses,
    injector: &Capture,
    dst: SocketAddr,
    payload: &[u8],
    scratch: &mut [u8],
) -> usize {
    build_udp(
        addrs,
        injector.link_type(),
        dst,
        ethernet_dst(dst.ip(), None).expect("broadcast/multicast destination"),
        DatagramSource::Egress {
            port: INJECT_SRC_PORT,
        },
        64,
        0,
        payload,
        usize::MAX,
    )
    .expect("plan the injected frame")
    .write(0, scratch)
    .expect("build the injected frame")
}

/// Inject a [`build_injected`] datagram through the production send path.
fn inject(
    addrs: &InterfaceAddresses,
    injector: &Capture,
    dst: SocketAddr,
    payload: &[u8],
) -> io::Result<()> {
    let mut scratch = [0u8; MAX_FRAME_LEN];
    let n = build_injected(addrs, injector, dst, payload, &mut scratch);
    injector.send(&scratch[..n])
}

/// [`inject`] with an 802.1Q tag carrying `tci` (PCP, DEI, VID) between the MACs and the
/// ethertype.
fn inject_tagged(
    addrs: &InterfaceAddresses,
    injector: &Capture,
    dst: SocketAddr,
    payload: &[u8],
    tci: u16,
) -> io::Result<()> {
    let mut scratch = [0u8; MAX_FRAME_LEN];
    let n = build_injected(addrs, injector, dst, payload, &mut scratch);
    let [tci_hi, tci_lo] = tci.to_be_bytes();
    let tagged = [
        &scratch[..12],
        &[0x81, 0x00, tci_hi, tci_lo],
        &scratch[12..n],
    ]
    .concat();
    injector.send(&tagged)
}

// Injects a broadcast on one end and captures it on the other: the send and capture backends,
// framing, and checksums against a real (non-loopback, Ethernet-framed) interface. The peer
// observes through a capture, not a UDP socket: the kernel drops an arriving IPv4 datagram whose
// source is one of the host's own addresses (a local martian), but a capture taps below IP.
#[test]
fn pair_injected_broadcast_is_captured_on_the_peer() -> io::Result<()> {
    let Some(pair) = InterfacePair::create() else {
        return Ok(());
    };
    let (iface, ifindex) = open_interface(&pair.inject)?;
    let injector = Capture::open(&iface, ifindex)?;
    let mut peer = open_capture(&pair.receive)?;

    let payload = b"pair-broadcast";
    let dst = SocketAddr::from((Ipv4Addr::BROADCAST, INJECT_DST_PORT));
    inject(&iface.addrs, &injector, dst, payload)?;

    let captured = capture_injected(&mut peer, dst.ip())?.expect("peer captured the broadcast");
    assert_eq!(captured.payload, payload);
    assert_eq!(captured.dest.port(), INJECT_DST_PORT);
    assert_eq!(captured.source.ip(), IpAddr::V4(pair.inject_v4()));
    Ok(())
}

// A frame tagged for VLAN 30 belongs to that VLAN's interface, not to a capture on the parent.
// Linux strips the tag before packet sockets see the frame, so only the filter can tell. The
// untagged control sent after it bounds the wait.
#[test]
fn pair_capture_drops_vlan_tagged_frames() -> io::Result<()> {
    let Some(pair) = InterfacePair::create() else {
        return Ok(());
    };
    let (iface, ifindex) = open_interface(&pair.inject)?;
    let injector = Capture::open(&iface, ifindex)?;
    let mut peer = open_capture(&pair.receive)?;
    let dst = SocketAddr::from((Ipv4Addr::BROADCAST, INJECT_DST_PORT));

    let tagged_payload = b"pair-vlan-30";
    inject_tagged(&iface.addrs, &injector, dst, tagged_payload, 30)?;
    let control_payload = b"pair-untagged";
    inject(&iface.addrs, &injector, dst, control_payload)?;

    loop {
        let captured =
            capture_injected(&mut peer, dst.ip())?.expect("peer captured the untagged control");
        assert_ne!(
            captured.payload, tagged_payload,
            "the capture on {} took a frame tagged for VLAN 30",
            pair.receive
        );
        if captured.payload == control_payload {
            return Ok(());
        }
    }
}

// A priority-tagged frame (VID 0) is the parent's untagged traffic with a priority attached:
// Linux, FreeBSD and macOS all deliver it to the parent's own sockets, so the capture takes it
// too.
#[test]
fn pair_capture_takes_priority_tagged_frames() -> io::Result<()> {
    let Some(pair) = InterfacePair::create() else {
        return Ok(());
    };
    let (iface, ifindex) = open_interface(&pair.inject)?;
    let injector = Capture::open(&iface, ifindex)?;
    let mut peer = open_capture(&pair.receive)?;
    let dst = SocketAddr::from((Ipv4Addr::BROADCAST, INJECT_DST_PORT));

    let payload = b"pair-priority-5";
    inject_tagged(&iface.addrs, &injector, dst, payload, 0xa000)?; // PCP 5, VID 0

    let captured =
        capture_injected(&mut peer, dst.ip())?.expect("peer captured the priority-tagged frame");
    assert_eq!(captured.payload, payload);
    assert_eq!(captured.source.ip(), IpAddr::V4(pair.inject_v4()));
    Ok(())
}

// A capture on a VLAN interface takes that VLAN's traffic: the kernel removes the tag before the
// VLAN device's own taps run.
#[cfg(target_os = "linux")]
#[test]
fn pair_capture_on_a_vlan_interface_takes_its_traffic() -> io::Result<()> {
    let Some(pair) = InterfacePair::create() else {
        return Ok(());
    };
    // Removed with their parents when the pair drops.
    let vlan = |parent: &InterfaceName, end: char, host: u8| -> InterfaceName {
        let name = sweep::ifname(&format!("v{}{end}", pair.subnet));
        assert!(
            run(&format!(
                "ip link add link {parent} name {name} type vlan id 10 && \
                 ip addr add {}/29 dev {name} && ip link set {name} up",
                addr::v4(addr::VLAN_SLOT, host)
            )),
            "could not create {name}"
        );
        name
    };
    let inject_if = vlan(&pair.inject, 'a', 1);
    let receive_if = vlan(&pair.receive, 'b', 2);
    let (iface, ifindex) = open_interface(&inject_if)?;
    let injector = Capture::open(&iface, ifindex)?;
    let mut peer = open_capture(&receive_if)?;

    let payload = b"pair-vlan-10";
    let dst = SocketAddr::from((Ipv4Addr::BROADCAST, INJECT_DST_PORT));
    inject(&iface.addrs, &injector, dst, payload)?;

    let captured = capture_injected(&mut peer, dst.ip())?
        .expect("the capture on the VLAN interface took its broadcast");
    assert_eq!(captured.payload, payload);
    Ok(())
}

// Interface recreation gives the name a fresh kernel identity, stranding the old capture:
// attached() flips false, rebind() re-attaches the same fd (Linux: bind(2) re-hooks the packet
// socket from its unregistered state; BSD: BIOCSETIF re-attaches the detached descriptor), and
// an injected broadcast proves delivery resumed end to end. This is the kernel-behavior
// verification the interface hot-swap recovery rests on.
#[test]
fn pair_capture_rebinds_after_interface_recreation() -> io::Result<()> {
    let Some(pair) = InterfacePair::create() else {
        return Ok(());
    };
    let mut peer = open_capture(&pair.receive)?;
    let index = if_index(&pair.receive).expect("receive ifindex");
    assert!(peer.attached(index), "a fresh capture reports attached");

    pair.recreate();
    let index = if_index(&pair.receive).expect("recreated receive ifindex");
    assert!(
        !peer.attached(index),
        "a capture on the destroyed interface reports detached"
    );

    peer.rebind(&open_interface(&pair.receive)?.0, index)?;
    assert!(
        peer.attached(index),
        "the re-bound capture reports attached"
    );

    // Delivery is live again: inject on the recreated far end, capture on the re-bound fd.
    let (iface, ifindex) = open_interface(&pair.inject)?;
    let injector = Capture::open(&iface, ifindex)?;
    let payload = b"pair-rebind";
    let dst = SocketAddr::from((Ipv4Addr::BROADCAST, INJECT_DST_PORT));
    inject(&iface.addrs, &injector, dst, payload)?;
    let captured =
        capture_injected(&mut peer, dst.ip())?.expect("the re-bound capture sees the broadcast");
    assert_eq!(captured.payload, payload);
    Ok(())
}

#[test]
fn a_drained_address_event_joins_a_group_due_its_retry() -> io::Result<()> {
    let Some(pair) = InterfacePair::create() else {
        return Ok(());
    };
    let mut lifecycle = InterfaceLifecycle::new();
    if lifecycle.monitor_fd().is_none() {
        skip(Capability::Monitor, "the interface monitor did not open");
        return Ok(());
    }
    let mut table = InterfaceTable::new();
    table.open_capture(&pair.receive)?;
    let key = table.find_or_add_interface(&pair.receive)?;
    table
        .test_memberships_mut(key)
        .test_fail("239.255.77.79".parse().unwrap(), Instant::now());
    // A subnet of its own: macOS announces an address only with the prefix route it adds, so an
    // alias inside a subnet the interface already holds comes with no RTM_NEWADDR.
    let address = addr::v4(addr::DRAIN_SLOT, 1);
    #[cfg(target_os = "linux")]
    let add = format!("ip addr add {address}/29 dev {}", pair.receive);
    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    let add = format!("ifconfig {} inet {address}/29 alias", pair.receive);
    assert!(run(&add), "could not add an address to {}", pair.receive);
    let deadline = Instant::now() + WAIT_BUDGET;
    while !table.test_memberships(key).test_all_joined() && Instant::now() < deadline {
        lifecycle.drain(&mut table, Instant::now());
        std::thread::sleep(POLL_SLICE);
    }
    assert!(
        table.test_memberships(key).test_all_joined(),
        "the drain joined the group on the address event"
    );
    Ok(())
}

#[test]
fn a_converge_leaves_a_recreated_interface_to_the_reconcile() -> io::Result<()> {
    let Some(pair) = InterfacePair::create() else {
        return Ok(());
    };
    let mut table = InterfaceTable::new();
    table.open_capture(&pair.receive)?;
    let key = table.find_or_add_interface(&pair.receive)?;
    let now = Instant::now();
    table
        .test_memberships_mut(key)
        .test_fail("224.0.0.251".parse().unwrap(), now);
    pair.recreate();
    assert_eq!(table.converge_all(now), Err(Gone));
    assert_eq!(
        table.next_join_retry(),
        Some(now),
        "no join was attempted on the stranded sockets"
    );
    Ok(())
}

// The interface table's own recovery, end to end against a real recreation, driving BOTH ends of
// the pair at once -- the path the periodic reconcile follows (the only detection macOS has, its
// recreated ifnet keeping the index). Both interfaces sit in the table with a capture each, and a
// baseline injection proves delivery works first. After the pair is destroyed and recreated under
// its names, a step re-binds BOTH entries: the name lookup or the captures' attached() probe, the
// half the unprivileged unit test leaves vacuous and the only one that fires when the index is
// reused, says each moved. The step re-attaches each fd in place and joins the groups on fresh
// sockets, and a second injection -- sent on the re-bound injector, observed on the re-bound
// receiver -- proves delivery resumed through the very captures that were stranded.
#[test]
fn pair_interface_table_recovers_after_interface_recreation() -> io::Result<()> {
    let Some(pair) = InterfacePair::create() else {
        return Ok(());
    };
    let mut table = InterfaceTable::new();
    let injector = table.open_capture(&pair.inject)?;
    let receiver = table.open_capture(&pair.receive)?;
    let receive_key = table.find_or_add_interface(&pair.receive)?;
    // Memberships on the receive side, for its rebuild to join again. Groups nothing else on the
    // host holds: the delivery below must hinge on this table's membership.
    for group in ["239.255.77.78", "ff02::78"] {
        table
            .join_on(
                receive_key,
                group.parse().unwrap(),
                BEST_EFFORT,
                Instant::now(),
            )
            .expect("the receive side joins");
    }
    for interface in table.interfaces() {
        assert!(
            matches!(table.step(interface, Instant::now()), Step::Kept),
            "a freshly-built table is healthy"
        );
    }

    // Baseline: delivery works through both captures before any recreation. The frame's source
    // addresses come from the table's own resolved copy of the inject interface -- no second open.
    let payload = b"pair-table-recover";
    let dst = SocketAddr::from((Ipv4Addr::BROADCAST, INJECT_DST_PORT));
    inject(
        table
            .egress_addrs(injector)
            .expect("the inject interface's addresses"),
        table
            .capture(injector)
            .expect("the injector capture is present"),
        dst,
        payload,
    )?;
    let mut receiver_cap = table
        .take(receiver)
        .expect("the receiver capture is present");
    assert!(
        capture_injected(&mut receiver_cap, dst.ip())?.is_some(),
        "delivery works before the recreation"
    );
    assert!(
        table.restore(receiver, receiver_cap),
        "restore the receiver for the recovery"
    );

    pair.recreate();

    // Both interfaces are stranded. On a reused index only the attached() probe catches it.
    for interface in table.interfaces() {
        let step = table.step(interface, Instant::now());
        assert!(
            matches!(step, Step::Bound { gone: false, .. }),
            "the recreated interface is bound again: {step:?}"
        );
        assert!(matches!(table.presence_of(interface), Presence::Present(_)));
    }
    assert!(
        table.test_memberships(receive_key).test_all_joined(),
        "the recreated interface holds its groups again"
    );

    // Delivery resumes through the very captures that were stranded: sent on the re-bound injector
    // (with the interface's re-resolved addresses, straight from the table), observed on the
    // re-bound receiver.
    inject(
        table
            .egress_addrs(injector)
            .expect("the re-bound inject interface's addresses"),
        table
            .capture(injector)
            .expect("the re-bound injector is present"),
        dst,
        payload,
    )?;
    let mut receiver_cap = table
        .take(receiver)
        .expect("the re-bound receiver is present");
    let captured = capture_injected(&mut receiver_cap, dst.ip())?
        .expect("delivery resumed after recovery, through both re-bound captures");
    assert_eq!(captured.payload, payload);

    // Linux hands a group datagram to a socket that never joined (IP_MULTICAST_ALL) only while the
    // arrival interface holds the membership. The BSDs deliver it only to a socket that joined.
    #[cfg(target_os = "linux")]
    {
        let listener = UdpSocket::bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)))?;
        listener.set_read_timeout(Some(WAIT_BUDGET))?;
        inject(
            table
                .egress_addrs(injector)
                .expect("the re-bound inject interface's addresses"),
            table
                .capture(injector)
                .expect("the re-bound injector is present"),
            SocketAddr::from((
                Ipv4Addr::new(239, 255, 77, 78),
                listener.local_addr()?.port(),
            )),
            payload,
        )?;
        let mut buffer = [0u8; 64];
        let (length, _) = listener
            .recv_from(&mut buffer)
            .expect("the recreated interface holds the group again");
        assert_eq!(&buffer[..length], payload);
    }
    Ok(())
}

// Injects an IPv6 multicast datagram and receives it on a real UDP socket joined on the peer:
// the kernel validates the UDP checksum before delivery (it silently drops a bad one), so this
// asserts the v6 checksum on the wire, which a capture-side check cannot.
#[test]
fn pair_injected_v6_multicast_reaches_a_joined_udp_socket() -> io::Result<()> {
    let Some(pair) = InterfacePair::create() else {
        return Ok(());
    };
    let (iface, ifindex) = open_interface(&pair.inject)?;
    let injector = Capture::open(&iface, ifindex)?;

    let receiver = UdpSocket::bind(SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)))?;
    let all_nodes = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);
    receiver.join_multicast_v6(
        &all_nodes,
        if_index(&pair.receive).expect("receive ifindex").get(),
    )?;
    receiver.set_read_timeout(Some(WAIT_BUDGET))?;
    let port = receiver.local_addr()?.port();

    let payload = b"pair-v6-multicast";
    inject(
        &iface.addrs,
        &injector,
        SocketAddr::from((all_nodes, port)),
        payload,
    )?;

    let mut buffer = [0u8; 64];
    let (length, _) = receiver.recv_from(&mut buffer)?;
    assert_eq!(&buffer[..length], payload);
    Ok(())
}

/// Inject a datagram fragmented at `mtu` through the production builder and send path.
fn inject_fragmented(
    addrs: &InterfaceAddresses,
    injector: &Capture,
    dst: SocketAddr,
    payload: &[u8],
    mtu: usize,
) -> io::Result<()> {
    let frames = build_udp(
        addrs,
        injector.link_type(),
        dst,
        ethernet_dst(dst.ip(), None).expect("broadcast/multicast destination"),
        DatagramSource::Egress {
            port: INJECT_SRC_PORT,
        },
        64,
        0x5eed,
        payload,
        mtu,
    )
    .expect("plan the injected frames");
    assert!(frames.count() > 1, "{} bytes fit one frame", payload.len());
    let mut scratch = [0u8; MAX_FRAME_LEN];
    for index in 0..frames.count() {
        let n = frames.write(index, &mut scratch).expect("build a fragment");
        injector.send(&scratch[..n])?;
    }
    Ok(())
}

// The peer's own IPv6 stack reassembles the fragments into one datagram for a UDP socket, so this
// holds the Fragment headers, offsets and checksum on the wire to a real kernel.
#[test]
fn pair_fragments_reassemble_in_the_peer_kernel() -> io::Result<()> {
    let Some(pair) = InterfacePair::create() else {
        return Ok(());
    };
    let (iface, ifindex) = open_interface(&pair.inject)?;
    let injector = Capture::open(&iface, ifindex)?;

    let receiver = UdpSocket::bind(SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)))?;
    let all_nodes = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);
    receiver.join_multicast_v6(
        &all_nodes,
        if_index(&pair.receive).expect("receive ifindex").get(),
    )?;
    receiver.set_read_timeout(Some(WAIT_BUDGET))?;
    let port = receiver.local_addr()?.port();

    let payload: Vec<u8> = (0..3000).map(|i| u8::try_from(i % 251).unwrap()).collect();
    let dst = SocketAddr::from((all_nodes, port));
    inject_fragmented(&iface.addrs, &injector, dst, &payload, 1280)?;

    let mut buffer = [0u8; 4096];
    let (length, _) = receiver.recv_from(&mut buffer)?;
    assert_eq!(&buffer[..length], payload);
    Ok(())
}

// Fragments of either family pass the peer's capture filter, and reassembly gives back the
// datagram that was sent.
#[test]
fn pair_captured_fragments_reassemble() -> io::Result<()> {
    let Some(pair) = InterfacePair::create() else {
        return Ok(());
    };
    let (iface, ifindex) = open_interface(&pair.inject)?;
    let injector = Capture::open(&iface, ifindex)?;
    let mut peer = open_capture(&pair.receive)?;
    let link = peer.link_type();
    let payload: Vec<u8> = (0..3000).map(|i| u8::try_from(i % 241).unwrap()).collect();

    for dst in [
        SocketAddr::from((Ipv4Addr::BROADCAST, INJECT_DST_PORT)),
        SocketAddr::from((Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1), INJECT_DST_PORT)),
    ] {
        inject_fragmented(&iface.addrs, &injector, dst, &payload, 1280)?;
        let mut reassembler = Reassembler::new();
        let deadline = Instant::now() + WAIT_BUDGET;
        let done = loop {
            assert!(
                Instant::now() < deadline,
                "no reassembled datagram to {dst}"
            );
            let Some(read) = peer.next_frame()? else {
                std::thread::sleep(POLL_SLICE);
                continue;
            };
            let Read::Frame(frame) = read else {
                continue;
            };
            let Ok(Parsed::Fragment(fragment)) = Parsed::parse(link, frame) else {
                continue;
            };
            if fragment.header.dest != dst.ip() {
                continue;
            }
            let ingress = CaptureKey::from_u64(0);
            if let Some(done) = reassembler.offer(ingress, &fragment, true, Instant::now()) {
                break done;
            }
        };
        let packet = done.packet().expect("a valid reassembled datagram");
        assert_eq!(packet.source.port(), INJECT_SRC_PORT);
        assert_eq!(packet.dest, dst);
        assert_eq!(packet.payload, payload);
    }
    Ok(())
}

// A frame filling a 9000-byte jumbo MTU crosses the pair unfragmented and the peer captures it
// whole, in either family.
#[test]
fn pair_captures_a_jumbo_frame_whole() -> io::Result<()> {
    const JUMBO_MTU: usize = 9000;
    let Some(pair) = InterfacePair::create() else {
        return Ok(());
    };
    // A feth refuses an MTU past this cap, which it copies at creation. Read only past the create's
    // root check: Miri can't spawn a process.
    #[cfg(target_os = "macos")]
    if let Some(cap) =
        run_capture("sysctl -n net.link.fake.max_mtu").and_then(|cap| cap.parse::<usize>().ok())
        && cap < JUMBO_MTU
    {
        skip(
            Capability::Pair,
            format_args!("feth takes at most a {cap}-byte MTU; raise net.link.fake.max_mtu"),
        );
        return Ok(());
    }
    assert!(
        pair.set_mtu(JUMBO_MTU),
        "{}/{} refused a {JUMBO_MTU}-byte MTU",
        pair.inject,
        pair.receive
    );
    let (iface, ifindex) = open_interface(&pair.inject)?;
    let injector = Capture::open(&iface, ifindex)?;
    let mut peer = open_capture(&pair.receive)?;

    for (dst, ip_header) in [
        (SocketAddr::from((Ipv4Addr::BROADCAST, INJECT_DST_PORT)), 20),
        (
            SocketAddr::from((Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1), INJECT_DST_PORT)),
            40,
        ),
    ] {
        let payload: Vec<u8> = (0..JUMBO_MTU - ip_header - 8)
            .map(|i| u8::try_from(i % 239).unwrap())
            .collect();
        inject(&iface.addrs, &injector, dst, &payload)?;
        let captured = capture_injected(&mut peer, dst.ip())?
            .unwrap_or_else(|| panic!("{} captured no jumbo datagram to {dst}", pair.receive));
        assert_eq!(captured.payload, payload);
    }
    Ok(())
}

// The per-scope IPv6 source selection on the wire: a site-local-scoped group is sourced from the
// pair's routable address, a link-local-scoped group from a link-local address, asserted on the
// frames the peer captures.
#[test]
fn pair_sources_v6_multicast_by_destination_scope() -> io::Result<()> {
    let Some(pair) = InterfacePair::create() else {
        return Ok(());
    };
    let (iface, ifindex) = open_interface(&pair.inject)?;
    let injector = Capture::open(&iface, ifindex)?;
    let mut peer = open_capture(&pair.receive)?;
    let payload = b"pair-scope";

    let site_group = Ipv6Addr::new(0xff05, 0, 0, 0, 0, 0, 0, 0x0c);
    inject(
        &iface.addrs,
        &injector,
        SocketAddr::from((site_group, INJECT_DST_PORT)),
        payload,
    )?;
    let site = capture_injected(&mut peer, IpAddr::V6(site_group))?
        .expect("captured the site-local-scoped datagram");
    assert_eq!(
        site.source.ip(),
        IpAddr::V6(pair.inject_routable_v6()),
        "ff05:: sourced from the routable address"
    );

    let link_group = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0x0c);
    inject(
        &iface.addrs,
        &injector,
        SocketAddr::from((link_group, INJECT_DST_PORT)),
        payload,
    )?;
    let link = capture_injected(&mut peer, IpAddr::V6(link_group))?
        .expect("captured the link-local-scoped datagram");
    // Class, not identity: the kernel may auto-generate an EUI-64 link-local next to the manual
    // fe80::1, and which one resolution picks is not ours to pin.
    let IpAddr::V6(link_source) = link.source.ip() else {
        panic!("v6 datagram parsed with a v4 source");
    };
    assert!(
        link_source.is_unicast_link_local(),
        "ff02:: sourced from a link-local address, got {link_source}"
    );
    Ok(())
}

// ssdp_keep_source through a reflector and the dispatcher's send path: the re-emit carries the
// device's own source, unless a rewrite made the payload name our listener.
#[test]
fn pair_keeps_the_device_source_unless_the_payload_names_us() -> io::Result<()> {
    let Some(pair) = InterfacePair::create() else {
        return Ok(());
    };
    let mut dispatcher = PacketDispatcher::new();
    let egress = dispatcher.open_capture(&pair.inject)?;
    let mut reactor = Reactor::new()?;
    let mut peer = open_capture(&pair.receive)?;
    let group = Ipv4Addr::new(239, 255, 255, 250);
    let device = SocketAddr::from((Ipv4Addr::new(203, 0, 113, 7), INJECT_SRC_PORT));
    let packet = Packet {
        source: device,
        dest: SocketAddr::from((group, INJECT_DST_PORT)),
        ttl: 2,
        dst_mac: None,
        src_mac: None,
        payload: b"NOTIFY",
    };
    let cases: [(Box<dyn ReplyRewrite>, IpAddr, &[u8]); 2] = [
        (Box::new(NoRewrite), device.ip(), b"NOTIFY"),
        (
            Box::new(ReplaceRewrite),
            IpAddr::V4(pair.inject_v4()),
            b"REWRITTEN",
        ),
    ];
    for (rewrite, source, payload) in cases {
        let mut reflector = SimpleReflector::new(
            egress,
            Delivery::Link,
            "TEST",
            "advertisement",
            |_: &[u8]| Verdict::Reflect(MessageType::SsdpAdvertisement),
            Emit::fixed(INJECT_SRC_PORT, 2).keep_device_source(),
        )
        .with_rewrite(rewrite);
        assert_eq!(
            reflector.on_packet(&packet, &mut dispatcher, &mut reactor),
            Outcome::Reflected(MessageType::SsdpAdvertisement)
        );
        let sent = capture_injected(&mut peer, IpAddr::V4(group))?.expect("captured the re-emit");
        assert_eq!(sent.payload, payload);
        assert_eq!(sent.source.ip(), source);
    }
    Ok(())
}

/// Subscribe a raw observer socket to `group` on `ifindex`: Linux gates multicast delivery to
/// raw sockets by the socket's own memberships (`ip_mc_sf_allow`), so the observer must join
/// what it wants to see. The BSDs deliver raw packets by protocol alone -- and macOS rejects
/// `MCAST_JOIN_GROUP` on raw sockets outright -- so there this is neither needed nor possible.
#[cfg(target_os = "linux")]
fn subscribe(fd: &OwnedFd, group: IpAddr, ifindex: NonZeroU32) -> io::Result<()> {
    let level = match group {
        IpAddr::V4(_) => libc::IPPROTO_IP,
        IpAddr::V6(_) => libc::IPPROTO_IPV6,
    };
    // Zero first, as the production joiner does: setsockopt reads the whole struct, padding
    // included.
    // SAFETY: `group_req` is plain data; all-zero is valid.
    let mut request: libc::group_req = unsafe { std::mem::zeroed() };
    request.gr_interface = ifindex.get();
    request.gr_group = sockaddr_for(group, 0, 0).0;
    setsockopt(fd.as_raw_fd(), level, libc::MCAST_JOIN_GROUP, &request)
}

/// A raw socket observing every `protocol` packet the stack accepts, with a short read timeout
/// so the scan loop stays simple. It holds no memberships itself: multicast acceptance is the
/// receiving DEVICE's membership, which the caller provides through the production joiner (plus,
/// on Linux, a per-socket [`subscribe`]).
fn raw_observer(family: libc::c_int, protocol: libc::c_int) -> io::Result<OwnedFd> {
    // SAFETY: `socket` returns a fresh descriptor or -1, checked below.
    let raw = unsafe { libc::socket(family, libc::SOCK_RAW, protocol) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a fresh, owned, valid descriptor.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let timeout = libc::timeval {
        tv_sec: 0,
        tv_usec: 100_000,
    };
    setsockopt(
        fd.as_raw_fd(),
        libc::SOL_SOCKET,
        libc::SO_RCVTIMEO,
        &timeout,
    )?;
    Ok(fd)
}

/// Drain `observer` until a packet carries `group_octets` or the budget elapses. An IGMPv3/MLDv2
/// report names the group in a record; the older v1/v2 report forms are addressed to the group
/// itself, which the scan still matches via the IPv4 header raw v4 sockets include. Unrelated
/// reports (other daemons' groups) simply never match.
fn saw_membership_report(observer: &OwnedFd, group_octets: &[u8]) -> bool {
    let mut buffer = [0u8; 512];
    let deadline = Instant::now() + WAIT_BUDGET;
    while Instant::now() < deadline {
        // SAFETY: `buffer` is a valid, writable region of the given length for this open fd.
        let received = unsafe {
            libc::recv(
                observer.as_raw_fd(),
                buffer.as_mut_ptr().cast::<libc::c_void>(),
                buffer.len(),
                0,
            )
        };
        let Ok(received) = usize::try_from(received) else {
            continue; // timeout slice elapsed without a packet; the deadline bounds the loop
        };
        if buffer[..received]
            .windows(group_octets.len())
            .any(|window| window == group_octets)
        {
            return true;
        }
    }
    false
}

// Joining must do more than return success: the kernel has to announce the membership on the
// wire -- an IGMP report for v4, an MLD report for v6 -- because that announcement is what
// switch snooping and querier routers act on (and what accompanies a real NIC's filter
// programming). Raw-socket observers joined on the receive side catch the reports the inject
// side's join emits across the pair. The groups are test-unique so other daemons' reports
// never match.
#[test]
fn pair_join_announces_membership_on_the_wire() -> io::Result<()> {
    let Some(pair) = InterfacePair::create() else {
        return Ok(());
    };
    #[cfg(target_os = "linux")]
    let receive_ifindex = if_index(&pair.receive).expect("receive ifindex");

    let group_v4 = Ipv4Addr::new(239, 199, 99, 9);
    let group_v6 = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0x9d99);
    // IGMPv3 reports go to 224.0.0.22, MLDv2 reports to ff02::16. The receive side joins those
    // (and only those) through the production memberships, so its device accepts the arriving
    // report packets for the observers. Its own joins announce 224.0.0.22/ff02::16 -- never the
    // test groups -- so a test-group match below can only come from the inject side's
    // announcements.
    let _receive_memberships = join_all(
        &pair.receive,
        &[
            IpAddr::V4(Ipv4Addr::new(224, 0, 0, 22)),
            IpAddr::V6(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0x16)),
        ],
    );
    let igmp = raw_observer(libc::AF_INET, libc::IPPROTO_IGMP)?;
    let mld = raw_observer(libc::AF_INET6, libc::IPPROTO_ICMPV6)?;
    #[cfg(target_os = "linux")]
    {
        subscribe(
            &igmp,
            IpAddr::V4(Ipv4Addr::new(224, 0, 0, 22)),
            receive_ifindex,
        )?;
        subscribe(
            &mld,
            IpAddr::V6(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0x16)),
            receive_ifindex,
        )?;
    }

    let _memberships = join_all(&pair.inject, &[IpAddr::V4(group_v4), IpAddr::V6(group_v6)]);

    assert!(
        saw_membership_report(&igmp, &group_v4.octets()),
        "an IGMP report for {group_v4} crossed the wire"
    );
    assert!(
        saw_membership_report(&mld, &group_v6.octets()),
        "an MLD report for {group_v6} crossed the wire"
    );
    Ok(())
}

/// Join `groups` on `name` through the production memberships, which hold them while alive.
fn join_all(name: &InterfaceName, groups: &[IpAddr]) -> Memberships {
    let mut memberships = Memberships::new();
    for group in groups {
        memberships
            .join(*group, BEST_EFFORT, target(name), Instant::now())
            .unwrap_or_else(|e| panic!("joining {group} on {name}: {e:?}"));
    }
    assert!(memberships.test_all_joined());
    memberships
}

fn target(name: &InterfaceName) -> Target<'_> {
    let ifindex = if_index(name).expect("the interface exists");
    Target { name, ifindex }
}

// A join by index needs no address, even on a down interface, and an index that names no
// interface any more reads as gone on every platform, whatever errno its kernel answers.
#[test]
fn a_join_needs_no_address_and_a_dead_index_is_gone() -> io::Result<()> {
    // The destroy frees a kernel-assigned name, as in InterfacePair::recreate.
    let _serialize = PAIR_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let Some(bare) = BareInterface::create(900) else {
        return Ok(());
    };
    #[cfg(target_os = "macos")]
    assert!(
        bare.attach_families(),
        "could not attach the address families"
    );
    let addrs = open_interface(&bare.name)?.0.addrs;
    assert!(!addrs.has_v4() && !addrs.has_v6());
    let groups: [IpAddr; 2] = ["224.0.0.251".parse().unwrap(), "ff02::fb".parse().unwrap()];
    let dead = target(&bare.name);
    drop(join_all(&bare.name, &groups));
    bare.destroy();
    for group in groups {
        let err = Memberships::new()
            .join(group, BEST_EFFORT, dead, Instant::now())
            .expect_err("the index names no interface");
        assert!(matches!(err, JoinError::Gone), "{group}: {err:?}");
    }
    Ok(())
}

// Linux gives an interface below the IPv6 minimum MTU no IPv6 at all, so no IPv6 group joins.
#[cfg(target_os = "linux")]
#[test]
fn an_interface_below_the_ipv6_minimum_mtu_joins_no_ipv6_group() {
    let _serialize = PAIR_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let Some(bare) = BareInterface::create(903) else {
        return;
    };
    assert!(run(&format!("ip link set {} mtu 1279", bare.name)));
    let (v4, v6): (IpAddr, IpAddr) = (
        "239.255.77.77".parse().unwrap(),
        "ff02::77".parse().unwrap(),
    );
    let now = Instant::now();
    let mut memberships = Memberships::new();
    let err = memberships
        .join(v6, REQUIRED, target(&bare.name), now)
        .expect_err("IPv6 is required and the interface has none");
    assert!(matches!(err, JoinError::NoFamily), "{err:?}");
    memberships
        .join(v6, BEST_EFFORT, target(&bare.name), now)
        .expect("best effort: the entry runs without IPv6");
    assert_eq!(memberships.test_waiting(v6), Some(Wait::NoFamily));
    memberships
        .join(v4, REQUIRED, target(&bare.name), now)
        .expect("IPv4 is unaffected");

    assert!(run(&format!("ip link set {} mtu 1280", bare.name)));
    assert_eq!(memberships.converge(target(&bare.name), now), Ok(()));
    assert!(memberships.test_all_joined());
}

// A 6to4 interface has no IFF_MULTICAST, and the kernel answers its joins like a dead index's.
#[cfg(target_os = "freebsd")]
#[test]
fn an_interface_without_iff_multicast_waits() {
    let _serialize = PAIR_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    if !can_create_interfaces() {
        return;
    }
    let Some(name) = run_capture("ifconfig stf create") else {
        skip(Capability::Pair, "could not create a 6to4 interface");
        return;
    };
    let stf = BareInterface {
        name: name.parse().expect("the kernel assigned a valid name"),
    };
    let group: IpAddr = "239.255.77.77".parse().unwrap();
    let mut memberships = Memberships::new();
    memberships
        .join(group, REQUIRED, target(&stf.name), Instant::now())
        .expect("the group waits");
    assert_eq!(memberships.test_waiting(group), Some(Wait::NotMulticast));
}

// Groups nothing on the host holds, so an existing membership can't make a join succeed early.
#[cfg(target_os = "macos")]
#[test]
fn a_join_waits_for_the_address_family_and_joins_once_it_is_there() -> io::Result<()> {
    let _serialize = PAIR_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let Some(bare) = BareInterface::create(901) else {
        return Ok(());
    };
    let mut table = InterfaceTable::new();
    let key = table.find_or_add_interface(&bare.name)?;
    let groups: [IpAddr; 2] = [
        "239.255.77.77".parse().unwrap(),
        "ff02::77".parse().unwrap(),
    ];
    for group in groups {
        table
            .join_on(key, group, REQUIRED, Instant::now())
            .expect("the group waits for its address family");
        assert_eq!(
            table.test_memberships(key).test_waiting(group),
            Some(Wait::NoAddress)
        );
    }
    assert!(
        run(&format!("ifconfig {} inet 192.0.2.2/32", bare.name))
            && run(&format!(
                "ifconfig {} inet6 fe80::2 prefixlen 64",
                bare.name
            ))
    );
    table.refresh(key)?;
    assert_eq!(table.converge(key, Instant::now()), Ok(()));
    assert!(table.test_memberships(key).test_all_joined());
    Ok(())
}

// The case that stopped startup: a default entry on a macOS interface with IPv4 but no IPv6.
#[cfg(target_os = "macos")]
#[test]
fn a_default_mdns_entry_builds_on_an_interface_without_ipv6() -> io::Result<()> {
    use crate::interface::LOOPBACK_IFACE;
    use crate::reflector::{InterfaceMap, mdns};
    use crate::test_support::loopback_lock;

    use super::PacketDispatcher;

    let _serialize = PAIR_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let _loopback = loopback_lock();
    let Some(bare) = BareInterface::create(902) else {
        return Ok(());
    };
    assert!(run(&format!("ifconfig {} inet 192.0.2.3/32", bare.name)));
    let mut dispatcher = PacketDispatcher::new();
    let mut interfaces = InterfaceMap::default();
    for name in [bare.name.clone(), InterfaceName::loopback()] {
        let key = dispatcher.open_capture(&name)?;
        interfaces.insert(name, key);
    }
    let entry = crate::config::Config::from_sources(
        Some(&format!(
            "[reflectors.a]\nsource_if = \"{}\"\ntarget_if = \"{LOOPBACK_IFACE}\"\nmdns = true\n",
            bare.name
        )),
        std::iter::empty(),
    )
    .expect("a valid configuration")
    .reflectors
    .remove(0);
    mdns::build(&entry, &interfaces, &mut dispatcher).expect("the IPv6 groups wait");
    Ok(())
}
