# netflector

Reflects link-local service traffic between two network interfaces. Useful when devices that need to
talk to each other sit on different L2 segments that don't forward each other's broadcasts or
multicasts. The classic case: a router with a wired LAN on one side and a Wi-Fi or IoT VLAN on the
other, where a phone on Wi-Fi can't discover or cast to a TV on the LAN.

It reflects four link-local protocols, adds optional DIAL and WSD proxies on top of SSDP and WSD, and
can relay any other UDP discovery protocol unchanged:

- **Wake-on-LAN**: magic packets sent on one interface are re-emitted on another, so a sender can
  wake a host on a different segment.
- **multicast DNS (mDNS)**: service-discovery traffic is relayed between the two interfaces, so
  clients on one segment can discover responders on the other.
- **SSDP (UPnP/DLNA)**: discovery traffic is relayed both ways, so a caster on one segment can find
  renderers (TVs, media servers) on the other.
- **DIAL proxy** *(optional, builds on SSDP)*: a "cast to TV" device's REST API lives on its own
  segment, often unreachable from the client's (and some TVs refuse off-subnet clients); the proxy
  bridges that gap so a client on the other segment can launch apps on it. Enabled with
  `dial = true` on an SSDP entry; see [DIAL](#dial).
- **WS-Discovery (WSD)**: SOAP-over-UDP discovery is relayed both ways, so a client on one segment can
  discover ONVIF cameras or Windows devices (printers, scanners) on the other.
- **WSD proxy** *(optional, builds on WSD)*: Windows Explorer's Network view doesn't show computers
  from another subnet, such as a Samba host. With `wsd_proxy = true` on a WSD entry, netflector puts a
  proxy for each one on the client's subnet, so Explorer lists it. See [WSD proxy](#wsd-proxy).
- **UDP relay**: datagrams to the configured ports and multicast groups (and broadcasts, if enabled)
  are copied to the other segment unchanged, source address and port included. This covers
  protocols netflector knows nothing about, such as Roon's SOOD or Syncthing's local discovery. See
  [UDP relay](#udp-relay).

Each named entry bridges one `source_if` → `target_if` interface pair and enables any mix of the four
reflected protocols and the relay. The DIAL proxy builds on SSDP, the WSD proxy on WSD.

## Contents

- [Platform support](#platform-support)
- [Run](#run): [privileges](#runtime-privileges), [Docker](#run-in-docker), [MikroTik](#on-mikrotik-routeros), [FreeBSD/OPNsense packages](#install-on-freebsd-and-opnsense)
- [Configuration](#configuration): [env vars](#environment-variables), [`macs`](#the-macs-field), [`mdns_services`](#the-mdns_services-field), [`address_family`](#address_family), [per-protocol behavior](#per-protocol-behavior), [DIAL](#dial), [WSD proxy](#wsd-proxy), [UDP relay](#udp-relay), [duplicate detection](#duplicate-detection)
- [Trust between segments](#trust-between-segments)
- [Diagnostics](#diagnostics)
- [Developing](#developing)
- [License](#license)

## Platform support

netflector runs on **Linux, macOS, and FreeBSD**.

**Docker**: a multi-arch image is published to `ghcr.io/netflector/netflector` for `linux/amd64`,
`linux/arm64`, `linux/arm/v7`, and `linux/arm/v5`; Docker pulls the variant matching the host. The
32-bit ARM variants reach low-end embedded routers and SBCs, down to soft-float ARMv5, handy for the
router that bridges the two segments.

**FreeBSD** isn't a Docker target (Docker shares the host's Linux kernel), so each release also ships
a standalone static binary for `amd64` and `arm64`, cross-built against the FreeBSD 14 base
pinned in `ci/freebsd14.env` and running on that release or newer.

## Run

```sh
netflector [--check-config] [--no-join] [--] [config.toml]
```

Configuration comes from a TOML file, from environment variables, or from both. With a path argument
the file is read and merged with any `NETFLECTOR_*` environment variables; with **no argument** the
configuration comes entirely from the environment (see [Environment variables](#environment-variables)).
The process logs to stderr with UTC timestamps, shuts down cleanly on `SIGINT` / `SIGTERM`, and on
`SIGUSR1` dumps the per-interface [packet counters](#diagnostics), each interface's state and a
memory report to the log on demand (regardless of `counters_interval_secs`). Warnings whose cause can recur per packet (a failing
send, an oversized frame) are logged at most once per minute; occurrences inside the window are
counted and reported by the next logged warning as `(N suppressed)`; the counters carry the exact
volumes.

- `--check-config`: Load and validate the configuration, print a summary, exit.
- `--no-join`: Do not join multicast groups. Group traffic then reaches netflector only where the
  link delivers it without a membership, as an emulated or promiscuous fabric does. A warning is
  logged at startup.
- `-V`, `--version`: Print the version and exit.
- `-h`, `--help`: Print the usage and exit.
- `--`: End of options. Needed only for a config file whose name begins with a dash.

`--check-config` parses and validates only. It opens no interface, so it needs no privileges and runs
on a machine where the configured interfaces do not exist (useful for validating a generated config on
a build host), but for the same reason it cannot tell you that an interface is missing:

```sh
$ netflector --check-config /usr/local/etc/netflector.toml
config ok: 1 reflector
```

### Runtime privileges

netflector opens one L2 packet-capture socket per interface: it both observes incoming packets and
re-injects reflected ones through that same socket (the sender doesn't bind a port, so no port
privileges are involved). mDNS, SSDP, and WSD additionally join their multicast group(s) on it, which
needs no privilege beyond opening the socket. That capture socket drives the requirements below.

#### Dropping root

Only opening the captures needs root. Set `user` (`NETFLECTOR_USER` in the environment) to `USER` or
`USER:GROUP`, each a name or a number, and netflector started as root switches to that account once
its captures are open. A user without a group takes its account's group; root is refused.

Give netflector an account of its own rather than `nobody`: processes running as one uid can signal
each other. The Docker image has no account database, so there give a numeric `UID:GID` that
nothing else on the host uses. `--check-config` checks only the form of `user`; the account is
looked up at startup.

On Linux netflector then keeps no capability, except `CAP_NET_RAW` where the kernel still needs it
to pin proxied connections to their interface (before 5.7, unless backported). It tries the pin at
startup and logs which way it went. Where `CAP_NET_RAW` stays, a compromised process could still
open captures on any interface. Without it, the process can open no new capture, but the ones it
holds stay open: the kernel lets their owner re-bind them to any interface and send on it, so a
compromised process can still capture and inject on any interface it can see. A start as the account
with file capabilities (`setcap`, below) sheds them the same way. The switch needs `CAP_SETUID` and
`CAP_SETGID`; where a container runtime withholds them, netflector exits at startup, so leave `user`
unset there.

#### Linux

Capture and injection use `AF_PACKET`, which requires `CAP_NET_RAW`. So does the DIAL and WSD
proxies' interface pin (`SO_BINDTODEVICE`) on kernels before 5.7. Either run as root (and set `user` to drop
it once the captures are open, see [Dropping root](#dropping-root)), or grant the capability once:

```sh
sudo setcap cap_net_raw=eip /path/to/netflector
```

#### macOS

Capture and injection use BPF (`/dev/bpf*`). The DIAL and WSD proxies pin their connections with
`IP_BOUND_IF`, which needs no extra privilege. BPF devices are owned by `root:wheel` with mode `0600`
on a default install, so out of the box netflector must run as root. To run unprivileged, install
Wireshark's `ChmodBPF` helper. It creates an `access_bpf` group, adds the current user to it, and
re-applies the right permissions to `/dev/bpf*` on every boot:

```sh
open "/Applications/Wireshark.app/Contents/Resources/Extras/Install ChmodBPF.pkg"
```

Log out and back in after installing for the group membership to take effect.

#### FreeBSD

Capture and injection use BPF (`/dev/bpf*`), like macOS. FreeBSD has no `IP_BOUND_IF`, so before
each connect to a device the DIAL and WSD proxies look up the route to it and refuse one that leaves
by another interface. That needs no privilege. BPF devices are root-only by default, so out of the box
netflector must run as root. To run unprivileged, grant a group read/write on `/dev/bpf*` with a devfs
ruleset (`/etc/devfs.rules` + `devfs_system_ruleset` in `/etc/rc.conf`) and add the user to that group. Or start it as root with
`user` set: it drops to that account once its captures are open and can open no new one. The ones
it holds can still be re-attached to any interface without privilege (netflector does so itself
when an interface is recreated), so a compromised process can capture and inject on any interface
it can see either way.

### Run in Docker

Prebuilt multi-arch images are published to `ghcr.io/netflector/netflector`, tagged `latest` and per
release version, for `linux/amd64`, `linux/arm64`, `linux/arm/v7`, and `linux/arm/v5`; Docker pulls the
variant matching the host. The image is a single static binary on `scratch`: no shell, no package
manager. Its entrypoint is netflector with no default argument, so it configures itself from
`NETFLECTOR_*` [environment variables](#environment-variables); pass a config file path to use a file
instead.

Because netflector captures at L2 on each interface, the container must be **on the real segments it
bridges**, not on a default NAT bridge network (which would hide that traffic from it). On a Linux host,
`--network host` is the simplest way. Configure it with `-e` variables:

```sh
docker run --rm \
    --network host \
    -e NETFLECTOR_TV_SOURCE_IF=eth0 \
    -e NETFLECTOR_TV_TARGET_IF=eth1 \
    -e NETFLECTOR_TV_MDNS=true \
    ghcr.io/netflector/netflector:latest
```

`CAP_NET_RAW` is required (see [Runtime privileges](#runtime-privileges)) and is in Docker's default
capability set, so the command above works as-is. For least privilege, drop everything else and grant
just that one:

```sh
docker run --rm \
    --network host \
    --cap-drop ALL --cap-add NET_RAW \
    -e NETFLECTOR_TV_SOURCE_IF=eth0 \
    -e NETFLECTOR_TV_TARGET_IF=eth1 \
    -e NETFLECTOR_TV_MDNS=true \
    ghcr.io/netflector/netflector:latest
```

To use a config file instead of (or alongside) the environment, mount it and pass its path as the
argument. This form also shows running it as a service, `-d` with a restart policy:

```sh
docker run -d --name netflector --restart unless-stopped \
    --network host \
    --cap-drop ALL --cap-add NET_RAW \
    -v /path/to/config.toml:/etc/netflector/config.toml:ro \
    ghcr.io/netflector/netflector:latest /etc/netflector/config.toml
```

To drop root inside the container, add `-e NETFLECTOR_USER=UID:GID` (numeric, since the image has no
account database) together with `--cap-add SETUID --cap-add SETGID`, which the `--cap-drop ALL`
recipes above drop (see [Dropping root](#dropping-root)).

#### On MikroTik RouterOS

The `arm64`, `arm/v7`, and `arm/v5` variants let netflector run on the router itself through the
RouterOS *Container* feature, bridging two of the router's VLANs without a separate host. Since it has
to see both segments, give the container **two `veth` interfaces, one bridged into each VLAN**, and name
them as the entry's `source_if` / `target_if`. Two veths on one container needs RouterOS 7.20 or newer:

```toml
[reflectors.livingroom-tv]
source_if = "veth-lan"   # veth bridged into the LAN VLAN
target_if = "veth-iot"   # veth bridged into the IoT VLAN
macs      = ["B0:37:95:C5:60:BE"] # optional; scope to specific device(s) (omit for the whole VLAN)
wol       = true         # enable Wake-on-LAN, disabled by default
mdns      = true         # enable mDNS, disabled by default
ssdp      = true         # enable SSDP, disabled by default
dial      = true         # enable the DIAL proxy, disabled by default
wsd       = true         # enable WS-Discovery, disabled by default
```

On RouterOS, setting the container's environment variables is usually easier than mounting a file: the
entry above becomes `NETFLECTOR_TV_NAME=livingroom-tv`, `NETFLECTOR_TV_SOURCE_IF=veth-lan`,
`NETFLECTOR_TV_TARGET_IF=veth-iot`, `NETFLECTOR_TV_MACS=B0:37:95:C5:60:BE`,
`NETFLECTOR_TV_WOL=true`, and so on. The tag names the entry unless `NAME` overrides it, so without
that first variable the reflector is called `tv` (see
[Environment variables](#environment-variables)). To use the file instead, mount it to
`/etc/netflector/config.toml` and set that path as the container's command argument. For the RouterOS
side (enabling container mode, creating the `veth`s, and attaching each to its VLAN), see MikroTik's
[Container documentation](https://help.mikrotik.com/docs/spaces/ROS/pages/84901929/Container).

### Install on FreeBSD and OPNsense

Signed packages for FreeBSD 14 and 15 (amd64 and aarch64) are served from a
[package repository](https://github.com/netflector/pkg) that tracks the OPNsense releases upstream
supports, currently 26.1 and 26.7. Each package is built on its target's FreeBSD base, so plain
FreeBSD works too, from that base up (14.3+ and 15.1+). Two fetches enable it; the catalogue is
signed, and pkg verifies it against the public key on every update:

```sh
mkdir -p /usr/local/etc/pkg/keys /usr/local/etc/pkg/repos
fetch -o /usr/local/etc/pkg/keys/netflector-pkg.pub https://netflector.github.io/pkg/netflector-pkg.pub
fetch -o /usr/local/etc/pkg/repos/netflector.conf https://netflector.github.io/pkg/netflector.conf
```

On plain FreeBSD, install `netflector` (man pages and the rc service included), write
`/usr/local/etc/netflector.toml` (netflector.toml(5) documents it), and start:

```sh
pkg install netflector
sysrc netflector_enable=YES
service netflector start
```

`service netflector report` triggers the `SIGUSR1` diagnostics dump; the pid file the service writes
holds a supervisor, not the daemon, so don't signal that pid directly.

The service logs to syslog: every line at `info` or above lands in `/var/log/daemon.log`, warnings and
errors in `/var/log/messages` as well, and `debug` lines in `/var/log/debug.log` alone.
`netflector_log_target=""` in `/etc/rc.conf` leaves it to the configuration's `log_target`.

Once the captures are open, the service drops root to the `netflector` account the package creates;
`netflector_user=""` leaves that to the configuration's `user`.

On a CARP failover pair, `netflector_carp_vhid` confines the service to the MASTER node. A backup
reflecting too would send a second copy of everything, and on a `bidirectional` entry the two would
relay each other's re-emits without end; netflector(8) has the details.

On OPNsense, install the plugin instead. It pulls in the daemon and owns the configuration and the
service from its GUI page under Services > Netflector:

```sh
pkg install os-netflector
```

## Configuration

`config.toml` contains optional top-level settings plus at least one reflector entry. Entries are tables
under `reflectors`, keyed by name (`[reflectors.<name>]`, the name being the label used in logs), each
describing one `source_if` → `target_if` bridge that enables one or more of the protocols. The
top-level settings are `log_level`, `log_target`, `user`, `debug_memory_interval_secs`, and
`counters_interval_secs` (the summaries the latter enables are described under
[Diagnostics](#diagnostics)):

```toml
log_level = "info"                 # optional; one of off | error | warn | info | debug | trace (default: info)
                                   # release builds compile trace out, where it behaves as debug
log_target = "stderr"              # optional; stderr | syslog (default: stderr); syslog logs as netflector on the
                                   # daemon facility
user = "netflector"                # optional; the account to run as once the captures are open, USER or USER:GROUP,
                                   # each a name or a number (see Dropping root); absent keeps the starting account
debug_memory_interval_secs = 0     # optional; seconds between memory diagnostic reports; 0 disables (default 0)
                                   # reports current and peak RSS
counters_interval_secs = 0         # optional; seconds between per-interface packet-counter summaries; 0 disables (default 0)

[reflectors.tv]
source_if = "en0"                # required; interface to listen on (must differ from target_if)
target_if = "en1"                # required; interface to emit reflected traffic on
target_peers = ["10.10.10.2"]    # optional; the hosts behind target_if when a group sent there reaches nobody (see Peers)
source_peers = ["10.0.0.2"]      # optional; the same for source_if
macs      = ["B0:37:95:C5:60:BE"] # optional; device(s) to scope to (see below). Omit for a whole network.
wol       = true                 # optional; enable Wake-on-LAN reflection (default false)
mdns      = true                 # optional; enable mDNS reflection (default false)
mdns_services = ["_ipp._tcp"]    # optional; DNS-SD service types to reflect (see below). Omit for every service.
ssdp      = true                 # optional; enable SSDP reflection (default false)
dial      = true                 # optional; enable the DIAL app proxy (requires ssdp; IPv4-only; default false)
ssdp_keep_source = true          # optional; relay SSDP from the device's own address (requires ssdp; default false)
wsd       = true                 # optional; enable WS-Discovery reflection (default false)
wsd_proxy = true                 # optional, default false. Proxy computers found over WSD so Windows Explorer lists them. Needs wsd and IPv4
wol_ports = [7, 9]               # optional; WoL UDP ports (default [7, 9]); only valid when wol = true
address_family = "default"       # optional; default | dual | ipv4 | ipv6 (default "default")
bidirectional = false            # optional; also relay every enabled protocol target -> source (default false)
udp_ports = [9003]               # optional; UDP ports to relay unchanged (see UDP relay); needs udp_groups or udp_broadcast
udp_groups = ["239.255.90.90"]   # optional; multicast groups to join and relay on those ports
udp_broadcast = true             # optional; also relay broadcasts on those ports (default false); needs IPv4
```

An entry must enable at least one protocol or set `udp_ports`, and expands into one reflector per
enabled protocol, all sharing the entry's interfaces, MAC selection, and `address_family`. The same shape serves one or a few
specific devices (set `macs`) or a whole network (omit it). Apart from peers and relay groups, no IP
addresses appear in the config.
`dial` is not a separate reflector; it augments the entry's SSDP reflector with the DIAL application
proxy (so it requires `ssdp`; see [DIAL](#dial)). `wsd_proxy` does the same for the WSD reflector
(see [WSD proxy](#wsd-proxy)).

Each protocol relays in a fixed direction (the table under [Per-protocol behavior](#per-protocol-behavior)):
queries and searches source → target, responses and advertisements target → source. When both segments
host clients and devices, `bidirectional = true` builds the entry a second time with its interfaces
swapped, so every enabled protocol relays both ways, and a `macs` allow-set scopes the device side of
both legs. Run one active netflector per pair of network segments: two would relay each other's re-emits
without end. On an HA pair, gate on CARP as the OPNsense plugin does.

### Environment variables

Every setting can also come from the environment, which is convenient for containers. A file argument is
then optional; with none, the environment is the whole configuration. Variables are named
`NETFLECTOR_<TAG>_<PARAM>`:

- `<TAG>` ties one entry's parameters together: any alphanumeric string (`1`, `2`, `TV`, …). It also
  becomes the entry's name (and thus its log label) unless a `NAME` parameter overrides it. It must
  differ from every `[reflectors.<key>]` in a configuration file, whatever `NAME` says.
- `<PARAM>` is `NAME` or any field from the entry table above (`SOURCE_IF`, `TARGET_IF`,
  `SOURCE_PEERS`, `TARGET_PEERS`, `MACS`, `WOL`, `MDNS`, `MDNS_SERVICES`, `SSDP`, `SSDP_KEEP_SOURCE`, `WSD`, `DIAL`, `WSD_PROXY`, `WOL_PORTS`,
  `ADDRESS_FAMILY`, `BIDIRECTIONAL`, `UDP_PORTS`, `UDP_GROUPS`, `UDP_BROADCAST`), case-insensitive.

The globals are `NETFLECTOR_LOG_LEVEL`, `NETFLECTOR_LOG_TARGET`, `NETFLECTOR_USER`,
`NETFLECTOR_DEBUG_MEMORY_INTERVAL_SECS`, and
`NETFLECTOR_COUNTERS_INTERVAL_SECS`; `LOG`, `DEBUG`, and `COUNTERS` are reserved tags, since those globals
would otherwise read as `<TAG>_<PARAM>`. Booleans are
`true`/`false` or `1`/`0`; `WOL_PORTS`, `UDP_PORTS`, `UDP_GROUPS`, `SOURCE_PEERS`, `TARGET_PEERS`,
`MDNS_SERVICES` and `MACS` are comma-separated (`7,9` / `B0:...,C4:...`). The `[reflectors.tv]` entry above looks like
this in the environment:

```sh
NETFLECTOR_LOG_LEVEL=info
NETFLECTOR_TV_SOURCE_IF=en0
NETFLECTOR_TV_TARGET_IF=en1
NETFLECTOR_TV_MACS=B0:37:95:C5:60:BE
NETFLECTOR_TV_WOL=true
NETFLECTOR_TV_MDNS=true
NETFLECTOR_TV_SSDP=true
NETFLECTOR_TV_DIAL=true
NETFLECTOR_TV_WSD=true
```

When a file and environment variables are both given they are merged: each contributes entries to one
combined configuration, and each global variable (`NETFLECTOR_LOG_LEVEL`, `NETFLECTOR_LOG_TARGET`,
`NETFLECTOR_USER`, `NETFLECTOR_DEBUG_MEMORY_INTERVAL_SECS`, `NETFLECTOR_COUNTERS_INTERVAL_SECS`) overrides its file
counterpart. The
[duplicate detection](#duplicate-detection) below applies across both
sources. An unknown `<PARAM>`, a non-alphanumeric or reserved tag, and a tag with no parameter are all
rejected at startup.

### The `macs` field

`macs` is an optional list naming the device(s) an entry is scoped to. One field covers WoL, mDNS,
SSDP, and WSD because a device's NIC MAC is both the target of its Wake-on-LAN magic packet and the L2
source of its mDNS/SSDP/WSD advertisements. A single device is just a one-entry list
(`macs = ["B0:37:95:C5:60:BE"]`); list several to scope one entry to a set of devices
(`macs = ["B0:37:95:C5:60:BE", "C4:9D:8F:11:22:33"]`). The hyphen (`B0-37-95-C5-60-BE`) and dotted
(`b037.95c5.60be`) forms work too. Below, "the allow-set" means the configured devices:

- **WoL** re-emits only magic packets whose payload targets a device in the allow-set.
- **mDNS / SSDP / WSD** relay, in the target→source direction, only frames whose L2 source MAC is in the
  allow-set (exposing just those devices); the source→target direction is never MAC-filtered. For SSDP
  and WSD the same filter scopes the proxied unicast replies: only the allow-set's responses are
  carried back to a searcher. Because the filter reads the frame's L2 source, these protocols refuse
  `macs` at startup when the target link carries no MAC addresses (a loopback, or an L3 tunnel such
  as WireGuard) - it could never match. WoL is unaffected: it matches the MAC inside the magic
  packet's payload.
- **The UDP relay** ignores the allow-set. An entry with only the relay enabled may not set `macs`.

Omit `macs` for a network-level entry: WoL proxies every valid magic packet, and mDNS/SSDP/WSD relay
every device's traffic rather than a chosen set (only the message kinds the corresponding direction
allows, per the table below).

`macs` chooses which devices are reflected; it is not an access control. A host can send frames from
any MAC it likes, so the list keeps other honest devices out, not a hostile one.

### The `mdns_services` field

`mdns_services` scopes an mDNS entry to DNS-SD service types, where `macs` scopes it to devices: with
`mdns_services = ["_ipp._tcp", "_airplay._tcp"]`, printers and AirPlay targets are reflected and
nothing else the far side advertises. A type is `_<service>._tcp` or `_<service>._udp`, matched
case-insensitively; a trailing `.local` is accepted and dropped. Omit the field to reflect every
service. A record falls under the service type named nearest the domain in its name (for a PTR, the
name it points to). Address records, reverse lookups and the DNS-SD meta-names name no service, so
the list's trim keeps them.

- **Queries** (source → target) are relayed unless every question names a service outside the list.
- **Responses** (target → source) with nothing refused pass the list. Otherwise the
  refused records are removed and the answers decide. The response is relayed, trimmed, when an
  answer naming an allowed service remains, or when it has answers and none names a service, as
  with a hostname answer that carries a refused service as additional data. Any other response is
  dropped, so an announcement of a refused service goes whole, address records included, wherever
  its sender put them. Devices often bundle several services in one message, and the trim stops a
  refused one riding along.
- A message that cannot be walked within bounds (truncated, a looping name, or several times
  more work than its length) is dropped whenever the list is set, and counted as `dropped`, not
  `filtered`.

The list composes with `macs` (both must admit a response) and with `address_family`. A refusal is
counted as `refused` and logged at `debug` with the services it names. A trim is logged at `debug`
too, with the number of records it removed.

Like `macs`, the list scopes what is reflected and is not an access control: a host on the far side
can advertise anything under an allowed type.

### `address_family`

`"default"` attempts both IPv4 and IPv6, requires IPv4, and treats IPv6 as best-effort; `"dual"`
requires both; `"ipv4"` / `"ipv6"` use only one. It applies to every protocol the entry enables. A
**required** family that can't be initialized for an entry fails startup; a best-effort one that can't
(IPv6 under `"default"`) is skipped and the entry keeps running on the family it has.

mDNS, SSDP, and WSD are bidirectional, so a handled family must have a source address on **both**
interfaces (the target re-emits relayed queries/searches, the source re-emits relayed
responses/advertisements).
The table follows address changes as they happen (see
[Reacting to address changes](#reacting-to-address-changes) below), and a packet is not re-emitted
onto an interface that has no address of its family at that moment: each direction of a family pauses
while the interface it leaves by lacks the address and resumes once the address returns.

### Reacting to address changes

netflector watches the kernel for interface address and lifecycle changes (a `NETLINK_ROUTE`
socket on Linux, a `PF_ROUTE` socket on the BSDs), and re-reads every interface every 30 s for the
changes no notification announces. It adapts at runtime, without a restart. When an interface
loses its address of a family, that family stops reflecting there (sends drop, counted as `stalled`)
and resumes when the address returns; a best-effort IPv6 family that had no address at startup
begins reflecting as soon as one appears. Each change logs at `info` (`interface eth0: lost IPv4 (was 192.0.2.1)`). The
monitor is best-effort: if it cannot start, netflector logs a warning and relies on the periodic
re-read.

Multicast groups are joined at startup and held for as long as netflector runs. A group the
interface can't take yet waits and joins when it can: macOS joins one only once the interface has an
address of the group's family. A BSD interface without multicast support (a 6to4 `stf`) takes none,
which is logged; startup goes on. On Linux an interface with an MTU below 1280 has no IPv6, which
fails an entry that requires IPv6 and leaves a `default` one on IPv4. Any other join the kernel
refuses fails startup; at runtime it logs a warning and is retried, from every second up to every
30 s.

It also survives an interface being destroyed and recreated (a fresh kernel identity, e.g. a PPPoE
reconnect or a bridge/VLAN rebuild). Lifecycle events (backed by a periodic reconcile, so recovery
never depends on one notification surviving) detect that the name's kernel identity moved. The
interface is then bound again as a whole: captures re-bound in place, addresses re-resolved, then its
multicast groups re-joined, while its DIAL and WSD proxies are evicted to re-mint on the next
advertisement. While the name resolves to nothing the interface is parked (sends drop quietly, as on
an address loss) and resumes when the name returns (`interface <name>: returned as ifindex B`, or
`recreated (ifindex A -> B)` when the replacement appeared within one event batch). A bind that
fails, say because the name now belongs to a link type netflector can't capture on, is retried from
every second up to every 30 s. On macOS the route socket has no lifecycle messages and can drop
notifications silently, so detection there may fall back to the periodic reconcile (up to ~30 s).
Every configured interface must exist when netflector starts.

### Per-protocol behavior

| Protocol | Port(s) | Group / destination | Relay direction |
|---|---|---|---|
| WoL | `wol_ports` (default 7, 9) | the target's directed broadcast or `255.255.255.255` (v4) / `ff02::1` (v6) | magic packets source → target |
| mDNS | 5353 | `224.0.0.251` / `ff02::fb` | queries source→target, responses target→source |
| SSDP | 1900 | `239.255.255.250` / `ff02::c` + `ff05::c` | M-SEARCH source→target, NOTIFY target→source |
| DIAL | 1900 + ephemeral TCP | (uses SSDP discovery) | terminating HTTP reverse proxy (IPv4 only) |
| WSD | 3702 | `239.255.255.250` / `ff02::c` | Probe/Resolve source→target, Hello/Bye target→source |
| WSD proxy | 3702 + ephemeral TCP | (uses WSD discovery) | terminating HTTP reverse proxy (IPv4 only) |
| UDP relay | `udp_ports` | `udp_groups`, plus broadcasts if `udp_broadcast` | everything source→target, unchanged |

WoL matching requires the magic-packet sequence (six `0xFF` bytes followed by the target MAC repeated 16
times) at the start of the UDP payload; trailing bytes such as a SecureOn password are ignored when
matching and forwarded as-is. A wake sent to the source segment's directed broadcast, or to
netflector's own address, is re-emitted to the target segment's directed broadcast (to
`255.255.255.255` while the target's prefix is unknown); one sent to `255.255.255.255` stays a
limited broadcast. mDNS responses include unsolicited announcements (so they flow
target→source too); mDNS/SSDP/WSD datagrams are re-emitted verbatim to the same group (mDNS at hop
limit 255, SSDP at 2, WSD at 1), except an mDNS response trimmed by
[`mdns_services`](#the-mdns_services-field) or stripped of unreachable addresses (below), an SSDP
message whose `LOCATION` the [DIAL](#dial) proxy rewrote, and a WSD message whose `XAddrs` the
[WSD proxy](#wsd-proxy) rewrote.
A site-local SSDP group (`ff05::c`) is sourced from a routable address when the interface has one. With
only a link-local address it is sourced from that, which still reaches the attached segment but will
not cross a router.

A unicast mDNS answer is relayed too: the answer to a QU query reaches netflector rather than the
group and goes out on the source segment like any other. A legacy querier asking from an ephemeral
source port is not served: the relayed query leaves from port 5353, so the device answers on the group,
where that querier does not listen. SSDP and WSD proxy each searcher's unicast reply.

Messages whose advertised addresses are all unreachable are dropped rather than relayed: an mDNS
response whose A/AAAA records, an SSDP advertisement or search reply whose `LOCATION`, or a WSD
message whose `XAddrs` name only such addresses. Unreachable means link-local (`169.254.0.0/16`,
`fe80::/10`), valid only on the link it came from, or an address that never names a device at all:
loopback, unspecified (`0.0.0.0`, `::`), multicast, broadcast (`255.255.255.255`). One usable
address among them lets the message through. A `LOCATION` or `XAddrs` a proxy rewrote is exempt: it
names netflector's own listener on the egress interface, reachable from that link even when the
interface's address is itself link-local. The proxies themselves refuse to proxy a device whose
`LOCATION`, `Application-URL` or `XAddrs` names a never-a-device address or an address of this host.
Suppressed messages count as `dropped` and log at debug level.

An mDNS response with a usable address goes out without its unreachable A/AAAA records: offered a
link-local address, a client may try it and never fall back to the others, as Matter commissioners
do. Avahi's reflector never reflects link-local address records either. A host whose only addresses of
one family are unreachable is then relayed with none of that family, and no record says it has none,
so a resolver asking for that family waits out its timeout (macOS getaddrinfo waits a few seconds
for an AAAA). When the strip leaves a response with no answer, its usable addresses move into the
answer section from the others, since Avahi and Android clients discard a response without answers.
Each strip logs at debug level with the number of records removed.

netflector reads untagged Ethernet frames carrying IPv4 or IPv6 UDP, and the bare IP packets of a
link that has no Ethernet header: a loopback, or a WireGuard or tun tunnel (Linux 5.8 or later).
Other link types are refused at startup. A priority-tagged frame (VLAN ID 0) counts as untagged.
Frames tagged for a VLAN are ignored, so configure the VLAN as its own interface (`vlan10`,
`em0.10`) and name that as the entry's `source_if` / `target_if` rather than the trunk. On Linux
the VLAN interface needs `reorder_hdr on`, the default: with it off, captures on it see the tag
and ignore the frame. A datagram
that arrives as IP fragments is reassembled, up to 9000 bytes, and one larger than the outgoing
interface's MTU leaves as fragments. Of the IPv6 extension headers only a Fragment header is read.
Jumbo frames work: netflector takes IP packets of up to 9060 bytes, enough for the usual 9000-byte
MTU. A larger packet is dropped and counted as `oversized`.

For SSDP, multicast reflection delivers **passive** discovery: devices' periodic `NOTIFY ssdp:alive`
advertisements reach the source segment so clients see them. **Active** discovery works end to end as
well: a client's `M-SEARCH` is relayed to the target segment from a reserved ephemeral port, and the
device's unicast `HTTP/1.1 200 OK` reply to that port is proxied back across to the original searcher.
The proxy is always on whenever `ssdp` is enabled; it keeps one short-lived session per in-flight
search (expiring shortly after the search's `MX` window) and needs no configuration. Reaching a
device's `LOCATION` URL and driving an app launch across segments is the job of the optional DIAL proxy
below.

Relayed advertisements and replies come from netflector's own address on the source segment; the
device's address travels in `LOCATION`. A client that ignores `LOCATION` and connects to the address
the datagram came from reaches netflector instead of the device. The Roku mobile app is one. For
such clients set `ssdp_keep_source = true`: advertisements and replies keep the device's own address
and port. netflector still delivers them on the source segment itself, so no firewall rule is
needed. Windows accepts SSDP only from its own subnet, so leave the option off on an entry whose
clients run Windows. A datagram still comes from netflector when the device's address is
link-local or names no single host, or when the DIAL proxy rewrote its `LOCATION` to name
netflector.

WSD (WS-Discovery) works the same way but on port 3702 with SOAP messages instead of HTTPU: `Hello` /
`Bye` announcements are relayed target→source, and a client's `Probe` / `Resolve` is relayed
source→target with the device's unicast `ProbeMatches` / `ResolveMatches` proxied back through a
per-searcher session, the same machinery as SSDP's `M-SEARCH`. It shares SSDP's IPv4 group but uses
only the link-local IPv6 scope (`ff02::c`), and covers ONVIF NVR↔camera and Windows device/printer
discovery across segments. Windows Explorer needs the [WSD proxy](#wsd-proxy) to list a device from
another subnet.

### DIAL

DIAL (DIscovery And Launch, the protocol behind "cast to TV" for YouTube, Netflix, etc.) lets a phone
or laptop find a smart TV and launch an app on it. The catch: the device's description and REST
endpoints live at its address on the other segment, which the client often cannot reach, and some
devices refuse off-subnet clients outright (the DIAL spec doesn't require that, but Chromecast and
some Samsung TVs do it). Either way a client on a different segment discovers the device but cannot
drive it. Setting `dial = true` on an SSDP entry makes netflector bridge that gap.

It is a **terminating HTTP reverse proxy**. When a DIAL `LOCATION` (in a relayed `NOTIFY` or `M-SEARCH`
`200 OK`) crosses target→source, netflector mints a pair of per-device ephemeral TCP listeners on
`source_if`'s address, one for the device's description and one for its REST endpoints, and rewrites
the `LOCATION` authority to point at the description listener. A source-side client then connects to
netflector, which opens an upstream connection to the device **bound to `target_if`'s address**, so the
device sees an on-subnet client and serves it. Along the way it rewrites the four authority-bearing
headers (`LOCATION`, the description's `Application-URL`, request `Host`, and response `Location`) from
the device's authority to a netflector authority and back; HTTP bodies stream through untouched.
App launch (`POST`) and stop (`DELETE`) work end to end. The listeners take new ephemeral ports for
each device, so a firewall on the netflector host must let `source_if`'s clients reach its address
on TCP ports in the system's ephemeral range: `net.ipv4.ip_local_port_range` on Linux (32768-60999
by default), and on macOS and FreeBSD the high range, `net.inet.ip.portrange.hifirst` to `hilast`
(49152-65535 by default). With `bidirectional = true`, the same holds for `target_if`'s clients.

`dial = true` requires `ssdp` and is **IPv4-only** (the DIAL spec ties the device authority to an IPv4
address); an `ipv6`-only entry with `dial = true` is rejected at startup. It is the only DIAL knob;
every cap and timeout is a fixed constant. The proxy degrades benignly: a `LOCATION`/`Application-URL`
netflector can't rewrite (an `https` URL, a hostname instead of an IPv4 literal, an address of this
host, a listener cap/bind failure) is forwarded unchanged and logged, leaving on-subnet discovery unaffected.

### WSD proxy

Windows Explorer's Network view doesn't show a WSD device whose address (its `XAddrs`) is on another
subnet. A Samba host running wsdd on the other segment sends a `Hello` that reaches the PC, but the
host never appears in the Network view. With `wsd_proxy = true` on a WSD entry, netflector replaces
that address with one of its own on the client's subnet, and Explorer lists the host.

It works like the [DIAL](#dial) proxy, with one listener per device instead of two. Only computers
are proxied: messages whose `Types` include `pub:Computer`, as wsdd and Windows send. wsdd's `Hello`
lists no `Types` and crosses unchanged, but Windows resolves the host and gets the proxy's address
from the reply. A printer's or camera's `XAddrs` usually names its web interface or API, which the
proxy would open to `source_if`, so their messages are relayed unchanged.

In every `Hello`, `ProbeMatches` and `ResolveMatches` from a computer going from target to source,
netflector takes each `http://` URI in `XAddrs` that has an IPv4 address and points it at a listener
of its own on `source_if`. Windows fetches the computer's metadata from that listener, and netflector
passes the request on to the computer from its address on `target_if`. It rewrites the request's
`Host` to the computer and leaves the body alone. `https` URIs, hostnames and IPv6 addresses stay as
they are. A proxy is dropped 30 minutes after the last message naming its computer. WSD and DIAL
proxies have separate limits. The listeners need the same firewall rule as DIAL's.

Opening a Samba host from the Network view doesn't go through the proxy. Explorer reads the computer
name from the device's metadata and connects over SMB (TCP 445) to whatever address that name
resolves to. So the name has to resolve from `source_if`'s segment, usually through DNS. LLMNR and
NetBIOS lookups don't leave their own segment, and netflector relays neither. If a host shows up but
won't open ("network path not found"), its name most likely doesn't resolve.

`wsd_proxy = true` requires `wsd` and works over IPv4 only. An entry that also sets
`address_family = "ipv6"` is rejected at startup. When netflector can't proxy a computer, for example
when no URI can be rewritten or the proxy limit is reached, it relays the message unchanged and logs
why.

### UDP relay

`udp_ports` turns an entry into a transparent relay for UDP discovery protocols netflector does not
implement. A datagram that arrives on `source_if` for one of these ports is copied to `target_if`
unchanged, with the original payload, source address, source port and TTL, if it was sent to a
group listed in `udp_groups` or, with `udp_broadcast = true`, to a broadcast. Group datagrams go to
the same group; netflector joins it on `source_if`. A directed broadcast goes to the target
segment's directed broadcast (that of its first subnet). `255.255.255.255` stays
`255.255.255.255`. On a link without MAC addresses only the interface's first subnet broadcast is
recognized as one. Nothing is parsed and nothing is proxied.

Keeping the source address is what makes replies work. A device on the target segment answers a
query by unicast to the sender's address on the source segment, and that reply is routed like any
other packet. The firewall has to allow it: it is a new flow from the target segment to the source
segment, not a reply to a state the multicast query created. Two caveats follow from the source
address being foreign to the receiving segment. A host with strict reverse path filtering
(`rp_filter = 1` on Linux) drops the datagram. A link-local IPv6 source means nothing on the other
link, so relay IPv6 only for protocols that use routable addresses.

The typical use is Roon. Its SOOD discovery sends to `239.255.90.90` and to the subnet broadcast on
UDP 9003, from servers and endpoints alike:

```toml
[reflectors.roon]
source_if = "lan"
target_if = "iot"
udp_ports = [9003]
udp_groups = ["239.255.90.90"]
udp_broadcast = true
bidirectional = true
```

### Peers

A WireGuard tunnel delivers a datagram only to the peer whose allowed addresses cover its
destination, so one sent to a group or a broadcast reaches nobody and comes back as an ICMP
unreachable. List the hosts behind such an interface in `source_peers` or `target_peers`, and every
group or broadcast the entry would send there goes to each of them as a unicast copy instead, same
port, same source, for every protocol the entry enables. A tunnel that carries multicast, such as
GRE, needs no peers. Peers work on any link; on Ethernet each copy travels in a broadcast frame,
since netflector resolves no MAC addresses. mDNS answers reach a peer the same way, and not every
client takes one: RFC 6762 has a client accept a unicast answer only to a question it asked with
the unicast-response bit. Avahi accepts any answer from the link; Apple devices accept one only
within two seconds of such a question, which iOS sends when a browse starts, so a service can drop
off an Apple device's list until its next browse, and unsolicited announcements never reach it.
Either discards an answer from outside its own subnet, so a peer's tunnel address needs a prefix
that covers netflector's. Roon for road warriors, with the server on the LAN and the phones behind
the tunnel:

```toml
[reflectors.roon-remote]
source_if = "lan"
target_if = "wg0"
target_peers = ["10.10.10.2", "10.10.10.3"]
udp_ports = [9003]
udp_groups = ["239.255.90.90"]
udp_broadcast = true
bidirectional = true
```

A tunnel client that broadcasts, as the Roon app does, needs the tunnel's real prefix,
`10.10.10.2/24` rather than `/32`: it derives the broadcast address from its own address and mask,
and under a /32 that is its own address, so the datagram never leaves it. The router has to drop
datagrams to the tunnel subnet's broadcast address (`10.10.10.255` in this example) as they leave
the tunnel interface. A WireGuard interface has no broadcast address, so the router forwards such
a datagram back into the tunnel as unicast, no peer covers it, the client gets an ICMP unreachable,
and netflector relays the forwarded copy a second time. netflector still receives the original,
since it captures ahead of the packet filter.

The relay ignores `macs`: a datagram to a group or a broadcast has no single target device. It admits
every datagram it captures, so it must not overlap a protocol that relays the same datagrams; see
[duplicate detection](#duplicate-detection). Its counters are reported as `UDP relay`, except that a
datagram a discovery protocol on the same interface also handles counts under that protocol. Its groups
are joined on `source_if` as the discovery protocols' are (see
[Reacting to address changes](#reacting-to-address-changes)). The system limits memberships per
interface: `net.ipv4.igmp_max_memberships` on Linux, 20 by default.

### Duplicate detection

Entry names must be unique across the file and the environment: a name that appears twice (including the
same name from both sources) is rejected at startup, and so is an environment tag equal to a file entry's
table key, even when `NAME` renames the entry. Beyond that, two entries that enable the same
protocol are rejected as a duplicate of that protocol only when they could reflect the same packet
twice: a shared direction, overlapping MAC selection, overlapping address-family handling, and, for
WoL, at least one shared port. The UDP relay is different. It admits every datagram it captures, so it
conflicts with any protocol, in another entry or in its own, that captures the same datagrams on the
same leg: a shared port together with a shared group or with broadcasts on both sides, or any shared
port with WoL, which captures every destination on its ports. mDNS, SSDP and WSD capture on both
interfaces regardless of the entry's direction, queries on `source_if` and responses on `target_if`,
so a relay on one of their groups conflicts with them in either direction. `macs` does not help
here: queries are accepted from any sender and the relay ignores the list. Examples: a relay on 5353
with group `224.0.0.251` next to an mDNS entry is rejected as a duplicate of mDNS; a broadcast-only
relay on 5353 is fine; WoL on port 1900 next to SSDP is fine too, because each of them accepts only
its own messages. An entry's directions are its
`source_if` → `target_if`, plus the reverse when it is `bidirectional`, so a bidirectional `lan`/`iot`
entry and a plain `iot` → `lan` one duplicate each other. MAC selection overlaps when the entries' allow-sets
share at least one device, or when either omits its MAC filter (any device). Address-family handling overlaps when both can
handle the same IP version: an `ipv4`-only and an `ipv6`-only entry never overlap, while `default`/`dual`
overlap with either. Entries that differ in interface, MAC, address family (or WoL ports), or that
enable *different* protocols, coexist.

## Trust between segments

netflector carries one segment's discovery traffic onto another, so every host on a reflected
segment is trusted with what that segment may send. The relay directions in
[per-protocol behavior](#per-protocol-behavior) decide what that is, and `bidirectional` adds
their mirror image:

- Hosts on `target_if` answer for the other side: mDNS responses, SSDP `NOTIFY`s, WSD `Hello`s,
  SSDP and WSD search replies, and the `LOCATION`s and `XAddrs` the [DIAL](#dial) and
  [WSD](#wsd-proxy) proxies follow. An mDNS response
  can claim any name, another host's `.local` hostname included, or withdraw one with a goodbye
  record (TTL 0). Address records name no service, so [`mdns_services`](#the-mdns_services-field)
  keeps them, and [`macs`](#the-macs-field) matches a source MAC the sender sets itself. Both lists
  choose what honest devices show; neither stops a hostile one. With `ssdp_keep_source = true`,
  their SSDP advertisements and replies reach `source_if` with whatever source address they carry,
  injected below the host's IP firewall like the [UDP relay](#udp-relay)'s frames.
- Hosts on `source_if` only ask: their mDNS queries, SSDP and WSD searches and magic packets cross,
  their answers, advertisements and `LOCATION`s do not. Two features go further. With `dial = true` or
  `wsd_proxy = true`, the proxy forwards any request, whatever its method (`HEAD` aside) or path, to
  the ports the device's `LOCATION`, `Application-URL` or `XAddrs` name, and the device sees it come
  from this host's address on `target_if`. A device may serve more than DIAL or WSD on those ports. The
  [UDP relay](#udp-relay) copies whatever arrives on its ports with the source address as sent, and
  on Linux and FreeBSD its frame is injected below the host's IP firewall, so a host on `source_if`
  can send it with any source address, including that of another host on either segment or of this
  host.

Where one segment is less trusted, such as guest Wi-Fi or an IoT VLAN, make it `source_if` when it
holds the clients, and leave `bidirectional` off. Where it holds the devices, their answers have to
cross: a name resolved from it is only as trustworthy as that segment. Where the protocol allows
it, relay UDP one way, from the trusted segment to the less trusted one.

The DIAL and WSD proxy listeners need a firewall rule letting `source_if`'s clients in (see
[DIAL](#dial)). Scope
it to netflector's address on `source_if`, not every address of the host (on OPNsense, the
interface's address rather than "This Firewall"): anything else listening on that address in the
port range is reachable through it too.

## Diagnostics

With `counters_interval_secs` set (and on `SIGUSR1`), one summary line per interface reports its
non-zero counters:

```log
counters eth0: recoveries=1; mDNS query reflected=42 skipped=10; SSDP search reflected=5 dropped=1; filtered=2; oversized=3
```

Per message type: `reflected` (re-emitted on the other interface), `skipped` (right protocol, wrong
direction for this leg - normal, this is the loop prevention working), `refused` (right direction,
refused by the entry's `mdns_services` - normal on a filtered entry), `dropped` (should have been
reflected but was not: a send error, a resource cap, the advertisement suppression, or a message
`mdns_services` cannot read) and `stalled`
(the egress had no source address of the packet's family yet). Interface-wide: `filtered`
(unrecognized traffic on the group), `echoed` (netflector's own re-emits handed back by the link,
as a hairpin bridge port or an access point re-broadcasting a station's multicast does; dropped
before routing), `oversized` (received frames too large to forward), `unreassembled` (fragmented
datagrams given up on) and `recoveries` (the interface was destroyed and recreated, and its capture
re-bound). `netflector(8)` carries the full definitions.

`SIGUSR1` also logs each interface's state: what its captures are bound to, and, while it is bound,
any multicast group it holds no membership of, with the reason:

```log
state eth0: bound to ifindex 4
state wg0: bound to ifindex 9; not joined: mDNS ff02::fb (the interface has no IPv6)
state eth2: parked, its name resolves to nothing
```

## Developing

[DEVELOP.md](DEVELOP.md) covers building from source, the test suites, the platform-gated code, and
what CI runs. [RELEASE.md](RELEASE.md) covers the release and packaging process.

## License

Copyright 2026 Sergii Bogomolov.

Licensed under the BSD 2-Clause License. See [LICENSE](LICENSE).
