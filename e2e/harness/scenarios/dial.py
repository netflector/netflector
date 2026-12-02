from __future__ import annotations

import re
import sys
import time

from fixtures import DIAL_CLIENT_SOURCE_PORT, SSDP_DIAL_MSEARCH_HEX, SSDP_PORT
from harness.scenarios.proxy import ProxyRunner
from harness.settings import (
    NETFLECTOR_IFNAMES,
    NETFLECTOR_SOURCE_IFNAME,
    RECEIVER_IFNAME,
)


class DialRunner(ProxyRunner):
    PROBE = "dial"

    def start_device(self) -> None:
        # Single-homed on its segment: the device's HTTP endpoints are reachable only via
        # netflector's egress-pinned upstream connect, so the peer it records is netflector's
        # address on that segment -- never the client (which cannot route to the device's subnet
        # directly).
        ifname = self.env.backend.helper_ifname(RECEIVER_IFNAME)
        probe_args = [
            "dial-device",
            "--port",
            str(SSDP_PORT),
            "--join-group",
            self.case.group,
            "--interface",
            ifname,
            "--family",
            str(self.case.family),
            "--timeout",
            str(self.case.timeout_seconds),
            "--serve-seconds",
            str(self.case.serve_seconds),
        ]
        if self.case.passive:
            probe_args.append("--notify")
        if self.case.unreachable:
            probe_args.append("--unreachable")
        self.env.backend.start_probe("device", self.device_seg, ifname, probe_args)
        self.env.wait_for_log("device", "dial-device ready", "dial-device")

    def _client_args(
        self, netflector_authority: str, device_authority: str
    ) -> list[str]:
        # The client is single-homed on its segment. It is told netflector's address there (what
        # the rewritten authorities must point at) and the device's true address (which must never
        # leak through a rewrite).
        ifname = self.env.backend.helper_ifname(NETFLECTOR_IFNAMES[self.client_seg])
        probe_args = [
            "dial-client",
            "--port",
            str(SSDP_PORT),
            "--address",
            self.case.group,
            "--interface",
            ifname,
            "--family",
            str(self.case.family),
            "--timeout",
            str(self.case.timeout_seconds),
            "--netflector-authority",
            netflector_authority,
            "--device-authority",
            device_authority,
        ]
        if self.case.passive:
            # Listen for the relayed NOTIFY instead of sending an M-SEARCH.
            probe_args.append("--passive")
        else:
            probe_args += [
                "--source-port",
                str(DIAL_CLIENT_SOURCE_PORT),
                "--payload-hex",
                SSDP_DIAL_MSEARCH_HEX,
            ]
        if self.case.unreachable:
            # The device's upstream is dead; the fetch must fail.
            probe_args.append("--expect-fetch-failure")
        return probe_args


class DialAddressChangeRunner(DialRunner):
    # A DIAL pass, then the same pass after netflector's source IPv4 changes, then after its
    # target IPv4 changes -- each to a different same-subnet address. The device stays up (passive
    # NOTIFY + HTTP) across all three; a fresh client runs each pass. _set_address (base) does the
    # change in netflector's network view; netflector reacts on its own event loop, so each
    # change waits for the "gained IPv4 <new>" log before the next pass.
    def _different_cidr(self, cidr: str) -> str:
        # A different host on the same subnet: both backends hand out low addresses (Docker IPAM
        # .2, .3, ...; the native plan .1 and .20), so .222 is free (and .221 if the interface
        # somehow already holds .222).
        host, prefix = cidr.split("/")
        octets = host.split(".")
        octets[-1] = "222" if octets[-1] != "222" else "221"
        return f"{'.'.join(octets)}/{prefix}"

    def _change_v4(self, interface: str) -> str:
        # Replace netflector's IPv4 on `interface` with a different same-subnet address, then
        # wait for netflector to observe it -- which is when 7d evicts the now-stale proxy.
        # Returns the new host.
        old_cidr = self.env.set_address(
            interface, 4, up=False
        )  # del old, capture its CIDR
        new_cidr = self._different_cidr(old_cidr)
        self.env.set_address(
            interface, 4, up=True, cidr=new_cidr
        )  # add the different one
        new_host = new_cidr.split("/")[0]
        print(
            f"{self.case.name}: {interface} IPv4 {old_cidr} -> {new_cidr}", flush=True
        )
        self.env.wait_for_log(
            "netflector", f"gained IPv4 {new_host}", f"{interface} IPv4 change"
        )
        return new_host

    def _dial_pass(
        self, label: str, netflector_authority: str, device_authority: str
    ) -> None:
        # One full DIAL flow through netflector from a fresh client, asserting every rewrite
        # points at `netflector_authority` (netflector's CURRENT source IPv4) and never leaks
        # `device_authority`.
        role = f"client-{label.replace(' ', '-')}"
        ifname = self.env.backend.helper_ifname(NETFLECTOR_SOURCE_IFNAME)
        self.env.backend.start_probe(
            role,
            "source",
            ifname,
            self._client_args(netflector_authority, device_authority),
        )
        exit_code = self.env.backend.wait(role)
        out, err = self.env.backend.logs(role)
        if out:
            print(out, end="", flush=True)
        if err:
            print(err, end="", file=sys.stderr, flush=True)
        if exit_code != 0:
            raise RuntimeError(
                f"{self.case.name}: DIAL pass '{label}' failed with exit code {exit_code}"
            )
        print(
            f"{self.case.name}: DIAL pass '{label}' succeeded (rewrites -> {netflector_authority})",
            flush=True,
        )

    def run(self) -> None:
        self.start_device()  # passive: advertises NOTIFY + serves HTTP for serve_seconds
        device_ip = self.env.backend.probe_ip("device", "target")
        source_ip = self.env.backend.netflector_ip("source")

        # Baseline, then re-run after each interface's IPv4 moves to a different address. A
        # passing re-run requires 7d to have evicted the proxy bound to the vanished address.
        self._dial_pass("baseline", source_ip, device_ip)
        source_ip = self._change_v4("source")
        self._dial_pass("after source IPv4 change", source_ip, device_ip)
        self._change_v4("target")  # the source authority is unchanged by a target move
        self._dial_pass("after target IPv4 change", source_ip, device_ip)

        self.env.passed(self.case.name)
        if self.env.args.show_netflector_logs:
            time.sleep(0.5)
            self.env.print_netflector_logs()


class DialRecreateRunner(DialAddressChangeRunner):
    # See DialRecreateCase. Inherits the pass machinery; only the mutation differs: instead of
    # replacing addresses, it destroys and recreates one netflector interface (optionally behind a
    # decoy), synchronized on the daemon's own parking/recreation log lines.

    def _recreate(self, interface: str) -> None:
        ifname = NETFLECTOR_IFNAMES[interface]
        self.env.backend.delete_interface(interface)
        self.env.wait_for_log(
            "netflector", f"interface {ifname} is gone", f"{interface} deletion"
        )
        if self.case.decoy:
            self.env.backend.add_decoy_interface()
        self.env.backend.recreate_interface(interface)
        self.env.wait_for_log(
            "netflector",
            f"interface {ifname}: returned as ifindex",
            f"{interface} recreation",
        )
        if self.case.decoy:
            self.env.backend.remove_decoy_interface()
        self.env.check_memberships(f"after the {interface} recreation")

    def run(self) -> None:
        self.start_device()  # passive: advertises NOTIFY + serves HTTP
        device_ip = self.env.backend.probe_ip("device", "target")
        source_ip = self.env.backend.netflector_ip("source")

        self._dial_pass("baseline", source_ip, device_ip)

        interface = self.case.interface
        mark = self.env.netflector_log_mark()
        self._recreate(interface)
        if interface == "target":
            # The device sits on the target segment: on the native fabrics its wire died with the
            # interface (Docker keeps its endpoint; a fresh device is harmless and uniform).
            self.env.backend.remove("device")
            self.start_device()
            device_ip = self.env.backend.probe_ip("device", "target")
        else:
            source_ip = self.env.backend.netflector_ip(
                "source"
            )  # re-pinned to the same address
        self._dial_pass(f"after {interface} recreation", source_ip, device_ip)
        evicted = r"dial: evicted the proxy for \S+ after its interface"
        if not re.search(evicted, self.env.netflector_logged_since(mark)):
            raise RuntimeError(
                f"{self.case.name}: netflector did not evict the baseline's proxy when the "
                f"{interface} interface was recreated"
            )

        self.env.passed(self.case.name)
        if self.env.args.show_netflector_logs:
            time.sleep(0.5)
            self.env.print_netflector_logs()
