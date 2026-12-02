"""The flow DIAL and the WSD proxy share: a client reaches a device on the other segment only through
netflector's proxy."""

from __future__ import annotations

import ast
import sys
import time

from cases.models import DialAddressChangeCase, DialCase, DialRecreateCase, WsdProxyCase

from harness.environment import Environment
from harness.settings import NETFLECTOR_IFNAMES


class ProxyRunner:
    # Prefix of the probe subcommands and of their log markers.
    PROBE: str

    def __init__(
        self,
        env: Environment,
        case: DialCase | DialAddressChangeCase | DialRecreateCase | WsdProxyCase,
    ) -> None:
        self.env = env
        self.case = case
        self.client_seg, self.device_seg = (
            ("source", "target")
            if case.direction == "forward"
            else ("target", "source")
        )

    def start_device(self) -> None:
        raise NotImplementedError

    def _client_args(
        self, netflector_authority: str, device_authority: str
    ) -> list[str]:
        raise NotImplementedError

    def run_client(self) -> None:
        device_ip = self.env.backend.probe_ip("device", self.device_seg)
        refl_client_side_ip = self.env.backend.netflector_ip(self.client_seg)
        ifname = self.env.backend.helper_ifname(NETFLECTOR_IFNAMES[self.client_seg])
        self.env.backend.start_probe(
            "client",
            self.client_seg,
            ifname,
            self._client_args(refl_client_side_ip, device_ip),
        )

    def wait_for_client(self) -> None:
        exit_code = self.env.backend.wait("client")
        out, err = self.env.backend.logs("client")
        if out:
            print(out, end="", flush=True)
        if err:
            print(err, end="", file=sys.stderr, flush=True)
        if exit_code != 0:
            raise RuntimeError(f"{self.PROBE}-client failed with exit code {exit_code}")

    def assert_device_verdicts(self) -> None:
        # Two device-side checks: (1) the device exits non-zero if any request reached it with a
        # Host that was not rewritten to its own authority (netflector must rewrite Host
        # client->device); (2) netflector's upstream connect is egress-pinned to the device's
        # interface, so the only peer the device recorded must be exactly netflector's address there.
        refl_target_ip = self.env.backend.netflector_ip(self.device_seg)
        exit_code = self.env.backend.wait("device")
        out, err = self.env.backend.logs("device")
        if out:
            print(out, end="", flush=True)
        if err:
            print(err, end="", file=sys.stderr, flush=True)
        if exit_code != 0:
            raise RuntimeError(
                f"{self.PROBE}-device failed with exit code {exit_code} "
                f"(a request reached it unrewritten or malformed, see its stderr)"
            )
        marker = f"{self.PROBE}-device upstream peers seen: "
        line = next((ln for ln in out.splitlines() if marker in ln), None)
        if line is None:
            raise RuntimeError(f"{self.PROBE}-device did not report the upstream peers it saw")
        seen = ast.literal_eval(line.split(marker, 1)[1].strip())
        if seen != [refl_target_ip]:
            raise RuntimeError(
                f"device saw upstream peers {seen}, expected only netflector's "
                f"{self.device_seg}-side address [{refl_target_ip!r}] (egress not pinned)"
            )
        print(
            f"{self.PROBE}: every request's Host was rewritten to the device, and every upstream connection came "
            f"from netflector's {self.device_seg}-side address {refl_target_ip}",
            flush=True,
        )

    def _force_upstream_egress_ambiguity(self) -> None:
        # Make the upstream egress pin load-bearing. The device is single-homed on the target
        # segment, so netflector's connect reaches it via target_if by routing alone, and
        # SO_BINDTODEVICE (TcpSocket PinEgress) would be untestable -- assert_device_verdicts'
        # "peer == netflector target_if address" passes even if the pin were dropped. Plant a
        # more-specific host route to the device via the WRONG interface (the client's side): an
        # unpinned connect now follows it, ARPs the device on the client's segment (where it does
        # not live) and fails, so the whole proxy flow breaks. Only the egress pin -- which
        # constrains the route lookup to the device's interface -- still reaches the device, so
        # PASS now requires it. (FreeBSD declines: its route check refuses the connect instead of
        # steering it, see NativeFreeBSDBackend.add_decoy_route.)
        device_ip = self.env.backend.probe_ip("device", self.device_seg)
        if not self.env.backend.add_decoy_route(
            device_ip, NETFLECTOR_IFNAMES[self.client_seg]
        ):
            print(
                f"{self.case.name}: no egress-pin primitive on this backend; decoy route skipped",
                flush=True,
            )

    def run(self) -> None:
        self.start_device()  # must be serving before the client searches
        if not self.case.unreachable:
            # The unreachable case asserts a PROMPT connect failure; a decoy route would change
            # the failure mode (ARP timeout vs refused), so only arm the ambiguity where we
            # assert success.
            self._force_upstream_egress_ambiguity()
        self.run_client()
        self.wait_for_client()  # client-side verdict: rewrites (or, for unreachable, the expected fail)
        if self.case.unreachable:
            self.env.backend.wait(
                "device"
            )  # no HTTP server in this mode: nothing to assert
            out, _ = self.env.backend.logs("device")
            if out:
                print(out, end="", flush=True)
        else:
            self.assert_device_verdicts()  # device-side verdict: Host rewrite + egress-pinned upstream
        if self.case.expect_echoed:
            if self.env.backend.ECHOES_OWN_FRAMES:
                self.env.wait_for_log(
                    "netflector", "echoed=", "netflector echo counter"
                )
            else:
                out, err = self.env.backend.logs("netflector")
                if "echoed=" in out + err:
                    raise RuntimeError(
                        f"{self.case.name}: echoes on a fabric that hands no frame back"
                    )
        self.env.passed(self.case.name)
        if self.env.args.show_netflector_logs:
            time.sleep(0.5)
            self.env.print_netflector_logs()
