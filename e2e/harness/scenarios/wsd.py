from __future__ import annotations

from fixtures import WSD_HOSTS, WSD_PORT, WSD_PROBE_HEX, WSD_PROXY_CLIENT_SOURCE_PORT
from harness.scenarios.proxy import ProxyRunner
from harness.settings import NETFLECTOR_IFNAMES, RECEIVER_IFNAME


class WsdProxyRunner(ProxyRunner):
    # The proxy flow with a captured host and a Windows-like client: the host's XAddrs must reach the
    # client rewritten, and the metadata Get must reach the host through the egress-pinned proxy.
    PROBE = "wsd"

    def start_device(self) -> None:
        ifname = self.env.backend.helper_ifname(RECEIVER_IFNAME)
        host = WSD_HOSTS[self.case.host]
        probe_args = [
            "wsd-device",
            "--port",
            str(WSD_PORT),
            "--join-group",
            self.case.group,
            "--interface",
            ifname,
            "--timeout",
            str(self.case.timeout_seconds),
            "--serve-seconds",
            str(self.case.serve_seconds),
            "--getresponse-hex",
            host.get_response,
        ]
        for flag, message in [
            ("--hello-hex", host.hello),
            ("--probematches-hex", host.probe_matches),
            ("--resolvematches-hex", host.resolve_matches),
        ]:
            if message is not None:
                probe_args += [flag, message]
        if self.case.passive:
            probe_args.append("--hello")
        self.env.backend.start_probe("device", self.device_seg, ifname, probe_args)
        self.env.wait_for_log("device", "wsd-device ready", "wsd-device")

    def _client_args(
        self, netflector_authority: str, device_authority: str
    ) -> list[str]:
        ifname = self.env.backend.helper_ifname(NETFLECTOR_IFNAMES[self.client_seg])
        probe_args = [
            "wsd-client",
            "--port",
            str(WSD_PORT),
            "--address",
            self.case.group,
            "--interface",
            ifname,
            "--timeout",
            str(self.case.timeout_seconds),
            "--netflector-authority",
            netflector_authority,
            "--device-authority",
            device_authority,
            "--source-port",
            str(WSD_PROXY_CLIENT_SOURCE_PORT),
        ]
        if self.case.passive:
            probe_args.append("--passive")
        else:
            probe_args += ["--payload-hex", WSD_PROBE_HEX]
        return probe_args
