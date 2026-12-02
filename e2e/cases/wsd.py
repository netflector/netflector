from __future__ import annotations

from cases.models import RoundTripCase, TestCase, WsdProxyCase
from fixtures import (
    SSDP_MSEARCH_HEX,
    WSD_BYE_HEX,
    WSD_GROUP_V4,
    WSD_GROUP_V6,
    WSD_HELLO_FRAGMENTED_HEX,
    WSD_HELLO_HEX,
    WSD_HELLO_LINK_LOCAL_XADDRS_HEX,
    WSD_HELLO_MIXED_XADDRS_HEX,
    WSD_PORT,
    WSD_PROBE_HEX,
    wsd_capture_hex,
)

WSD_CASES = [
    # Hello/Bye announcements reflect device (target) -> client (source). A Hello sent on the target is
    # relayed verbatim to the source. (Announcement direction = "reverse".)
    TestCase(
        name="reflects_wsd_hello",
        config="config-wsd.toml",
        send_port=WSD_PORT,
        receive_port=WSD_PORT,
        expect_mac=None,
        timeout_seconds=5.0,
        send_payload_hex=WSD_HELLO_HEX,
        expect_payload_hex=WSD_HELLO_HEX,
        group=WSD_GROUP_V4,
        direction="reverse",
    ),
    # The IPv6 mirror: WSD uses the link-local ff02::c group.
    TestCase(
        name="reflects_wsd_hello_ipv6",
        config="config-wsd.toml",
        send_port=WSD_PORT,
        receive_port=WSD_PORT,
        expect_mac=None,
        timeout_seconds=5.0,
        send_payload_hex=WSD_HELLO_HEX,
        expect_payload_hex=WSD_HELLO_HEX,
        group=WSD_GROUP_V6,
        family=6,
        direction="reverse",
    ),
    # A Hello past one frame crosses both links as IP fragments.
    *(
        TestCase(
            name=f"reflects_fragmented_wsd_hello{suffix}",
            config="config-wsd.toml",
            send_port=WSD_PORT,
            receive_port=WSD_PORT,
            expect_mac=None,
            timeout_seconds=5.0,
            send_payload_hex=WSD_HELLO_FRAGMENTED_HEX,
            expect_payload_hex=WSD_HELLO_FRAGMENTED_HEX,
            group=group,
            family=family,
            direction="reverse",
        )
        for family, group, suffix in [(4, WSD_GROUP_V4, ""), (6, WSD_GROUP_V6, "_ipv6")]
    ),
    # Bye relays through the same announcement path as Hello (both classify as an announcement).
    TestCase(
        name="reflects_wsd_bye",
        config="config-wsd.toml",
        send_port=WSD_PORT,
        receive_port=WSD_PORT,
        expect_mac=None,
        timeout_seconds=5.0,
        send_payload_hex=WSD_BYE_HEX,
        expect_payload_hex=WSD_BYE_HEX,
        group=WSD_GROUP_V4,
        direction="reverse",
    ),
    # Announcements from the source segment, which the one-way entry drops.
    TestCase(
        name="bidirectional_reflects_wsd_hello_from_source",
        config="config-bidirectional.toml",
        send_port=WSD_PORT,
        receive_port=WSD_PORT,
        expect_mac=None,
        timeout_seconds=5.0,
        send_payload_hex=WSD_HELLO_HEX,
        expect_payload_hex=WSD_HELLO_HEX,
        group=WSD_GROUP_V4,
        direction="forward",
    ),
    TestCase(
        name="bidirectional_reflects_wsd_bye_from_source",
        config="config-bidirectional.toml",
        send_port=WSD_PORT,
        receive_port=WSD_PORT,
        expect_mac=None,
        timeout_seconds=5.0,
        send_payload_hex=WSD_BYE_HEX,
        expect_payload_hex=WSD_BYE_HEX,
        group=WSD_GROUP_V4,
        direction="forward",
    ),
    # A routable XAddrs URI beside the link-local one rescues the Hello from suppression.
    TestCase(
        name="reflects_wsd_hello_with_mixed_xaddrs",
        config="config-wsd.toml",
        send_port=WSD_PORT,
        receive_port=WSD_PORT,
        expect_mac=None,
        timeout_seconds=5.0,
        send_payload_hex=WSD_HELLO_MIXED_XADDRS_HEX,
        expect_payload_hex=WSD_HELLO_MIXED_XADDRS_HEX,
        group=WSD_GROUP_V4,
        direction="reverse",
    ),
    # Every XAddrs URI is link-local, so the Hello is suppressed rather than relayed.
    TestCase(
        name="ignores_wsd_link_local_only_xaddrs",
        config="config-wsd.toml",
        send_port=WSD_PORT,
        receive_port=WSD_PORT,
        expect_mac=None,
        timeout_seconds=1.5,
        send_payload_hex=WSD_HELLO_LINK_LOCAL_XADDRS_HEX,
        group=WSD_GROUP_V4,
        direction="reverse",
    ),
    # A Probe on the target hits the announcement handler, which classifies it as the search direction
    # and skips it -- never relayed to the source.
    TestCase(
        name="ignores_wsd_probe_in_announcement_direction",
        config="config-wsd.toml",
        send_port=WSD_PORT,
        receive_port=WSD_PORT,
        expect_mac=None,
        timeout_seconds=1.5,
        send_payload_hex=WSD_PROBE_HEX,
        group=WSD_GROUP_V4,
        direction="reverse",
    ),
    # A Hello on the source hits the search handler, which classifies it as the announcement direction
    # and skips it -- never relayed to the target.
    TestCase(
        name="ignores_wsd_hello_in_search_direction",
        config="config-wsd.toml",
        send_port=WSD_PORT,
        receive_port=WSD_PORT,
        expect_mac=None,
        timeout_seconds=1.5,
        send_payload_hex=WSD_HELLO_HEX,
        group=WSD_GROUP_V4,
        direction="forward",
    ),
    # A non-WSD payload on the WSD group (an SSDP M-SEARCH carries no <Action>): classified as junk and
    # dropped.
    TestCase(
        name="ignores_non_wsd_on_wsd_group",
        config="config-wsd.toml",
        send_port=WSD_PORT,
        receive_port=WSD_PORT,
        expect_mac=None,
        timeout_seconds=1.5,
        send_payload_hex=SSDP_MSEARCH_HEX,
        group=WSD_GROUP_V4,
        direction="reverse",
    ),
]


# A captured host's XAddrs reaches the client pointing at netflector, and a metadata Get through it
# reaches the host from netflector's target-side address with Host rewritten. wsdd's ProbeMatches
# and wsdd2's Hello name no XAddrs, so their client resolves.
WSD_PROXY_CASES = [
    WsdProxyCase(name="wsd_proxy_wsdd_probe_roundtrip", host="wsdd"),
    WsdProxyCase(name="wsd_proxy_wsdd2_probe_roundtrip", host="wsdd2"),
    WsdProxyCase(name="wsd_proxy_wsdd2_hello_roundtrip", host="wsdd2", passive=True),
    WsdProxyCase(name="wsd_proxy_windows_hello_roundtrip", host="windows", passive=True),
    # The mirrored pair, as in DIAL_CASES: without the echo drop each side proxies the other's re-emit.
    WsdProxyCase(
        name="wsd_proxy_wsdd_probe_roundtrip_mirrored",
        host="wsdd",
        config="config-wsd-proxy-mirrored.toml",
        expect_echoed=True,
    ),
    WsdProxyCase(
        name="wsd_proxy_windows_hello_roundtrip_mirrored",
        host="windows",
        passive=True,
        config="config-wsd-proxy-mirrored.toml",
        expect_echoed=True,
    ),
    # The second leg: client on the target, host on the source.
    WsdProxyCase(
        name="bidirectional_wsd_proxy_wsdd_probe_roundtrip_from_target",
        host="wsdd",
        config="config-wsd-proxy-mirrored.toml",
        expect_echoed=True,
        direction="reverse",
    ),
    WsdProxyCase(
        name="bidirectional_wsd_proxy_windows_hello_roundtrip_from_target",
        host="windows",
        passive=True,
        config="config-wsd-proxy-mirrored.toml",
        expect_echoed=True,
        direction="reverse",
    ),
]


def _unchanged_announcement(name: str, capture: str) -> TestCase:
    return TestCase(
        name=name,
        config="config-wsd-proxy.toml",
        send_port=WSD_PORT,
        receive_port=WSD_PORT,
        expect_mac=None,
        timeout_seconds=5.0,
        send_payload_hex=wsd_capture_hex(capture),
        expect_payload_hex=wsd_capture_hex(capture),
        group=WSD_GROUP_V4,
        direction="reverse",
    )


def _unchanged_reply(name: str, capture: str) -> RoundTripCase:
    return RoundTripCase(
        name=name,
        family=4,
        group=WSD_GROUP_V4,
        port=WSD_PORT,
        probe_hex=WSD_PROBE_HEX,
        reply_hex=wsd_capture_hex(capture),
        config="config-wsd-proxy.toml",
        evict_log="evicted WSD session",
    )


# Real messages the proxy leaves alone, each with a routable http XAddrs: wsdd's Hello lists no Types,
# and cameras and printers aren't computers.
WSD_PROXY_UNCHANGED_CASES = [
    _unchanged_announcement("wsd_proxy_relays_wsdd_hello_unchanged", "computer-wsdd-0.9-hello.xml"),
    _unchanged_announcement("wsd_proxy_relays_camera_hello_unchanged", "camera-foscam-fi9821w-hello.xml"),
    _unchanged_reply(
        "wsd_proxy_relays_camera_probematches_unchanged",
        "camera-hikvision-ds-2cd2432f-iw-probematches.xml",
    ),
    _unchanged_reply(
        "wsd_proxy_relays_printer_probematches_unchanged",
        "printer-brother-mfc-l3740cdw-probematches.xml",
    ),
]
