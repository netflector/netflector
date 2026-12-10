//! The WSD (WS-Discovery) reflector, for ONVIF-camera / Windows-device discovery. Structurally
//! SSDP: `Hello` / `Bye` announcements reflect device → client, `Probe` / `Resolve` searches client →
//! device with their unicast `ProbeMatches` / `ResolveMatches` routed back per searcher. With
//! `wsd_proxy`, a [`ProxyRewrite`] points a computer's `XAddrs` in a target→source datagram at
//! source-side proxies on both legs.

use std::io;
use std::time::{Duration, Instant};

use crate::config::Reflector;
use crate::dispatch::{CaptureKey, MessageType, PacketDispatcher, ProxyKind, ProxyRegistry};
use crate::logging::{WARN_WINDOW, log_rate};
use crate::net::http::parse_authority;
use crate::net::wsd::{
    WSD_GROUP_V4, WSD_GROUP_V6, WSD_PORT, WSD_TTL, WsdKind, advertises_only_unreachable, classify,
    computer_xaddrs_uris,
};
use crate::reactor::Reactor;

use super::proxy::{ProxyPlacement, ProxyRewrite, proxy_for};
use super::{
    BuildError, InterfaceMap, ReplyRewrite, SearchProtocol, Verdict, build_pair,
    directional_verdict,
};

impl From<WsdKind> for MessageType {
    fn from(kind: WsdKind) -> Self {
        match kind {
            WsdKind::Announcement => Self::WsdAnnouncement,
            WsdKind::Search => Self::WsdSearch,
        }
    }
}

fn announcement_verdict(payload: &[u8]) -> Verdict {
    directional_verdict(classify(payload), WsdKind::Announcement)
}

fn search_verdict(payload: &[u8]) -> Verdict {
    directional_verdict(classify(payload), WsdKind::Search)
}

/// A `Probe` / `Resolve` carries no MX, so the window is fixed: WS-Discovery caps the match delay
/// at ~500 ms, the rest is slack.
const SESSION_WINDOW: Duration = Duration::from_secs(5);

fn window(_: &[u8]) -> Duration {
    SESSION_WINDOW
}

/// Unlike SSDP, only the link-local IPv6 scope.
const WSD: SearchProtocol = SearchProtocol {
    name: "WSD",
    announcement_kind: "announcement",
    port: WSD_PORT,
    ttl: WSD_TTL,
    group_v4: WSD_GROUP_V4,
    groups_v6: &[WSD_GROUP_V6],
    response_type: MessageType::WsdResponse,
    announcement_verdict,
    search_verdict,
    window,
    suppress: advertises_only_unreachable,
};

/// # Errors
/// As [`build_pair`].
pub(crate) fn build(
    reflector: &Reflector,
    interfaces: &InterfaceMap,
    dispatcher: &mut PacketDispatcher,
) -> Result<(), BuildError> {
    let Some(wsd) = &reflector.wsd else {
        return Ok(());
    };
    let (rewrite, summary) = if wsd.proxy {
        (
            Some(proxy_rewrite as fn(CaptureKey) -> Box<dyn ReplyRewrite>),
            "announcements + searches + proxy",
        )
    } else {
        (None, "announcements + searches")
    };
    build_pair(
        reflector, interfaces, dispatcher, WSD, rewrite, false, summary,
    )
}

fn proxy_rewrite(target: CaptureKey) -> Box<dyn ReplyRewrite> {
    Box::new(ProxyRewrite::new(ProxyKind::Wsd, target, rewrite_xaddrs))
}

/// WS-Discovery messages carry no lifetime, so every relayed message naming the device extends it.
const PROXY_GRACE: Duration = Duration::from_mins(30);

/// Point every `http://` IPv4 URI in a computer's `XAddrs` at a source-side proxy for its endpoint.
/// Only computers: a printer's or camera's `XAddrs` names its web interface or API, which the proxy
/// would open to the source segment. `true`: the rewritten datagram is in `out`. `false`: forward
/// `payload` unchanged (no such URI, no proxy per [`proxy_for`], or a rewrite that didn't fit
/// `out`).
fn rewrite_xaddrs(
    registry: &mut ProxyRegistry,
    reactor: &mut Reactor,
    payload: &[u8],
    placement: ProxyPlacement<'_>,
    out: &mut impl io::Write,
) -> bool {
    splice_proxies(registry, reactor, payload, placement, out).unwrap_or_else(|_| {
        log_rate!(
            log::Level::Warn,
            WARN_WINDOW,
            "wsd: rewritten XAddrs exceed the scratch buffer; forwarding verbatim"
        );
        false
    })
}

/// `Ok(false)`: no URI was rewritten. `Err`: the rewrite outgrew `out`.
fn splice_proxies(
    registry: &mut ProxyRegistry,
    reactor: &mut Reactor,
    payload: &[u8],
    placement: ProxyPlacement<'_>,
    out: &mut impl io::Write,
) -> io::Result<bool> {
    let grace = Instant::now() + PROXY_GRACE;
    let mut copied = 0;
    let mut rewrote = false;
    for (offset, uri) in computer_xaddrs_uris(payload) {
        let Some(authority) = parse_authority(uri, false) else {
            log::debug!(
                "wsd: XAddrs URI {} is not a rewritable IPv4 http URL; leaving it unproxied",
                uri.escape_ascii()
            );
            continue;
        };
        let Some(listener) = proxy_for(
            registry,
            reactor,
            placement,
            ProxyKind::Wsd,
            authority.endpoint,
            grace,
        ) else {
            continue;
        };
        let start = offset + authority.offset;
        out.write_all(&payload[copied..start])?;
        write!(out, "{listener}")?;
        copied = start + authority.len;
        rewrote = true;
    }
    if rewrote {
        out.write_all(&payload[copied..])?;
    }
    Ok(rewrote)
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;
    use crate::dispatch::ProxyKey;
    use crate::net::stream_buffer::StreamBuffer;
    use crate::test_support::wsd_capture;

    /// A `Hello` shaped like wsdd's, advertising a Samba host's metadata endpoint.
    const WSDD_HELLO: &str = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\
        <soap:Envelope xmlns:soap=\"http://www.w3.org/2003/05/soap-envelope\" \
        xmlns:wsa=\"http://schemas.xmlsoap.org/ws/2004/08/addressing\" \
        xmlns:wsd=\"http://schemas.xmlsoap.org/ws/2005/04/discovery\">\
        <soap:Header><wsa:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</wsa:To>\
        <wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Hello</wsa:Action>\
        <wsa:MessageID>urn:uuid:2c8f6a1e-0000-4000-8000-000000000001</wsa:MessageID></soap:Header>\
        <soap:Body><wsd:Hello><wsa:EndpointReference>\
        <wsa:Address>urn:uuid:5e1c0a10-0000-4000-8000-0000000000aa</wsa:Address>\
        </wsa:EndpointReference><wsd:Types>wsdp:Device pub:Computer</wsd:Types>\
        <wsd:XAddrs>http://10.0.0.5:5357/5e1c0a10-0000-4000-8000-0000000000aa</wsd:XAddrs>\
        <wsd:MetadataVersion>1</wsd:MetadataVersion></wsd:Hello></soap:Body></soap:Envelope>";

    /// Rewrite `payload` into a `Vec`, proxying on loopback: `None` to forward verbatim.
    fn rewrite(
        registry: &mut ProxyRegistry,
        reactor: &mut Reactor,
        payload: &[u8],
    ) -> Option<String> {
        let mut out = Vec::new();
        rewrite_xaddrs(registry, reactor, payload, placement(), &mut out)
            .then(|| String::from_utf8(out).expect("the rewrite keeps UTF-8"))
    }

    fn placement() -> ProxyPlacement<'static> {
        ProxyPlacement {
            source_capture: CaptureKey::from_u64(7),
            source: Ipv4Addr::LOCALHOST,
            target_capture: CaptureKey::from_u64(8),
            target: Ipv4Addr::LOCALHOST,
            target_iface: None,
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "needs a real poll backend")]
    fn a_hello_xaddrs_points_at_the_proxy() {
        let mut reactor = Reactor::new().expect("reactor");
        let mut registry = ProxyRegistry::new();
        let text = rewrite(&mut registry, &mut reactor, WSDD_HELLO.as_bytes())
            .expect("an http XAddrs is proxied");
        let expected_prefix = WSDD_HELLO.split("http://10.0.0.5").next().unwrap();
        assert!(text.starts_with(expected_prefix), "{text}");
        assert!(
            text.contains("<wsd:XAddrs>http://127.0.0.1:"),
            "XAddrs names the proxy: {text}"
        );
        assert!(
            text.contains("/5e1c0a10-0000-4000-8000-0000000000aa</wsd:XAddrs>"),
            "the path survives: {text}"
        );
        assert!(
            !text.contains("10.0.0.5"),
            "the device address is gone: {text}"
        );
        assert_eq!(registry.proxy_count(), 1);
    }

    #[test]
    #[cfg_attr(miri, ignore = "needs a real poll backend")]
    fn every_computer_match_is_proxied_and_other_schemes_are_kept() {
        let mut reactor = Reactor::new().expect("reactor");
        let mut registry = ProxyRegistry::new();
        let matches = b"<d:ProbeMatches><d:ProbeMatch><d:Types>pub:Computer</d:Types>\
            <d:XAddrs>https://10.0.0.7/x http://10.0.0.5:5357/a</d:XAddrs></d:ProbeMatch>\
            <d:ProbeMatch><d:Types>pub:Computer</d:Types>\
            <d:XAddrs>http://10.0.0.6/b http://[fe80::1]:5357/b</d:XAddrs></d:ProbeMatch>\
            </d:ProbeMatches>";
        let text = rewrite(&mut registry, &mut reactor, matches).expect("proxied");
        assert!(
            text.contains("https://10.0.0.7/x http://127.0.0.1:"),
            "{text}"
        );
        assert!(
            text.contains(" http://[fe80::1]:5357/b</d:XAddrs>"),
            "{text}"
        );
        assert!(
            !text.contains("10.0.0.5") && !text.contains("10.0.0.6"),
            "{text}"
        );
        let listeners: Vec<&str> = text
            .split("http://127.0.0.1:")
            .skip(1)
            .map(|rest| rest.split('/').next().unwrap())
            .collect();
        assert_eq!(listeners.len(), 2, "{text}");
        assert_ne!(listeners[0], listeners[1], "one listener per endpoint");
        assert_eq!(registry.proxy_count(), 2);
    }

    #[test]
    #[cfg_attr(miri, ignore = "needs a real poll backend")]
    fn a_proxy_outlives_its_last_message_by_the_grace() {
        let mut reactor = Reactor::new().expect("reactor");
        let mut registry = ProxyRegistry::new();
        let before = Instant::now();
        rewrite(&mut registry, &mut reactor, WSDD_HELLO.as_bytes()).expect("proxied");
        let after = Instant::now();
        let key = ProxyKey {
            kind: ProxyKind::Wsd,
            source: placement().source_capture,
            target: placement().target_capture,
            endpoint: "10.0.0.5:5357".parse().unwrap(),
        };
        let grace = registry.grace_of(key).expect("the proxy is recorded");
        assert!(
            (before + PROXY_GRACE..=after + PROXY_GRACE).contains(&grace),
            "grace {grace:?} is the message's time plus {PROXY_GRACE:?}"
        );
    }

    #[test]
    #[cfg_attr(miri, ignore = "needs a real poll backend")]
    fn one_endpoint_gets_one_proxy() {
        let mut reactor = Reactor::new().expect("reactor");
        let mut registry = ProxyRegistry::new();
        let first = rewrite(&mut registry, &mut reactor, WSDD_HELLO.as_bytes()).expect("first");
        let again = rewrite(&mut registry, &mut reactor, WSDD_HELLO.as_bytes()).expect("again");
        assert_eq!(first, again, "the same listener is reused");
        assert_eq!(registry.proxy_count(), 1);
    }

    #[test]
    #[cfg_attr(miri, ignore = "needs a real poll backend")]
    fn real_captures_are_proxied_for_computers_only() {
        let mut reactor = Reactor::new().expect("reactor");
        let mut registry = ProxyRegistry::new();
        // The device authority the rewrite replaces, or `None` to forward verbatim.
        for ((name, msg), device) in [
            (wsd_capture!("computer-wsdd-0.9-hello.xml"), None),
            (
                wsd_capture!("computer-wsdd-0.9-resolvematches.xml"),
                Some("10.88.0.3:5357"),
            ),
            (
                wsd_capture!("computer-wsdd2-1.8.7-probematches.xml"),
                Some("10.88.0.3:3702"),
            ),
            (
                wsd_capture!("computer-windows10-vm-hello.xml"),
                Some("192.168.1.187:5357"),
            ),
            (wsd_capture!("camera-reolink-probematches.xml"), None),
            (
                wsd_capture!("printer-lexmark-mx310dn-probematches.xml"),
                None,
            ),
        ] {
            let text = rewrite(&mut registry, &mut reactor, msg);
            match device {
                Some(device) => {
                    let text = text.unwrap_or_else(|| panic!("{name} is proxied"));
                    assert!(
                        text.contains("<wsd:XAddrs>http://127.0.0.1:") && !text.contains(device),
                        "{name}: {text}"
                    );
                }
                None => assert_eq!(text, None, "{name}"),
            }
        }
    }

    #[test]
    #[cfg_attr(all(miri, not(target_os = "linux")), ignore = "needs a real kqueue")]
    fn a_message_with_nothing_to_proxy_is_forwarded_verbatim() {
        let mut reactor = Reactor::new().expect("reactor");
        let mut registry = ProxyRegistry::new();
        let computer = |xaddrs: &str| {
            format!(
                "<d:Hello><d:Types>pub:Computer</d:Types><d:XAddrs>{xaddrs}</d:XAddrs></d:Hello>"
            )
        };
        for payload in [
            computer("http://nas.local:5357/a https://10.0.0.5/b"),
            computer("http://[2001:db8::5]:5357/a"),
            // Never a device: forwarded for the suppression to judge.
            computer("http://127.0.0.1:5357/a"),
            // Not a computer.
            "<d:Hello><d:Types>wprt:PrintDeviceType</d:Types>\
             <d:XAddrs>http://10.0.0.5:80/wsd</d:XAddrs></d:Hello>"
                .into(),
            // A computer leaving.
            "<d:Bye><d:Types>pub:Computer</d:Types>\
             <d:XAddrs>http://10.0.0.5:5357/a</d:XAddrs></d:Bye>"
                .into(),
        ] {
            assert_eq!(
                rewrite(&mut registry, &mut reactor, payload.as_bytes()),
                None,
                "{payload}"
            );
        }
        assert_eq!(registry.proxy_count(), 0);
    }

    #[test]
    #[cfg_attr(miri, ignore = "needs a real poll backend")]
    fn a_rewrite_that_outgrows_the_sink_is_forwarded_verbatim() {
        let mut reactor = Reactor::new().expect("reactor");
        let mut registry = ProxyRegistry::new();
        let payload = WSDD_HELLO.as_bytes();
        let mut sink = StreamBuffer::with_capacity(payload.len());
        assert!(!rewrite_xaddrs(
            &mut registry,
            &mut reactor,
            payload,
            placement(),
            &mut sink
        ));
        assert_eq!(
            registry.proxy_count(),
            1,
            "the sink, not the URI, refused it"
        );
    }

    #[test]
    fn verdicts_gate_by_direction() {
        let hello = b"<a:Action>http://x/Hello</a:Action>";
        let probe = b"<a:Action>http://x/Probe</a:Action>";
        assert_eq!(
            announcement_verdict(hello),
            Verdict::Reflect(MessageType::WsdAnnouncement)
        );
        assert_eq!(
            announcement_verdict(probe),
            Verdict::Skip(MessageType::WsdSearch)
        );
        assert_eq!(announcement_verdict(b"junk"), Verdict::Junk);
        assert_eq!(
            search_verdict(probe),
            Verdict::Reflect(MessageType::WsdSearch)
        );
        assert_eq!(
            search_verdict(hello),
            Verdict::Skip(MessageType::WsdAnnouncement)
        );
        assert_eq!(search_verdict(b"junk"), Verdict::Junk);
    }
}
