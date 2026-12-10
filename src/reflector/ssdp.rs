//! The SSDP reflector: `NOTIFY` advertisements reflect target → source as a plain multicast
//! re-emit, `M-SEARCH`es source → target with each searcher's unicast `200 OK` routed back through
//! a per-searcher session. With `dial`, a [`ProxyRewrite`] rewrites a target→source datagram's DIAL
//! `LOCATION` to a source-side proxy on both legs. With `ssdp_keep_source`, advertisements and
//! search replies keep the device's own address.

use std::time::Duration;

use crate::config::Reflector;
use crate::dispatch::{CaptureKey, MessageType, PacketDispatcher, ProxyKind};
use crate::net::ssdp::{
    MSEARCH_MX_DEFAULT, SSDP_GROUP_V4, SSDP_GROUP_V6_LINK_LOCAL, SSDP_GROUP_V6_SITE_LOCAL,
    SSDP_PORT, SSDP_TTL, SsdpKind, advertises_only_unreachable, classify, parse_msearch_mx,
};

use super::dial::rewrite_location;
use super::proxy::ProxyRewrite;
use super::{
    BuildError, InterfaceMap, ReplyRewrite, SearchProtocol, Verdict, build_pair,
    directional_verdict,
};

impl From<SsdpKind> for MessageType {
    fn from(kind: SsdpKind) -> Self {
        match kind {
            SsdpKind::Advertisement => Self::SsdpAdvertisement,
            SsdpKind::Search => Self::SsdpSearch,
        }
    }
}

fn advertisement_verdict(payload: &[u8]) -> Verdict {
    directional_verdict(classify(payload), SsdpKind::Advertisement)
}

fn search_verdict(payload: &[u8]) -> Verdict {
    directional_verdict(classify(payload), SsdpKind::Search)
}

/// Slack past the MX window for a device's late 200 OK.
const SESSION_GRACE: Duration = Duration::from_secs(2);

fn search_window(payload: &[u8]) -> Duration {
    let mx = parse_msearch_mx(payload).unwrap_or_else(|| {
        log::debug!(
            "SSDP: M-SEARCH has no usable MX; using the default {MSEARCH_MX_DEFAULT}s window"
        );
        MSEARCH_MX_DEFAULT
    });
    Duration::from_secs(u64::from(mx)) + SESSION_GRACE
}

/// Unlike mDNS and WSD, SSDP has two IPv6 scopes.
const SSDP: SearchProtocol = SearchProtocol {
    name: "SSDP",
    announcement_kind: "advertisement",
    port: SSDP_PORT,
    ttl: SSDP_TTL,
    group_v4: SSDP_GROUP_V4,
    groups_v6: &[SSDP_GROUP_V6_LINK_LOCAL, SSDP_GROUP_V6_SITE_LOCAL],
    response_type: MessageType::SsdpResponse,
    announcement_verdict: advertisement_verdict,
    search_verdict,
    window: search_window,
    suppress: advertises_only_unreachable,
};

/// # Errors
/// As [`build_pair`].
pub(crate) fn build(
    reflector: &Reflector,
    interfaces: &InterfaceMap,
    dispatcher: &mut PacketDispatcher,
) -> Result<(), BuildError> {
    let Some(ssdp) = &reflector.ssdp else {
        return Ok(());
    };
    let (rewrite, summary) = if ssdp.dial {
        (
            Some(dial_rewrite as fn(CaptureKey) -> Box<dyn ReplyRewrite>),
            "advertisements + searches + DIAL",
        )
    } else {
        (None, "advertisements + searches")
    };
    let summary = if ssdp.keep_source {
        format!("{summary}, from the device's address")
    } else {
        summary.to_owned()
    };
    build_pair(
        reflector,
        interfaces,
        dispatcher,
        SSDP,
        rewrite,
        ssdp.keep_source,
        &summary,
    )
}

fn dial_rewrite(target: CaptureKey) -> Box<dyn ReplyRewrite> {
    Box::new(ProxyRewrite::new(ProxyKind::Dial, target, rewrite_location))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::MAX_FRAME_LEN;
    use crate::reactor::Reactor;
    use crate::reflector::proxy::ProxyPlacement;

    #[test]
    fn ssdp_reflects_both_ipv6_scopes() {
        let groups = SSDP.groups(crate::config::AddressFamily::Ipv6);
        assert_eq!(
            groups,
            [
                std::net::SocketAddr::from((SSDP_GROUP_V6_LINK_LOCAL, SSDP_PORT)),
                std::net::SocketAddr::from((SSDP_GROUP_V6_SITE_LOCAL, SSDP_PORT)),
            ]
        );
    }

    #[test]
    fn verdicts_gate_by_direction() {
        let notify = b"NOTIFY * HTTP/1.1\r\n";
        let msearch = b"M-SEARCH * HTTP/1.1\r\n";
        assert_eq!(
            advertisement_verdict(notify),
            Verdict::Reflect(MessageType::SsdpAdvertisement)
        );
        assert_eq!(
            advertisement_verdict(msearch),
            Verdict::Skip(MessageType::SsdpSearch)
        );
        assert_eq!(advertisement_verdict(b"junk"), Verdict::Junk);
        assert_eq!(
            search_verdict(msearch),
            Verdict::Reflect(MessageType::SsdpSearch)
        );
        assert_eq!(
            search_verdict(notify),
            Verdict::Skip(MessageType::SsdpAdvertisement)
        );
        assert_eq!(search_verdict(b"junk"), Verdict::Junk);
    }

    // The largest payload a capture delivers whole, IPv4 under a bare header, leaves room for the
    // proxy address the rewrite writes into LOCATION.
    #[test]
    #[cfg_attr(miri, ignore = "needs a real poll backend")]
    fn a_dial_rewrite_fits_the_largest_captured_payload() {
        let largest = MAX_FRAME_LEN - (14 + 20 + 8); // Ethernet, IPv4, UDP
        let mut payload = b"NOTIFY * HTTP/1.1\r\nNT: urn:dial-multiscreen-org:service:dial:1\r\n\
            LOCATION: http://10.0.0.5:80/dd.xml\r\nX-PAD: "
            .to_vec();
        payload.resize(largest - 4, b'x');
        payload.extend_from_slice(b"\r\n\r\n");
        let target = CaptureKey::from_u64(8);
        let mut rewrite = ProxyRewrite::new(ProxyKind::Dial, target, rewrite_location);
        let placement = ProxyPlacement {
            source_capture: CaptureKey::from_u64(7),
            source: std::net::Ipv4Addr::LOCALHOST,
            target_capture: target,
            target: std::net::Ipv4Addr::LOCALHOST,
            target_iface: None,
        };
        assert!(rewrite_location(
            &mut crate::dispatch::ProxyRegistry::new(),
            &mut Reactor::new().expect("reactor"),
            &payload,
            placement,
            rewrite.scratch_mut(),
        ));
    }
}
