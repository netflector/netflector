//! The SSDP-side entry to the device proxy for DIAL: [`rewrite_location`] rewrites a DIAL message's
//! `LOCATION` to a source-side proxy for the device's description.

use std::io;
use std::time::{Duration, Instant};

use crate::dispatch::{ProxyKind, ProxyRegistry};
use crate::logging::{WARN_WINDOW, log_rate};
use crate::net::ssdp::dial::{
    dial_location_value, is_dial_service_message, parse_cache_control_max_age,
    parse_dial_location_authority,
};
use crate::reactor::Reactor;

use super::proxy::{ProxyPlacement, proxy_for};

/// The grace without a `CACHE-CONTROL: max-age`: the UDA-recommended minimum (DIAL's own example
/// advertises `max-age=1800`).
const DEFAULT_DESC_GRACE: Duration = Duration::from_mins(30);

/// Bounds how long one (possibly spoofed) advertisement can pin a scarce proxy slot; well above any
/// real device's re-advertise interval.
const MAX_DESC_GRACE: Duration = Duration::from_hours(2);

/// Rewrite a DIAL message's `LOCATION` to a source-side description proxy, minting one if none is
/// live for the device and extending its grace either way. `true`: the rewritten datagram is in
/// `out`. `false`: forward `payload` unchanged (not DIAL, an unrewritable `LOCATION`, no proxy per
/// [`proxy_for`], or a rewrite that didn't fit `out`); a `LOCATION` that can never name a device is
/// also `false`, and the reflector's suppression then drops it.
pub(crate) fn rewrite_location(
    registry: &mut ProxyRegistry,
    reactor: &mut Reactor,
    payload: &[u8],
    placement: ProxyPlacement<'_>,
    out: &mut impl io::Write,
) -> bool {
    if !is_dial_service_message(payload) {
        return false;
    }
    let Some(location) = parse_dial_location_authority(payload) else {
        log::debug!(
            "dial: LOCATION {} is not a rewritable IPv4 http URL; forwarding the message unproxied",
            dial_location_value(payload).map_or_else(|| "(absent)".into(), String::from_utf8_lossy)
        );
        return false;
    };
    let max_age = parse_cache_control_max_age(payload).map_or(DEFAULT_DESC_GRACE, |seconds| {
        Duration::from_secs(u64::from(seconds)).min(MAX_DESC_GRACE)
    });
    let Some(desc_addr) = proxy_for(
        registry,
        reactor,
        placement,
        ProxyKind::Dial,
        location.endpoint,
        Instant::now() + max_age,
    ) else {
        return false;
    };
    // The rewrite can grow the datagram; a fixed-capacity sink fails rather than truncates.
    let fits = out.write_all(&payload[..location.offset]).is_ok()
        && write!(out, "{desc_addr}").is_ok()
        && out
            .write_all(&payload[location.offset + location.len..])
            .is_ok();
    if !fits {
        log_rate!(
            log::Level::Warn,
            WARN_WINDOW,
            "dial: rewritten LOCATION for {} exceeds the scratch buffer; forwarding verbatim",
            location.endpoint
        );
    }
    fits
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddrV4};
    use std::thread::sleep;

    use super::*;
    use crate::dispatch::{CaptureKey, ProxyKey, ProxyKind};
    use crate::net::is_never_a_peer;

    /// A DIAL advertisement whose `LOCATION` names device endpoint `10.0.0.5:8008`, `max-age=1800`.
    const DIAL_ADVERT: &[u8] =
        b"NOTIFY * HTTP/1.1\r\nNT: urn:dial-multiscreen-org:service:dial:1\r\n\
        LOCATION: http://10.0.0.5:8008/dd.xml\r\nCACHE-CONTROL: max-age=1800\r\n\r\n";

    /// The device endpoint `DIAL_ADVERT` resolves to (with [`advert_source`], the registry key).
    const ADVERT_ENDPOINT: &str = "10.0.0.5:8008";

    /// The key `rewrite_advert`'s proxy is recorded under.
    fn advert_key(endpoint: SocketAddrV4) -> ProxyKey {
        ProxyKey {
            kind: ProxyKind::Dial,
            source: advert_source(),
            target: advert_target(),
            endpoint,
        }
    }

    /// The source capture `rewrite_advert` keys its proxy under.
    fn advert_source() -> CaptureKey {
        CaptureKey::from_u64(7)
    }

    /// The target capture `rewrite_advert`'s proxy egresses device connections on.
    fn advert_target() -> CaptureKey {
        CaptureKey::from_u64(8)
    }

    /// Rewrite `payload` like a reflector would (into a `Vec` sink), returning the rewritten datagram,
    /// or `None` to forward verbatim.
    fn rewrite_advert(
        registry: &mut ProxyRegistry,
        reactor: &mut Reactor,
        payload: &[u8],
    ) -> Option<Vec<u8>> {
        let mut buf = Vec::new();
        let placement = ProxyPlacement {
            source_capture: advert_source(),
            source: Ipv4Addr::LOCALHOST,
            target_capture: advert_target(),
            target: Ipv4Addr::LOCALHOST,
            target_iface: None,
        };
        rewrite_location(registry, reactor, payload, placement, &mut buf).then_some(buf)
    }

    #[test]
    #[cfg_attr(miri, ignore = "needs a real poll backend")]
    fn rewrite_location_mints_a_proxy_and_rewrites_to_its_desc_listener() {
        let mut reactor = Reactor::new().expect("reactor");
        let mut registry = ProxyRegistry::new();
        let rewritten = rewrite_advert(&mut registry, &mut reactor, DIAL_ADVERT)
            .expect("a DIAL LOCATION is rewritten");
        let text = String::from_utf8_lossy(&rewritten);
        assert!(
            text.contains("LOCATION: http://127.0.0.1:"),
            "LOCATION points at the source-side proxy: {text}"
        );
        assert!(
            !text.contains("10.0.0.5:8008"),
            "the device address no longer leaks: {text}"
        );
        assert_eq!(registry.proxy_count(), 1, "exactly one proxy minted");
        assert!(
            reactor.is_registered(registry.handler_keys()[0]),
            "the minted proxy is registered in the reactor"
        );
    }

    #[test]
    #[cfg_attr(miri, ignore = "needs a real poll backend")]
    fn rewrite_location_reuses_a_live_proxy_for_the_same_device() {
        let mut reactor = Reactor::new().expect("reactor");
        let mut registry = ProxyRegistry::new();
        let first = rewrite_advert(&mut registry, &mut reactor, DIAL_ADVERT).expect("first");
        let second = rewrite_advert(&mut registry, &mut reactor, DIAL_ADVERT).expect("second");
        assert_eq!(first, second, "the same proxy (and desc port) is reused");
        assert_eq!(registry.proxy_count(), 1, "no second proxy is minted");
    }

    #[test]
    #[cfg_attr(miri, ignore = "needs a real poll backend")]
    fn rewrite_location_refreshes_the_grace_on_every_advertisement() {
        let mut reactor = Reactor::new().expect("reactor");
        let mut registry = ProxyRegistry::new();
        let endpoint = ADVERT_ENDPOINT.parse().unwrap();
        assert!(rewrite_advert(&mut registry, &mut reactor, DIAL_ADVERT).is_some());
        let first_grace = registry
            .grace_of(advert_key(endpoint))
            .expect("a grace was recorded");
        sleep(Duration::from_millis(5)); // let the monotonic clock advance
        // A re-advertisement reuses the proxy but pushes its grace forward.
        assert!(rewrite_advert(&mut registry, &mut reactor, DIAL_ADVERT).is_some());
        let second_grace = registry
            .grace_of(advert_key(endpoint))
            .expect("grace still recorded");
        assert!(
            second_grace > first_grace,
            "the grace is refreshed on reuse"
        );
        assert_eq!(registry.proxy_count(), 1, "still one proxy");
    }

    #[test]
    #[cfg_attr(miri, ignore = "needs a real poll backend")]
    fn rewrite_location_remints_after_the_proxy_is_evicted() {
        let mut reactor = Reactor::new().expect("reactor");
        let mut registry = ProxyRegistry::new();
        let first = rewrite_advert(&mut registry, &mut reactor, DIAL_ADVERT).expect("first");
        // The proxy unregisters itself after a failed accept, leaving its registry entry stale.
        reactor
            .unregister(registry.handler_keys()[0])
            .expect("unregister the proxy");
        let reminted = rewrite_advert(&mut registry, &mut reactor, DIAL_ADVERT).expect("re-minted");
        assert_ne!(
            first, reminted,
            "a fresh proxy on a new port replaces the evicted one"
        );
        assert_eq!(
            registry.proxy_count(),
            1,
            "the stale entry is replaced, not duplicated"
        );
    }

    #[test]
    #[cfg_attr(miri, ignore = "needs a real poll backend")]
    fn an_interface_change_evicts_a_proxy_by_source_or_target() {
        let mut reactor = Reactor::new().expect("reactor");
        let mut registry = ProxyRegistry::new();
        rewrite_advert(&mut registry, &mut reactor, DIAL_ADVERT).expect("minted");
        let handler = registry.handler_keys()[0];

        // A change on an unrelated interface leaves the proxy alone.
        registry.evict_on_interface_change(&mut reactor, &[CaptureKey::from_u64(99)], "test");
        assert_eq!(
            registry.proxy_count(),
            1,
            "an unrelated interface change spares it"
        );
        assert!(reactor.is_registered(handler));

        // A change on its source interface evicts and unregisters it.
        registry.evict_on_interface_change(&mut reactor, &[advert_source()], "test");
        assert_eq!(
            registry.proxy_count(),
            0,
            "a source interface change evicts it"
        );
        assert!(!reactor.is_registered(handler), "and unregisters it");

        // A re-mint is evicted just the same by a change on its target interface.
        rewrite_advert(&mut registry, &mut reactor, DIAL_ADVERT).expect("re-minted");
        let handler = registry.handler_keys()[0];
        registry.evict_on_interface_change(&mut reactor, &[advert_target()], "test");
        assert_eq!(
            registry.proxy_count(),
            0,
            "a target interface change evicts it too"
        );
        assert!(!reactor.is_registered(handler));
    }

    #[test]
    #[cfg_attr(miri, ignore = "needs a real poll backend")]
    fn evict_on_interface_change_prunes_an_already_evicted_entry() {
        let mut reactor = Reactor::new().expect("reactor");
        let mut registry = ProxyRegistry::new();
        rewrite_advert(&mut registry, &mut reactor, DIAL_ADVERT).expect("minted");
        // The proxy unregisters itself after a failed accept, out from under the registry.
        reactor
            .unregister(registry.handler_keys()[0])
            .expect("unregister the proxy");
        // An interface change matching no live proxy still prunes the now-stale entry.
        registry.evict_on_interface_change(&mut reactor, &[], "test");
        assert_eq!(
            registry.proxy_count(),
            0,
            "the already-evicted entry is pruned"
        );
    }

    #[test]
    #[cfg_attr(all(miri, not(target_os = "linux")), ignore = "needs a real kqueue")]
    fn rewrite_location_forwards_non_dial_and_unrewritable_messages_unchanged() {
        let mut reactor = Reactor::new().expect("reactor");
        let mut registry = ProxyRegistry::new();
        // Not a DIAL service message: left alone despite a rewritable LOCATION.
        let upnp = b"NOTIFY * HTTP/1.1\r\nNT: urn:schemas-upnp-org:device:MediaServer:1\r\n\
            LOCATION: http://10.0.0.5:8008/dd.xml\r\n\r\n";
        assert!(rewrite_advert(&mut registry, &mut reactor, upnp).is_none());
        // DIAL, but the LOCATION isn't a rewritable IPv4 http URL.
        let bad = b"NOTIFY * HTTP/1.1\r\nNT: urn:dial-multiscreen-org:service:dial\r\n\
            LOCATION: https://tv.local/dd.xml\r\n\r\n";
        assert!(rewrite_advert(&mut registry, &mut reactor, bad).is_none());
        assert_eq!(registry.proxy_count(), 0, "nothing is minted for either");
    }

    #[test]
    #[cfg_attr(all(miri, not(target_os = "linux")), ignore = "needs a real kqueue")]
    fn rewrite_location_refuses_a_never_a_peer_device() {
        let mut reactor = Reactor::new().expect("reactor");
        let mut registry = ProxyRegistry::new();
        for advert in [
            &b"NOTIFY * HTTP/1.1\r\nNT: urn:dial-multiscreen-org:service:dial:1\r\n\
                LOCATION: http://127.0.0.1:8008/dd.xml\r\n\r\n"[..],
            &b"NOTIFY * HTTP/1.1\r\nNT: urn:dial-multiscreen-org:service:dial:1\r\n\
                LOCATION: http://0.0.0.0:8008/dd.xml\r\n\r\n"[..],
            &b"NOTIFY * HTTP/1.1\r\nNT: urn:dial-multiscreen-org:service:dial:1\r\n\
                LOCATION: http://239.255.255.250:8008/dd.xml\r\n\r\n"[..],
        ] {
            assert!(rewrite_advert(&mut registry, &mut reactor, advert).is_none());
        }
        assert_eq!(
            registry.proxy_count(),
            0,
            "no proxy is minted for a non-device"
        );
    }

    #[test]
    #[cfg_attr(miri, ignore = "needs a real poll backend")]
    fn rewrite_location_refuses_a_device_on_this_host() {
        let own = crate::interface::host_v4_addrs()
            .expect("getifaddrs")
            .into_iter()
            .find(|ip| !is_never_a_peer(IpAddr::V4(*ip)))
            .expect("a non-loopback IPv4 address on this host");
        let advert = format!(
            "NOTIFY * HTTP/1.1\r\nNT: urn:dial-multiscreen-org:service:dial:1\r\n\
             LOCATION: http://{own}:8008/dd.xml\r\n\r\n"
        );
        let mut reactor = Reactor::new().expect("reactor");
        let mut registry = ProxyRegistry::new();
        assert!(rewrite_advert(&mut registry, &mut reactor, advert.as_bytes()).is_none());
        assert_eq!(registry.proxy_count(), 0, "no proxy is minted for {own}");
    }

    #[test]
    #[cfg_attr(miri, ignore = "needs a real poll backend")]
    fn rewrite_location_proxies_a_link_local_device() {
        let mut reactor = Reactor::new().expect("reactor");
        let mut registry = ProxyRegistry::new();
        let advert = b"NOTIFY * HTTP/1.1\r\nNT: urn:dial-multiscreen-org:service:dial:1\r\n\
            LOCATION: http://169.254.9.9:8008/dd.xml\r\n\r\n";
        assert!(rewrite_advert(&mut registry, &mut reactor, advert).is_some());
        assert_eq!(
            registry.proxy_count(),
            1,
            "a link-local device is proxyable on-link"
        );
    }

    #[test]
    #[cfg_attr(miri, ignore = "needs a real poll backend")]
    fn the_registry_sweep_evicts_a_proxy_past_its_grace() {
        let mut reactor = Reactor::new().expect("reactor");
        let mut registry = ProxyRegistry::new();
        assert!(rewrite_advert(&mut registry, &mut reactor, DIAL_ADVERT).is_some());
        let key = registry.handler_keys()[0];
        // Within its grace (the advert's max-age is 1800s), the proxy survives the sweep.
        registry.sweep(Instant::now(), &mut reactor);
        assert_eq!(
            registry.proxy_count(),
            1,
            "a proxy within its grace survives"
        );
        assert!(reactor.is_registered(key));
        // Past the grace, the sweep evicts it and unregisters it from the reactor.
        registry.sweep(Instant::now() + Duration::from_secs(2000), &mut reactor);
        assert_eq!(registry.proxy_count(), 0, "the past-grace proxy is evicted");
        assert!(
            !reactor.is_registered(key),
            "and torn down from the reactor"
        );
    }

    #[test]
    #[cfg_attr(miri, ignore = "needs a real poll backend")]
    fn a_max_age_of_zero_does_not_evict_a_live_proxy() {
        let mut reactor = Reactor::new().expect("reactor");
        let mut registry = ProxyRegistry::new();
        assert!(rewrite_advert(&mut registry, &mut reactor, DIAL_ADVERT).is_some());
        let key = advert_key(ADVERT_ENDPOINT.parse().unwrap());
        let granted = registry.grace_of(key).expect("a grace was recorded");
        // Anyone on the device's segment can send its advertisement with max-age=0.
        let spoofed = b"NOTIFY * HTTP/1.1\r\nNT: urn:dial-multiscreen-org:service:dial:1\r\n\
            LOCATION: http://10.0.0.5:8008/dd.xml\r\nCACHE-CONTROL: max-age=0\r\n\r\n";
        assert!(rewrite_advert(&mut registry, &mut reactor, spoofed).is_some());
        assert_eq!(
            registry.grace_of(key),
            Some(granted),
            "the grace is not cut"
        );
        registry.sweep(Instant::now(), &mut reactor);
        assert_eq!(registry.proxy_count(), 1, "the proxy outlives the sweep");
    }

    #[test]
    #[cfg_attr(miri, ignore = "needs a real poll backend")]
    fn rewrite_location_clamps_an_oversized_max_age() {
        let mut reactor = Reactor::new().expect("reactor");
        let mut registry = ProxyRegistry::new();
        // A spoofed advertisement with an enormous max-age must not pin the proxy slot for ~136 years.
        let advert = b"NOTIFY * HTTP/1.1\r\nNT: urn:dial-multiscreen-org:service:dial:1\r\n\
            LOCATION: http://10.0.0.5:8008/dd.xml\r\nCACHE-CONTROL: max-age=4294967295\r\n\r\n";
        assert!(rewrite_advert(&mut registry, &mut reactor, advert).is_some());
        let ceiling = Instant::now() + MAX_DESC_GRACE;
        let grace = registry
            .grace_of(advert_key(ADVERT_ENDPOINT.parse().unwrap()))
            .expect("a grace was recorded");
        assert!(
            grace <= ceiling,
            "an oversized max-age is clamped to MAX_DESC_GRACE"
        );
    }
}
