//! Registry of minted device proxies, one per device, shared by every path that rewrites an
//! advertised address to one.

use std::fmt;
use std::net::SocketAddrV4;
use std::time::Instant;

use crate::linear_map::LinearMap;
use crate::reactor::{HandlerKey, Reactor};

use super::CaptureKey;

/// Cap on minted proxies of one kind, so one protocol's devices can't crowd out another's. At the
/// cap a new device's address is reflected unchanged rather than evicting a live proxy. Not per
/// device: the endpoint comes from the advertisement itself, so an attacker names a fresh address
/// per mint.
const MAX_PROXIES_PER_KIND: usize = 64;

/// The protocol whose advertisement named the device. A DIAL proxy also fronts the REST endpoint the
/// device's description names.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum ProxyKind {
    Dial,
    Wsd,
}

impl fmt::Display for ProxyKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Dial => "dial",
            Self::Wsd => "wsd",
        })
    }
}

/// The target is in the key: two pairs sharing a source both see one endpoint when their target
/// segments overlap.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct ProxyKey {
    pub(crate) kind: ProxyKind,
    pub(crate) source: CaptureKey,
    pub(crate) target: CaptureKey,
    pub(crate) endpoint: SocketAddrV4,
}

struct ProxyEntry {
    /// Stale once the proxy is evicted; the reactor no longer knows it.
    handler: HandlerKey,
    /// The source-side listener spliced into the device's advertised address.
    listener: SocketAddrV4,
    /// Eviction deadline, extended by each advertisement naming the device, never cut short.
    grace: Instant,
}

/// An evicted proxy's entry is pruned on the next lookup or capacity check.
pub(crate) struct ProxyRegistry {
    proxies: LinearMap<ProxyKey, ProxyEntry>,
}

impl ProxyRegistry {
    pub(crate) fn new() -> Self {
        Self {
            proxies: LinearMap::new(),
        }
    }

    /// The live proxy's listener address for `key`, its grace extended to `grace` if that is
    /// later; a stale entry (proxy evicted) is pruned and reads as absent. Never earlier: anyone on
    /// the device's segment can send its advertisement with `max-age=0`, which would evict the
    /// proxy and drop its connections.
    pub(crate) fn lookup(
        &mut self,
        key: ProxyKey,
        reactor: &Reactor,
        grace: Instant,
    ) -> Option<SocketAddrV4> {
        if let Some(entry) = self.proxies.get_mut(&key)
            && reactor.is_registered(entry.handler)
        {
            entry.grace = entry.grace.max(grace);
            return Some(entry.listener);
        }
        if self.proxies.remove(&key).is_some() {
            log::trace!(
                "{}: pruning the stale proxy entry for {}",
                key.kind,
                key.endpoint
            );
        }
        None
    }

    pub(crate) fn has_capacity(&mut self, kind: ProxyKind, reactor: &Reactor) -> bool {
        self.proxies.retain(|_, p| reactor.is_registered(p.handler));
        self.proxies
            .iter()
            .filter(|(key, _)| key.kind == kind)
            .count()
            < MAX_PROXIES_PER_KIND
    }

    pub(crate) fn insert(
        &mut self,
        key: ProxyKey,
        handler: HandlerKey,
        listener: SocketAddrV4,
        grace: Instant,
    ) {
        self.proxies.insert(
            key,
            ProxyEntry {
                handler,
                listener,
                grace,
            },
        );
    }

    pub(crate) fn next_grace(&self) -> Option<Instant> {
        self.proxies.iter().map(|(_, p)| p.grace).min()
    }

    fn evict_where(
        &mut self,
        reactor: &mut Reactor,
        reason: &str,
        evict: impl Fn(&ProxyKey, &ProxyEntry) -> bool,
    ) {
        self.proxies.retain(|key, p| {
            if evict(key, p) {
                match reactor.unregister(p.handler) {
                    Ok(_) => log::debug!(
                        "{}: evicted the proxy for {} {reason}",
                        key.kind,
                        key.endpoint
                    ),
                    Err(e) => {
                        log::warn!(
                            "{}: evicting the proxy for {} {reason} failed: {e}",
                            key.kind,
                            key.endpoint
                        );
                    }
                }
                false // drop the entry even if the teardown failed
            } else {
                reactor.is_registered(p.handler) // drop an already-evicted entry
            }
        });
    }

    pub(crate) fn sweep(&mut self, now: Instant, reactor: &mut Reactor) {
        self.evict_where(reactor, "past its grace", |_, p| now >= p.grace);
    }

    /// An address move or recreation on a proxy's source or target strands its listeners or its
    /// device-connect egress; it re-mints on the next advertisement.
    pub(crate) fn evict_on_interface_change(
        &mut self,
        reactor: &mut Reactor,
        changed: &[CaptureKey],
        reason: &str,
    ) {
        self.evict_where(reactor, reason, |key, _| {
            changed.contains(&key.source) || changed.contains(&key.target)
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    impl ProxyRegistry {
        /// The number of recorded proxies: a seam for the proxy-minting tests.
        pub(crate) fn proxy_count(&self) -> usize {
            self.proxies.len()
        }

        /// The recorded proxies' handler keys: a seam to simulate an eviction.
        pub(crate) fn handler_keys(&self) -> Vec<HandlerKey> {
            self.proxies.iter().map(|(_, p)| p.handler).collect()
        }

        /// The recorded grace for `key`: a seam to assert what a re-advertisement did to it.
        pub(crate) fn grace_of(&self, key: ProxyKey) -> Option<Instant> {
            self.proxies.get(&key).map(|p| p.grace)
        }
    }

    use std::time::Duration;

    use crate::test_support::NoopHandler;

    fn ep(n: u8) -> SocketAddrV4 {
        SocketAddrV4::new(std::net::Ipv4Addr::new(10, 0, 0, n), 8008)
    }

    fn key(s: u32, t: u32, e: SocketAddrV4) -> ProxyKey {
        ProxyKey {
            kind: ProxyKind::Dial,
            source: CaptureKey(s),
            target: CaptureKey(t),
            endpoint: e,
        }
    }

    #[test]
    #[cfg_attr(all(miri, not(target_os = "linux")), ignore = "needs a real kqueue")]
    fn next_grace_reports_the_soonest_or_none_when_empty() {
        let mut reactor = Reactor::new().unwrap();
        let mut registry = ProxyRegistry::new();
        assert_eq!(registry.next_grace(), None);

        let base = Instant::now();
        let hk1 = reactor.register(Box::new(NoopHandler));
        registry.insert(key(0, 1, ep(1)), hk1, ep(9), base + Duration::from_secs(10));
        let hk2 = reactor.register(Box::new(NoopHandler));
        registry.insert(key(0, 1, ep(2)), hk2, ep(9), base + Duration::from_secs(5));
        assert_eq!(registry.next_grace(), Some(base + Duration::from_secs(5)));
    }

    #[test]
    #[cfg_attr(all(miri, not(target_os = "linux")), ignore = "needs a real kqueue")]
    fn lookup_finds_a_live_proxy_and_prunes_an_evicted_one() {
        let mut reactor = Reactor::new().unwrap();
        let mut registry = ProxyRegistry::new();
        let hk = reactor.register(Box::new(NoopHandler));
        let base = Instant::now();
        registry.insert(key(0, 1, ep(1)), hk, ep(9), base);

        // Live: found, and its grace is extended to the later deadline.
        let refreshed = base + Duration::from_secs(30);
        assert_eq!(
            registry.lookup(key(0, 1, ep(1)), &reactor, refreshed),
            Some(ep(9))
        );
        assert_eq!(registry.grace_of(key(0, 1, ep(1))), Some(refreshed));

        // Evicted: the stale entry is pruned and reported absent.
        reactor.unregister(hk).unwrap();
        assert_eq!(registry.lookup(key(0, 1, ep(1)), &reactor, base), None);
        assert_eq!(registry.proxy_count(), 0);
    }

    #[test]
    #[cfg_attr(all(miri, not(target_os = "linux")), ignore = "needs a real kqueue")]
    fn lookup_does_not_cross_targets() {
        // Only reachable when the two target segments carry the same address.
        let mut reactor = Reactor::new().unwrap();
        let mut registry = ProxyRegistry::new();
        let base = Instant::now();
        let hk = reactor.register(Box::new(NoopHandler));
        registry.insert(key(0, 1, ep(1)), hk, ep(9), base);

        assert_eq!(
            registry.lookup(key(0, 1, ep(1)), &reactor, base),
            Some(ep(9))
        );
        assert_eq!(
            registry.lookup(key(0, 2, ep(1)), &reactor, base),
            None,
            "a different target is a different proxy"
        );
    }

    /// Insert a live `kind` proxy per index in `which`, each with its own endpoint.
    fn fill(
        registry: &mut ProxyRegistry,
        reactor: &mut Reactor,
        kind: ProxyKind,
        which: std::ops::Range<usize>,
    ) {
        let grace = Instant::now() + Duration::from_mins(1);
        for i in which {
            let hk = reactor.register(Box::new(NoopHandler));
            let ep = SocketAddrV4::new(
                std::net::Ipv4Addr::new(10, 0, 0, u8::try_from(i).unwrap()),
                8008,
            );
            registry.insert(
                ProxyKey {
                    kind,
                    ..key(0, 1, ep)
                },
                hk,
                ep,
                grace,
            );
        }
    }

    #[test]
    #[cfg_attr(all(miri, not(target_os = "linux")), ignore = "needs a real kqueue")]
    fn the_cap_refuses_a_further_mint() {
        let mut reactor = Reactor::new().unwrap();
        let mut registry = ProxyRegistry::new();
        let dial = ProxyKind::Dial;
        fill(
            &mut registry,
            &mut reactor,
            dial,
            0..MAX_PROXIES_PER_KIND - 1,
        );
        assert!(registry.has_capacity(dial, &reactor));

        fill(
            &mut registry,
            &mut reactor,
            dial,
            MAX_PROXIES_PER_KIND - 1..MAX_PROXIES_PER_KIND,
        );
        assert_eq!(registry.proxy_count(), MAX_PROXIES_PER_KIND);
        assert!(!registry.has_capacity(dial, &reactor));
    }

    #[test]
    #[cfg_attr(all(miri, not(target_os = "linux")), ignore = "needs a real kqueue")]
    fn one_kind_at_its_cap_leaves_the_other_room() {
        let mut reactor = Reactor::new().unwrap();
        let mut registry = ProxyRegistry::new();
        fill(
            &mut registry,
            &mut reactor,
            ProxyKind::Wsd,
            0..MAX_PROXIES_PER_KIND,
        );
        assert!(!registry.has_capacity(ProxyKind::Wsd, &reactor));
        assert!(registry.has_capacity(ProxyKind::Dial, &reactor));
    }

    #[test]
    #[cfg_attr(all(miri, not(target_os = "linux")), ignore = "needs a real kqueue")]
    fn capacity_prunes_evicted_entries_before_checking() {
        let mut reactor = Reactor::new().unwrap();
        let mut registry = ProxyRegistry::new();
        let dial = ProxyKind::Dial;
        fill(&mut registry, &mut reactor, dial, 0..MAX_PROXIES_PER_KIND);
        assert!(!registry.has_capacity(dial, &reactor));

        reactor.unregister(registry.handler_keys()[0]).unwrap();
        assert!(registry.has_capacity(dial, &reactor));
        assert_eq!(
            registry.proxy_count(),
            MAX_PROXIES_PER_KIND - 1,
            "the dead entry is gone, not merely skipped"
        );
    }
}
