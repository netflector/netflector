//! The device proxy: one per device, fronting the device's HTTP endpoints on the source subnet so
//! its address never leaks. [`connection`] is the per-connection HTTP byte splice, [`device`] the
//! per-device reactor handler that accepts clients and opens device connections confined to the
//! target interface ([`egress`]). A reflector's rewrite reaches it through [`proxy_for`].
//!
//! The proxy's lifetime is owned by the [`ProxyRegistry`], not the proxy itself: the proxy never
//! sees the advertisements that refresh it.

mod connection;
mod device;
mod egress;

use std::net::{IpAddr, Ipv4Addr, SocketAddrV4};
use std::os::fd::AsRawFd;
use std::time::Instant;

use crate::dispatch::{CaptureKey, PacketDispatcher, ProxyKey, ProxyKind, ProxyRegistry};
use crate::interface::{InterfaceAddresses, InterfaceName};
use crate::logging::{WARN_WINDOW, log_rate};
use crate::net::MAX_FRAME_LEN;
use crate::net::is_never_a_peer;
use crate::net::packet::Packet;
use crate::net::stream_buffer::StreamBuffer;
use crate::net::tcp::TcpSocket;
use crate::reactor::Reactor;

use self::device::{DeviceProxy, Listener, names_this_host};
use super::{ReplyRewrite, Rewrite};

/// Where a minted proxy sits: listeners bind on `source`, device connections egress-pin to
/// `target`/`target_iface`, and an IPv4 address change on either capture evicts it.
#[derive(Clone, Copy)]
pub(crate) struct ProxyPlacement<'a> {
    pub(crate) source_capture: CaptureKey,
    pub(crate) source: Ipv4Addr,
    pub(crate) target_capture: CaptureKey,
    pub(crate) target: Ipv4Addr,
    /// `None` skips the egress pin.
    pub(crate) target_iface: Option<&'a InterfaceName>,
}

/// A protocol's rewrite of one datagram: `true` once the rewritten datagram is in the sink, `false`
/// to forward the original.
pub(crate) type ApplyRewrite =
    fn(&mut ProxyRegistry, &mut Reactor, &[u8], ProxyPlacement<'_>, &mut StreamBuffer) -> bool;

/// The [`ReplyRewrite`] that points a device's advertised address at a source-side proxy. The
/// device's address and interface resolve through `target` per rewrite, so nothing is cached across
/// an address change.
pub(crate) struct ProxyRewrite {
    kind: ProxyKind,
    target: CaptureKey,
    apply: ApplyRewrite,
    /// A captured payload falls short of [`MAX_FRAME_LEN`] by at least its headers. A rewrite that
    /// grows past that is forwarded verbatim.
    scratch: StreamBuffer,
}

impl ProxyRewrite {
    pub(crate) fn new(kind: ProxyKind, target: CaptureKey, apply: ApplyRewrite) -> Self {
        Self {
            kind,
            target,
            apply,
            scratch: StreamBuffer::with_capacity(MAX_FRAME_LEN),
        }
    }
}

impl ReplyRewrite for ProxyRewrite {
    fn rewrite<'a>(
        &'a mut self,
        packet: &Packet,
        egress: CaptureKey,
        dispatcher: &mut PacketDispatcher,
        reactor: &mut Reactor,
    ) -> Rewrite<'a> {
        let (Some(source), Some(target)) = (
            dispatcher
                .egress_addrs(egress)
                .and_then(InterfaceAddresses::v4),
            dispatcher
                .egress_addrs(self.target)
                .and_then(InterfaceAddresses::v4),
        ) else {
            log::debug!(
                "{}: source or target has no IPv4; proxy rewrite skipped",
                self.kind
            );
            return Rewrite::Verbatim;
        };
        let (registry, target_iface) = dispatcher.proxy_registry(self.target);
        let placement = ProxyPlacement {
            source_capture: egress,
            source,
            target_capture: self.target,
            target,
            target_iface,
        };
        self.scratch.clear();
        if (self.apply)(
            registry,
            reactor,
            packet.payload,
            placement,
            &mut self.scratch,
        ) {
            Rewrite::Replaced(self.scratch.pending())
        } else {
            Rewrite::Verbatim
        }
    }

    /// The rewritten address names our own egress-side listener, reachable from that link whatever
    /// its address class.
    fn keeps_advertised_addresses(&self) -> bool {
        false
    }
}

/// The source-side listener standing in for `endpoint`: the live proxy's, its grace extended to
/// `grace`, or a freshly minted one's. `None` (logged) for an endpoint that can never name a device
/// ([`is_never_a_peer`]), a device on this host, at the cap, or on a listen/register failure.
pub(crate) fn proxy_for(
    registry: &mut ProxyRegistry,
    reactor: &mut Reactor,
    placement: ProxyPlacement<'_>,
    kind: ProxyKind,
    endpoint: SocketAddrV4,
    grace: Instant,
) -> Option<SocketAddrV4> {
    // Never-a-peer only, deliberately not link-local: a link-local device stays proxyable, since
    // the proxy connects on-link from the target side.
    if is_never_a_peer(IpAddr::V4(*endpoint.ip())) {
        log::debug!("{kind}: {endpoint} can never name a device; not minting a proxy");
        return None;
    }
    let key = ProxyKey {
        kind,
        source: placement.source_capture,
        target: placement.target_capture,
        endpoint,
    };
    if let Some(listener) = registry.lookup(key, reactor, grace) {
        log::trace!("{kind}: reusing the proxy for {endpoint}");
        return Some(listener);
    }
    mint_proxy(registry, reactor, placement, key, grace)
}

fn mint_proxy(
    registry: &mut ProxyRegistry,
    reactor: &mut Reactor,
    placement: ProxyPlacement<'_>,
    key: ProxyKey,
    grace: Instant,
) -> Option<SocketAddrV4> {
    let ProxyKey { kind, endpoint, .. } = key;
    if !registry.has_capacity(kind, reactor) {
        log_rate!(
            log::Level::Warn,
            WARN_WINDOW,
            "{kind}: proxy cap reached; reflecting {endpoint} unproxied"
        );
        return None;
    }
    if names_this_host(kind, endpoint) {
        log::debug!("{kind}: {endpoint} names this host; not minting a proxy");
        return None;
    }
    let desc = listen_or_warn(kind, placement.source, Listener::Description)?;
    let rest = match kind {
        ProxyKind::Dial => Some(listen_or_warn(kind, placement.source, Listener::Rest)?),
        ProxyKind::Wsd => None,
    };
    let desc_addr = desc.local_addr();
    let rest_addr = rest.as_ref().map(TcpSocket::local_addr);
    let desc_watch = (desc.as_raw_fd(), 0);
    let rest_watch = rest.as_ref().map(|rest| (rest.as_raw_fd(), 0));
    let proxy = Box::new(DeviceProxy::new(
        kind,
        placement.target,
        placement.target_iface.cloned(),
        desc,
        endpoint,
        rest,
    ));
    let registered = match rest_watch {
        Some(rest_watch) => reactor.register_with_fds(proxy, &[desc_watch, rest_watch]),
        None => reactor.register_with_fds(proxy, &[desc_watch]),
    };
    let handler = match registered {
        Ok(handler) => handler,
        Err(e) => {
            log_rate!(
                log::Level::Warn,
                WARN_WINDOW,
                "{kind}: registering the proxy for {endpoint} failed: {e}"
            );
            return None;
        }
    };
    registry.insert(key, handler, desc_addr, grace);
    match rest_addr {
        Some(rest_addr) => log::debug!(
            "{kind}: minted a proxy for {endpoint}: description listener {desc_addr}, \
             REST listener {rest_addr}"
        ),
        None => log::debug!("{kind}: minted a proxy for {endpoint} on {desc_addr}"),
    }
    Some(desc_addr)
}

fn listen_or_warn(kind: ProxyKind, source: Ipv4Addr, what: Listener) -> Option<TcpSocket> {
    match TcpSocket::listen(source) {
        Ok(listener) => Some(listener),
        Err(e) => {
            log_rate!(
                log::Level::Warn,
                WARN_WINDOW,
                "{kind}: binding the {what} listener on {source} failed: {e}"
            );
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    impl ProxyRewrite {
        /// The scratch a rewrite writes into: a seam to check what fits it.
        pub(crate) fn scratch_mut(&mut self) -> &mut StreamBuffer {
            &mut self.scratch
        }
    }
}
