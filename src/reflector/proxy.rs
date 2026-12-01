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

use crate::dispatch::{CaptureKey, ProxyKey, ProxyRegistry};
use crate::interface::InterfaceName;
use crate::logging::{WARN_WINDOW, log_rate};
use crate::net::is_never_a_peer;
use crate::net::tcp::TcpSocket;
use crate::reactor::Reactor;

use self::device::{DeviceProxy, Listener, names_this_host};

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

/// The source-side listener standing in for `endpoint`: the live proxy's, its grace extended to
/// `grace`, or a freshly minted one's. `None` (logged) for an endpoint that can never name a device
/// ([`is_never_a_peer`]), a device on this host, at the cap, or on a listen/register failure.
pub(crate) fn proxy_for(
    registry: &mut ProxyRegistry,
    reactor: &mut Reactor,
    placement: ProxyPlacement<'_>,
    endpoint: SocketAddrV4,
    grace: Instant,
) -> Option<SocketAddrV4> {
    // Never-a-peer only, deliberately not link-local: a link-local device stays proxyable, since
    // the proxy connects on-link from the target side.
    if is_never_a_peer(IpAddr::V4(*endpoint.ip())) {
        log::debug!("dial: {endpoint} can never name a device; not minting a proxy");
        return None;
    }
    let key = ProxyKey {
        source: placement.source_capture,
        target: placement.target_capture,
        endpoint,
    };
    if let Some(listener) = registry.lookup(key, reactor, grace) {
        log::trace!("dial: reusing the proxy for {endpoint}");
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
    let endpoint = key.endpoint;
    if !registry.has_capacity(reactor) {
        log_rate!(
            log::Level::Warn,
            WARN_WINDOW,
            "dial: proxy cap reached; reflecting {endpoint}'s LOCATION unchanged"
        );
        return None;
    }
    if names_this_host(endpoint) {
        log::debug!("dial: LOCATION {endpoint} names this host; not minting a proxy");
        return None;
    }
    let desc = listen_or_warn(placement.source, Listener::Description)?;
    let rest = listen_or_warn(placement.source, Listener::Rest)?;
    let desc_addr = desc.local_addr();
    let rest_addr = rest.local_addr();
    let watches = [(desc.as_raw_fd(), 0), (rest.as_raw_fd(), 0)];
    let proxy = DeviceProxy::new(
        placement.target,
        placement.target_iface.cloned(),
        desc,
        endpoint,
        rest,
    );
    let handler = match reactor.register_with_fds(Box::new(proxy), &watches) {
        Ok(handler) => handler,
        Err(e) => {
            log_rate!(
                log::Level::Warn,
                WARN_WINDOW,
                "dial: registering the proxy for {endpoint} failed: {e}"
            );
            return None;
        }
    };
    registry.insert(key, handler, desc_addr, grace);
    log::debug!(
        "dial: minted a proxy for {endpoint}: description listener {desc_addr}, \
         REST listener {rest_addr}"
    );
    Some(desc_addr)
}

fn listen_or_warn(source: Ipv4Addr, what: Listener) -> Option<TcpSocket> {
    match TcpSocket::listen(source) {
        Ok(listener) => Some(listener),
        Err(e) => {
            log_rate!(
                log::Level::Warn,
                WARN_WINDOW,
                "dial: binding the {what} listener on {source} failed: {e}"
            );
            None
        }
    }
}
