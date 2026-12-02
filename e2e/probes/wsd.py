"""WSD proxy device and client fixtures: a device replaying a captured host, and a Windows-like client."""

from __future__ import annotations

import argparse
import http.server
import re
import socket
import struct
import sys
import threading
import time
import uuid
from urllib.parse import urlsplit

from probes.http import http_request, url_authority
from probes.sockets import bind_reporting_conflict, join_group, own_address

# The computer name in the captured metadata responses.
COMPUTER = b"NAS-E2E/Workgroup:WORKGROUP"
_XADDRS = re.compile(rb"(<(?:\w+:)?XAddrs>)([^<]*)(<)")
_HTTP_IPV4 = re.compile(rb"http://\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?")
_ACTION = re.compile(rb"<(?:\w+:)?Action[^>]*>\s*([^<\s]+)")
_ENDPOINT = re.compile(rb"EndpointReference>\s*<(?:\w+:)?Address>\s*([^<\s]+)")


def _action(payload: bytes) -> bytes:
    found = _ACTION.search(payload)
    return found.group(1).rsplit(b"/", 1)[-1] if found else b""


def _xaddrs(payload: bytes) -> list[bytes]:
    return [uri for found in _XADDRS.finditer(payload) for uri in found.group(2).split()]


def _point_at(message: bytes, authority: str) -> bytes:
    # The captured host's IPv4 authority in every XAddrs, replaced with ours. Paths stay.
    def repoint(found: re.Match[bytes]) -> bytes:
        uris = _HTTP_IPV4.sub(f"http://{authority}".encode(), found.group(2))
        return found.group(1) + uris + found.group(3)

    return _XADDRS.sub(repoint, message)


def _multicast_from(sock: socket.socket, interface: str) -> None:
    ifindex = socket.if_nametoindex(interface)
    mreqn = struct.pack("@4s4si", b"\x00\x00\x00\x00", b"\x00\x00\x00\x00", ifindex)
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, mreqn)
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)


def wsd_device(args: argparse.Namespace) -> int:
    # Replay a captured host: announce its Hello (with --hello) and answer Probe and Resolve with its
    # captured matches, every XAddrs pointed at our own metadata endpoint, which answers with the
    # captured response as sent. As with the DIAL device, we are single-homed, so every HTTP peer must
    # be netflector's address on our segment.
    own = own_address(args.interface, 4)
    peers: set[str] = set()
    errors: list[str] = []
    state_lock = threading.Lock()
    paths: set[str] = set()

    class MetadataHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):  # noqa: ANN002 - silence the default stderr access log
            pass

        def do_POST(self):  # noqa: N802 - stdlib handler name
            length = int(self.headers.get("Content-Length", "0") or "0")
            body = self.rfile.read(length) if length else b""
            host = self.headers.get("Host")
            with state_lock:
                peers.add(self.client_address[0])
                if host != f"{own}:{port}":
                    errors.append(f"Host {host!r}, expected {own}:{port}")
                if self.path not in paths or b"/transfer/Get" not in body:
                    errors.append(f"unexpected request {self.path!r}: {body[:80]!r}")
            # Framing included: wsdd's response ends at the close.
            self.wfile.write(args.getresponse_hex)
            self.close_connection = True

    server = http.server.ThreadingHTTPServer(("0.0.0.0", 0), MetadataHandler)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    authority = f"{own}:{port}"
    hello, probe_matches, resolve_matches = (
        message and _point_at(message, authority)
        for message in (args.hello_hex, args.probematches_hex, args.resolvematches_hex)
    )
    replies = {b"Probe": probe_matches, b"Resolve": resolve_matches}
    for message in (hello, probe_matches, resolve_matches):
        paths.update(urlsplit(uri.decode()).path for uri in _xaddrs(message or b"") if _HTTP_IPV4.match(uri))

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("0.0.0.0", args.port))
        join_group(sock, socket.AF_INET, args.join_group, args.interface)
        if args.hello:
            _multicast_from(sock, args.interface)
        print(f"wsd-device ready: metadata {authority} wsd :{args.port}", flush=True)
        # A search must arrive within --timeout. Each reply keeps us up --serve-seconds longer, for
        # the metadata fetch it leads to.
        deadline = time.monotonic() + (args.serve_seconds if args.hello else args.timeout)
        next_hello = time.monotonic()
        answered = False
        while (now := time.monotonic()) < deadline:
            if args.hello and now >= next_hello:
                sock.sendto(hello, (args.join_group, args.port))
                next_hello = now + 0.5
            sock.settimeout(max(0.05, min(next_hello if args.hello else deadline, deadline) - now))
            try:
                payload, peer = sock.recvfrom(65535)
            except TimeoutError:
                continue
            reply = replies.get(_action(payload))
            if reply is None:
                continue
            sock.sendto(reply, peer)
            answered = True
            deadline = max(deadline, time.monotonic() + args.serve_seconds)
            print(f"wsd-device answered {_action(payload).decode()} from {peer[0]}:{peer[1]} "
                  f"(XAddrs {b' '.join(_xaddrs(reply)).decode() or 'none'})", flush=True)
    if not args.hello and not answered:
        print(f"wsd-device: no Probe for {args.timeout:.3f}s", file=sys.stderr, flush=True)
        return 1

    print(f"wsd-device upstream peers seen: {sorted(peers)}", flush=True)
    if errors:
        print(f"wsd-device bad requests: {errors}", file=sys.stderr, flush=True)
        return 1
    return 0


def _envelope(action: str, body: str, to: str = "urn:schemas-xmlsoap-org:ws:2005:04:discovery") -> bytes:
    return (
        '<?xml version="1.0" encoding="utf-8"?><soap:Envelope'
        ' xmlns:soap="http://www.w3.org/2003/05/soap-envelope"'
        ' xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"'
        ' xmlns:wsd="http://schemas.xmlsoap.org/ws/2005/04/discovery"><soap:Header>'
        f"<wsa:To>{to}</wsa:To><wsa:Action>{action}</wsa:Action>"
        f"<wsa:MessageID>urn:uuid:{uuid.uuid4()}</wsa:MessageID>"
        f"</soap:Header><soap:Body>{body}</soap:Body></soap:Envelope>"
    ).encode()


def _await(sock: socket.socket, timeout: float, wanted: tuple[bytes, ...]) -> bytes | None:
    deadline = time.monotonic() + timeout
    while (left := deadline - time.monotonic()) > 0:
        sock.settimeout(max(0.1, left))
        try:
            payload, peer = sock.recvfrom(65535)
        except TimeoutError:
            break
        if _action(payload) in wanted:
            print(f"wsd-client received {_action(payload).decode()} from {peer[0]}:{peer[1]}:\n"
                  f"{payload.decode('utf-8', 'replace')}", flush=True)
            return payload
    print(f"wsd-client: no {b'/'.join(wanted).decode()} for {timeout:.3f}s", file=sys.stderr, flush=True)
    return None


def _discover(args: argparse.Namespace, search: socket.socket) -> bytes | None:
    # The relayed Hello (passive) or the reply to our Probe (active), resolved if it names no XAddrs.
    if args.passive:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP) as listener:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind(("0.0.0.0", args.port))
            join_group(listener, socket.AF_INET, args.address, args.interface)
            message = _await(listener, args.timeout, (b"Hello",))
    else:
        search.sendto(args.payload_hex, (args.address, args.port))
        print(f"wsd-client sent Probe to {args.address}:{args.port}", flush=True)
        message = _await(search, args.timeout, (b"ProbeMatches",))
    if message is None or _xaddrs(message):
        return message
    endpoint = _ENDPOINT.search(message).group(1).decode()
    resolve = _envelope(
        "http://schemas.xmlsoap.org/ws/2005/04/discovery/Resolve",
        f"<wsd:Resolve><wsa:EndpointReference><wsa:Address>{endpoint}</wsa:Address>"
        "</wsa:EndpointReference></wsd:Resolve>",
    )
    search.sendto(resolve, (args.address, args.port))
    print(f"wsd-client sent Resolve for {endpoint}", flush=True)
    return _await(search, args.timeout, (b"ResolveMatches",))


def wsd_client(args: argparse.Namespace) -> int:
    # Discover the device the way Windows does and fetch its metadata through the XAddrs netflector
    # rewrote. The device is unreachable from this segment except through netflector.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP) as search:
        bind_reporting_conflict(search, "0.0.0.0", args.source_port)
        _multicast_from(search, args.interface)
        message = _discover(args, search)
    if message is None:
        return 1
    xaddrs = _xaddrs(message)
    xaddr = next((uri.decode() for uri in xaddrs if _HTTP_IPV4.match(uri)), "")
    host, _, port = url_authority(xaddr).rpartition(":") if xaddr else ("", "", "")
    if host != args.netflector_authority or any(args.device_authority.encode() in uri for uri in xaddrs):
        print(f"wsd-client: XAddrs {xaddrs!r} does not name netflector {args.netflector_authority!r}",
              file=sys.stderr, flush=True)
        return 1
    print(f"wsd-client: XAddrs rewritten to {host}:{port}", flush=True)
    endpoint = _ENDPOINT.search(message).group(1).decode()
    get = _envelope("http://schemas.xmlsoap.org/ws/2004/09/transfer/Get", "", to=endpoint)
    status, _, body = http_request(host, int(port), "POST", urlsplit(xaddr).path, 4, body=get)
    if status != 200 or COMPUTER not in body:
        print(f"wsd-client: metadata Get -> {status}: {body[:200]!r}", file=sys.stderr, flush=True)
        return 1
    print("wsd-client: metadata fetched through the proxy", flush=True)
    return 0
