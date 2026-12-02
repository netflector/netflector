"""An HTTP/1.1 client for the proxy probes."""

from __future__ import annotations

import socket


def http_request(host, port, method, path, family, body=b""):
    fam = socket.AF_INET6 if family == 6 else socket.AF_INET
    with socket.socket(fam, socket.SOCK_STREAM) as sock:
        sock.settimeout(8.0)
        sock.connect((host, port) if family == 4 else (host, port, 0, 0))
        req = (f"{method} {path} HTTP/1.1\r\nHost: {host}:{port}\r\n"
               f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n").encode() + body
        sock.sendall(req)
        # Read the full header block first.
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = sock.recv(4096)
            if not chunk:
                break
            buf += chunk
        if b"\r\n\r\n" not in buf:
            raise ConnectionError("no complete HTTP response (upstream aborted)")
        head, _, rest = buf.partition(b"\r\n\r\n")
        lines = head.decode("latin-1").split("\r\n")
        status = int(lines[0].split(" ")[1])
        headers = {}
        for line in lines[1:]:
            key, _, value = line.partition(":")
            headers[key.strip().lower()] = value.strip()
        # Read the body per its framing rather than waiting for the connection close: netflector
        # defers the client-side close to its eviction timer, so an EOF-driven read would block on that.
        if headers.get("transfer-encoding", "").lower() == "chunked":
            while not rest.endswith(b"0\r\n\r\n"):
                chunk = sock.recv(4096)
                if not chunk:
                    break
                rest += chunk
        elif "content-length" in headers:
            need = int(headers["content-length"])
            while len(rest) < need:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                rest += chunk
        else:
            # Close-delimited (wsdd answers HTTP/1.0 without Content-Length): the proxy must pass the
            # device's close on, or this read times out.
            while chunk := sock.recv(4096):
                rest += chunk
    return status, headers, rest


def url_authority(url: str) -> str:
    # Strip scheme + path: http://host:port/p -> host:port (IPv6 literals keep their brackets).
    return url.split("://", 1)[1].split("/", 1)[0]
