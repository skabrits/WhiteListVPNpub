#!/usr/bin/env python3
"""Relay endpoint for Yandex WebDAV Pack Proxy."""
from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import re
import socket
import time
from contextlib import AsyncExitStack
from dataclasses import dataclass, field
from typing import Dict, Optional

from aiohttp import web
from dotenv import load_dotenv

import sys

from yd_transport import (
    FT_CLOSE,
    FT_DATA,
    FT_EOF,
    FT_ERROR,
    FT_OPEN,
    FT_OPEN_OK,
    FT_STATUS,
    FRAME_NAMES,
    Frame,
    LaneReader,
    LaneWriter,
    PackReader,
    PackWriter,
    WebDAVClient,
    RestDiskClient,
    StreamReassembler,
    base_path,
    bool_env,
    classify_host_port,
    float_env,
    host_name,
    int_env,
    maybe_autotune_webdav,
    maybe_autotune_rest,
    choose_data_write_backend,
    choose_data_read_backend,
    autotune_snapshot,
    apply_autotune_lane_policy,
    apply_autotune_lane_policy_v74,
    per_process_rps,
    run_name,
    setup_logging,
    transport_dirs,
    webdav_credentials,
    webdav_url,
)




def directional_rps(direction: str) -> float:
    """Independent WebDAV budget per transport direction.

    Full-duplex pack transport must not let local_to_relay reads starve
    relay_to_local writes, or vice versa.  Defaults to the configured RPS per
    direction; set YD_WEBDAV_FULL_DUPLEX_RPS=0 to split the old budget.
    """
    base = per_process_rps()
    specific = os.getenv(f"YD_WEBDAV_{direction.upper()}_RPS")
    if specific:
        try:
            return float(specific)
        except ValueError:
            return base
    if bool_env("YD_WEBDAV_FULL_DUPLEX_RPS", True):
        return base
    return max(0.5, base * (0.55 if direction == "read" else 0.45))



def data_lane_backend(kind: str) -> str:
    """Raw backend setting for priority-lane DATA packs.

    v66 keeps `auto` as auto until after WebDAV/REST autotune.  v65 resolved
    auto to REST merely because a token existed, which was wrong.
    """
    raw = (
        os.getenv(f"YD_DATA_LANE_{kind.upper()}_BACKEND")
        or os.getenv("YD_DATA_LANE_BACKEND")
        or ("auto" if (kind == "write" or bool_env("YD_DATA_LANE_READ_AUTOTUNE", True)) else "webdav")
    ).strip().lower()
    if raw not in {"auto", "webdav", "rest", "extra-rest"}:
        logging.warning("unknown YD_DATA_LANE_%s_BACKEND=%r; using auto", kind.upper(), raw)
        return "auto" if kind == "write" else "webdav"
    return raw


def unique_clients(*clients):
    out = []
    seen = set()
    for c in clients:
        if c is None or not hasattr(c, "limiter"):
            continue
        if id(c) not in seen:
            out.append(c)
            seen.add(id(c))
    return tuple(out)

def aggregate_webdav(*clients: WebDAVClient) -> dict:
    clients = tuple(c for c in clients if c is not None and hasattr(c, "limiter"))
    snaps = [c.limiter.snapshot() for c in clients]
    if not snaps:
        return {}
    return {
        "configured_rps": sum(x.get("configured_rps", 0.0) for x in snaps),
        "effective_rps": sum(x.get("effective_rps", 0.0) for x in snaps),
        "min_rps": sum(x.get("min_rps", 0.0) for x in snaps),
        "total_429": sum(x.get("total_429", 0) for x in snaps),
        "total_requests": sum(x.get("total_requests", 0) for x in snaps),
        "total_errors": sum(x.get("total_errors", 0) for x in snaps),
        "directions": snaps,
    }


def _suppressed_dns_re() -> re.Pattern[str]:
    # Some mobile pages deliberately probe optional IPv6/captive-network endpoints.
    # A DNS miss for such a probe must not look like a transport-wide failure.
    pat = os.getenv("YD_SUPPRESS_DNS_ERROR_RE", r"(^|\.)ipv6-internet\.yandex\.net$")
    try:
        return re.compile(pat, re.I)
    except re.error:
        return re.compile(r"(^|\.)ipv6-internet\.yandex\.net$", re.I)


def is_suppressed_upstream_error(host: str, exc: BaseException) -> bool:
    if not isinstance(exc, socket.gaierror):
        return False
    return bool_env("YD_SUPPRESS_EXPECTED_DNS_ERRORS", True) and bool(_suppressed_dns_re().search(host.lower().rstrip(".")))


def expected_error_payload(host: str, port: int, exc: BaseException) -> bytes:
    msg = f"expected-upstream-open-failed for {host}:{port}: {exc!r}"
    return msg.encode("utf-8", "replace")


def bulk_read_target_bytes() -> int:
    return int_env("YD_DATA_BULK_READ_TARGET_BYTES", int_env("YD_BULK_READ_TARGET_BYTES", 4 * 1024 * 1024))


def _upstream_proxy_raw() -> str:
    raw = os.getenv("YD_RELAY_UPSTREAM_PROXY") or os.getenv("YD_UPSTREAM_PROXY") or ""
    # Do not accidentally inherit system HTTPS_PROXY by default: that can route
    # Yandex transport itself or localhost diagnostics through an unexpected
    # corporate proxy.  Enable explicitly when desired.
    if not raw and bool_env("YD_RELAY_UPSTREAM_PROXY_FROM_ENV", False):
        raw = os.getenv("HTTPS_PROXY") or os.getenv("HTTP_PROXY") or os.getenv("https_proxy") or os.getenv("http_proxy") or ""
    return raw.strip()


def upstream_proxy_status() -> dict:
    raw = _upstream_proxy_raw()
    if not raw:
        return {"enabled": False}
    try:
        from urllib.parse import urlsplit
        u = urlsplit(raw if "://" in raw else "http://" + raw)
        host = u.hostname or ""
        port = u.port or (443 if u.scheme == "https" else 8080)
        return {"enabled": True, "scheme": u.scheme or "http", "host": host, "port": port, "auth": bool(u.username)}
    except Exception as exc:
        return {"enabled": True, "error": repr(exc)[:200]}


def _authority_for_connect(host: str, port: int) -> str:
    # CONNECT authority needs brackets for IPv6 literals.
    if ":" in host and not host.startswith("["):
        return f"[{host}]:{port}"
    return f"{host}:{port}"


async def open_upstream_connection(host: str, port: int) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    """Open upstream TCP robustly, optionally through a remote HTTP proxy.

    Architecture with proxy enabled:
      local_proxy <-> Yandex.Disk transport <-> relay_worker
      relay_worker <-> remote HTTP/HTTPS proxy <-> actual website

    For raw TCP tunnels the relay always uses HTTP CONNECT to the remote proxy,
    regardless of whether the final destination is port 80 or 443.  This is the
    correct proxy primitive for CONNECT-based browser traffic.
    """
    import base64
    import ssl
    from urllib.parse import unquote, urlsplit

    total_timeout = float_env("YD_UPSTREAM_CONNECT_TIMEOUT", 30.0)
    ipv4_first = bool_env("YD_UPSTREAM_IPV4_FIRST", os.name == "nt")
    fallback = bool_env("YD_UPSTREAM_CONNECT_FALLBACK_UNSPEC", True)
    last_exc: Optional[BaseException] = None

    async def _connect_direct(dst_host: str, dst_port: int, *, use_tls: bool = False, server_hostname: Optional[str] = None, **kw):
        timeout = kw.pop("_timeout", total_timeout)
        ssl_ctx = None
        if use_tls:
            ssl_ctx = ssl.create_default_context()
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(dst_host, dst_port, ssl=ssl_ctx, server_hostname=server_hostname if use_tls else None, **kw),
            timeout=timeout,
        )
        sock = writer.get_extra_info("socket")
        if sock is not None:
            try:
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except Exception:
                pass
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
            except Exception:
                pass
        return reader, writer

    async def _open_direct(dst_host: str, dst_port: int, *, use_tls: bool = False, server_hostname: Optional[str] = None):
        nonlocal last_exc
        if ipv4_first and not use_tls:
            try:
                return await _connect_direct(dst_host, dst_port, family=socket.AF_INET, _timeout=min(float_env("YD_UPSTREAM_IPV4_CONNECT_TIMEOUT", 12.0), total_timeout))
            except Exception as exc:
                last_exc = exc
                logging.debug("IPv4 upstream connect failed for %s:%s: %r", dst_host, dst_port, exc)
                if not fallback:
                    raise
        try:
            kwargs = {}
            if bool_env("YD_UPSTREAM_HAPPY_EYEBALLS", True) and not use_tls:
                kwargs.update({"happy_eyeballs_delay": float_env("YD_UPSTREAM_HAPPY_EYEBALLS_DELAY", 0.25), "interleave": 1})
            return await _connect_direct(dst_host, dst_port, use_tls=use_tls, server_hostname=server_hostname, **kwargs)
        except TypeError:
            return await _connect_direct(dst_host, dst_port, use_tls=use_tls, server_hostname=server_hostname)
        except Exception:
            if last_exc is not None and not fallback:
                raise last_exc
            raise

    proxy = _upstream_proxy_raw()
    if not proxy:
        return await _open_direct(host, port)

    u = urlsplit(proxy if "://" in proxy else "http://" + proxy)
    scheme = (u.scheme or "http").lower()
    if scheme not in ("http", "https"):
        raise OSError(f"unsupported YD_RELAY_UPSTREAM_PROXY scheme: {scheme!r}; use http:// or https://")
    proxy_host = u.hostname
    if not proxy_host:
        raise OSError("YD_RELAY_UPSTREAM_PROXY has no hostname")
    proxy_port = u.port or (443 if scheme == "https" else 8080)
    proxy_timeout = float_env("YD_RELAY_UPSTREAM_PROXY_CONNECT_TIMEOUT", total_timeout)

    reader, writer = await _open_direct(proxy_host, proxy_port, use_tls=(scheme == "https"), server_hostname=proxy_host)
    authority = _authority_for_connect(host, int(port))
    headers = [
        f"CONNECT {authority} HTTP/1.1",
        f"Host: {authority}",
        "Proxy-Connection: keep-alive",
        "Connection: keep-alive",
        "User-Agent: yd-webdav-pack-proxy/73",
    ]
    if u.username is not None:
        user = unquote(u.username or "")
        pwd = unquote(u.password or "") if u.password is not None else ""
        token = base64.b64encode(f"{user}:{pwd}".encode("utf-8")).decode("ascii")
        headers.append(f"Proxy-Authorization: Basic {token}")
    req = ("\r\n".join(headers) + "\r\n\r\n").encode("ascii")
    writer.write(req)
    await writer.drain()

    buf = b""
    deadline = time.monotonic() + proxy_timeout
    while b"\r\n\r\n" not in buf:
        left = deadline - time.monotonic()
        if left <= 0:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            raise TimeoutError(f"upstream proxy CONNECT timeout for {authority} via {proxy_host}:{proxy_port}")
        chunk = await asyncio.wait_for(reader.read(4096), timeout=min(left, 5.0))
        if not chunk:
            writer.close()
            raise OSError(f"upstream proxy closed while CONNECTing {authority}")
        buf += chunk
        if len(buf) > int_env("YD_RELAY_UPSTREAM_PROXY_MAX_HEADER", 65536):
            writer.close()
            raise OSError("upstream proxy CONNECT response header too large")

    header = buf.split(b"\r\n\r\n", 1)[0].decode("iso-8859-1", "replace")
    status_line = header.splitlines()[0] if header.splitlines() else ""
    parts = status_line.split()
    code = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
    if code < 200 or code >= 300:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        raise OSError(f"upstream proxy CONNECT {authority} failed: {status_line}")
    logging.debug("upstream proxy CONNECT ok %s via %s://%s:%s", authority, scheme, proxy_host, proxy_port)
    return reader, writer


@dataclass
class RelayStream:
    sid: int
    host: str
    port: int
    relay: "Relay"
    queue: asyncio.Queue[Optional[bytes]] = field(default_factory=asyncio.Queue)
    stream_class: str = "foreground"
    bulk: bool = False
    writer: Optional[asyncio.StreamWriter] = None
    closed: bool = False
    opened_at: float = 0.0
    last_activity: float = 0.0
    client_bytes: int = 0
    server_bytes: int = 0
    client_frames: int = 0
    server_frames: int = 0
    recent_server_start: float = 0.0
    recent_server_bytes: int = 0
    state: str = "queued"
    close_reason: str = ""
    error: str = ""

    def touch(self) -> None:
        self.last_activity = time.monotonic()

    def snapshot(self) -> dict:
        now = time.monotonic()
        return {
            "sid": self.sid,
            "target": f"{self.host}:{self.port}",
            "class": self.stream_class,
            "bulk": self._dynamic_bulk(),
            "state": self.state,
            "age_s": max(0.0, now - self.opened_at),
            "idle_s": max(0.0, now - self.last_activity),
            "queue": self.queue.qsize(),
            "client_bytes": self.client_bytes,
            "server_bytes": self.server_bytes,
            "client_frames": self.client_frames,
            "server_frames": self.server_frames,
            "close_reason": self.close_reason,
            "error": self.error,
        }

    async def run(self) -> None:
        tcp_to_pack: Optional[asyncio.Task] = None
        pack_to_tcp: Optional[asyncio.Task] = None
        try:
            self.opened_at = self.opened_at or time.monotonic()
            self.last_activity = self.last_activity or self.opened_at
            if self.closed:
                return
            self.state = "connecting"
            logging.info("sid=%s connect %s:%s [%s]", self.sid, self.host, self.port, self.stream_class)
            reader, writer = await open_upstream_connection(self.host, self.port)
            self.writer = writer
            self.state = "open"
            self.touch()
            await self.relay.to_local.send(FT_OPEN_OK, self.sid, priority=0)
            self.relay.frames_to_local += 1
            self.relay.from_local.boost()

            tcp_to_pack = asyncio.create_task(self._tcp_to_pack(reader), name=f"tcp-to-pack:{self.sid}")
            pack_to_tcp = asyncio.create_task(self._pack_to_tcp(), name=f"pack-to-tcp:{self.sid}")
            done, _pending = await asyncio.wait({tcp_to_pack, pack_to_tcp}, return_when=asyncio.FIRST_COMPLETED)
            if tcp_to_pack in done:
                self.close_reason = "upstream-eof"
                if pack_to_tcp is not None:
                    pack_to_tcp.cancel()
            else:
                # Client half-closed.  Keep receiving upstream response until remote EOF.
                self.close_reason = "client-eof"
                try:
                    await tcp_to_pack
                finally:
                    if pack_to_tcp is not None:
                        pack_to_tcp.cancel()
        except Exception as exc:
            # WinError 121 usually means the upstream TCP operation timed out on Windows.
            if getattr(exc, "winerror", None) == 121:
                self.close_reason = self.close_reason or "upstream-timeout"
            if isinstance(exc, socket.gaierror):
                self.close_reason = self.close_reason or "upstream-dns-failed"
                cache_key = f"{self.host.lower().rstrip('.')}:{self.port}"
                self.relay.negative_dns_cache[cache_key] = time.monotonic() + float_env("YD_DNS_NEGATIVE_CACHE_S", 300.0)
            suppressed = is_suppressed_upstream_error(self.host, exc)
            msg = f"relay error for {self.host}:{self.port}: {exc!r}"
            self.error = "" if suppressed else msg
            self.state = "error"
            if suppressed:
                self.relay.expected_open_failures += 1
                logging.info("sid=%s expected upstream open failure for %s:%s: %r", self.sid, self.host, self.port, exc)
                await self.relay.to_local.send(FT_ERROR, self.sid, expected_error_payload(self.host, self.port, exc), priority=0)
            else:
                self.relay.error_total += 1
                self.relay.last_error = msg[:500]
                logging.warning("sid=%s %s", self.sid, msg)
                await self.relay.to_local.send(FT_ERROR, self.sid, msg.encode("utf-8", "replace"), priority=0)
            self.relay.frames_to_local += 1
        finally:
            await self.close(send_close=True, reason=self.close_reason or self.state or "finished")

    async def _pack_to_tcp(self) -> None:
        while not self.closed:
            item = await self.queue.get()
            if item is None:
                try:
                    if self.writer is not None and self.writer.can_write_eof():
                        self.writer.write_eof()
                        await self.writer.drain()
                except Exception:
                    pass
                return
            if self.writer is None:
                await asyncio.sleep(0.01)
                await self.queue.put(item)
                continue
            self.writer.write(item)
            await self.writer.drain()
            self.client_bytes += len(item)
            self.client_frames += 1
            self.state = "open"
            self.touch()

    def _dynamic_bulk(self, next_size: int = 0) -> bool:
        """Infer bulk behavior from observed flow, never from hostname.

        A stream becomes bulk when it has already moved enough data, produces
        large frames, has high recent throughput, or already owns a large
        pending window in the relay->local writer.  This avoids hardcoding
        video/CDN hostnames and adapts to any large download.
        """
        projected = self.server_bytes + max(0, next_size)
        if next_size >= int_env("YD_BULK_INFER_FRAME_BYTES", 96 * 1024):
            return True
        if projected >= int_env("YD_BULK_INFER_TOTAL_BYTES", 256 * 1024):
            return True
        if self.server_frames >= int_env("YD_BULK_INFER_FRAMES", 4):
            avg = projected / max(1, self.server_frames)
            if avg >= int_env("YD_BULK_INFER_AVG_FRAME_BYTES", 24 * 1024):
                return True
        # Downstream-dominant streams are usually bulk/object transfers even if
        # chunks are not individually huge.  This is behavioural, not hostname-based.
        if projected >= int_env("YD_BULK_INFER_RATIO_MIN_SERVER_BYTES", 128 * 1024):
            ratio_base = max(1, self.client_bytes)
            if projected / ratio_base >= float_env("YD_BULK_INFER_DOWNSTREAM_RATIO", 8.0):
                return True
        now = time.monotonic()
        if self.recent_server_start and now - self.recent_server_start <= float_env("YD_BULK_INFER_RECENT_WINDOW", 3.0):
            if self.recent_server_bytes + max(0, next_size) >= int_env("YD_BULK_INFER_RECENT_BYTES", 192 * 1024):
                return True
        pending = self.relay.to_local.pending_data_by_stream.get(self.sid, 0)
        return pending >= int_env("YD_BULK_INFER_PENDING_BYTES", 256 * 1024)

    def _note_server_data(self, n: int) -> None:
        now = time.monotonic()
        window = float_env("YD_BULK_INFER_RECENT_WINDOW", 3.0)
        if not self.recent_server_start or now - self.recent_server_start > window:
            self.recent_server_start = now
            self.recent_server_bytes = n
        else:
            self.recent_server_bytes += n
        self.bulk = self._dynamic_bulk()

    def _data_priority(self, next_size: int = 0) -> int:
        # First small TLS/server-flight bytes bypass bulk data.  A large next
        # payload is not bootstrap just because it is early in the stream.
        bootstrap_cap = int_env("YD_BOOTSTRAP_MAX_SINGLE_DATA_BYTES", 64 * 1024)
        projected = self.server_bytes + max(0, next_size)
        if (
            self.server_frames < int_env("YD_BOOTSTRAP_FRAMES", 6)
            and self.server_bytes < int_env("YD_BOOTSTRAP_BYTES", 16 * 1024)
            and max(0, next_size) <= bootstrap_cap
            and projected <= max(int_env("YD_BOOTSTRAP_BYTES", 16 * 1024), bootstrap_cap)
        ):
            return 1
        if self.stream_class == "background":
            return 4
        if self._dynamic_bulk(next_size):
            return 3
        return 2

    async def _read_coalesced(self, reader: asyncio.StreamReader, first: bytes) -> bytes:
        if not first:
            return first
        prio = self._data_priority()
        target = bulk_read_target_bytes() if prio >= 3 else int_env("YD_READ_TARGET_BYTES", 256 * 1024)
        max_bytes = int_env("YD_SOCKET_READ", 262144) if prio < 3 else max(int_env("YD_SOCKET_READ", 262144), target)
        coalesce_s = (float_env("YD_BULK_COALESCE_MS", 25.0) if prio >= 3 else float_env("YD_COALESCE_MS", 5.0)) / 1000.0
        if len(first) >= target or coalesce_s <= 0:
            return first
        chunks = [first]
        total = len(first)
        deadline = time.monotonic() + coalesce_s
        while total < target and time.monotonic() < deadline:
            try:
                part = await asyncio.wait_for(reader.read(min(max_bytes, target - total)), timeout=max(0.001, deadline - time.monotonic()))
            except asyncio.TimeoutError:
                break
            if not part:
                break
            chunks.append(part)
            total += len(part)
        return b"".join(chunks)

    async def _tcp_to_pack(self, reader: asyncio.StreamReader) -> None:
        while not self.closed:
            prio = self._data_priority()
            await self.relay.wait_downstream_budget(self.sid)
            await self.relay.to_local.wait_can_accept(
                self.sid,
                priority=prio,
                incoming_bytes=bulk_read_target_bytes() if prio >= 3 else int_env("YD_READ_TARGET_BYTES", 256 * 1024),
            )
            data = await reader.read(int_env("YD_SOCKET_READ", 262144))
            if not data:
                await self.relay.to_local.send(FT_EOF, self.sid, priority=0)
                self.relay.frames_to_local += 1
                return
            data = await self._read_coalesced(reader, data)
            send_prio = self._data_priority(len(data))
            if send_prio != prio:
                await self.relay.to_local.wait_can_accept(self.sid, priority=send_prio, incoming_bytes=len(data))
            await self.relay.to_local.send(FT_DATA, self.sid, data, priority=send_prio)
            self.server_bytes += len(data)
            self.server_frames += 1
            self._note_server_data(len(data))
            self.relay.bytes_to_local += len(data)
            self.relay.frames_to_local += 1
            self.state = "open"
            self.touch()
            self.relay.from_local.boost()

    async def put_data(self, data: bytes) -> bool:
        if self.closed:
            return False
        try:
            self.queue.put_nowait(data)
        except asyncio.QueueFull:
            self.state = "backpressure"
            if bool_env("YD_CLOSE_STREAM_ON_QUEUE_FULL", True):
                await self.close(send_close=False, reason="client-upload-queue-full")
                return False
            await self.queue.put(data)
        self.touch()
        return True

    async def eof(self) -> None:
        if not self.closed:
            try:
                self.queue.put_nowait(None)
            except asyncio.QueueFull:
                await self.close(send_close=False, reason="client-eof-queue-full")
                return
            self.touch()

    async def close(self, *, send_close: bool, reason: str = "finished") -> None:
        if self.closed:
            return
        self.closed = True
        self.close_reason = reason
        self.state = "closed"
        try:
            if self.writer is not None:
                self.writer.close()
                await self.writer.wait_closed()
        except Exception:
            pass
        self.relay.streams.pop(self.sid, None)
        self.relay.closed_total += 1
        self.relay.closed_recent.append({
            "sid": self.sid,
            "target": f"{self.host}:{self.port}",
            "class": self.stream_class,
            "duration_s": max(0.0, time.monotonic() - self.opened_at) if self.opened_at else 0.0,
            "client_bytes": self.client_bytes,
            "server_bytes": self.server_bytes,
            "client_frames": self.client_frames,
            "server_frames": self.server_frames,
            "reason": reason,
            "error": self.error,
            "closed_at": time.time(),
        })
        self.relay.closed_recent = self.relay.closed_recent[-120:]
        # Do not let stale video DATA for a dead stream occupy WebDAV packs.
        self.relay.reassembler.prune_stream(self.sid)
        # Preserve stream sequence until an outgoing CLOSE has been wrapped.
        # Otherwise the CLOSE advertises end_seq=0 and can outrun queued DATA.
        try:
            removed = await self.relay.to_local.cancel_stream(self.sid, forget_sequence=not send_close)
        except TypeError:
            removed = await self.relay.to_local.cancel_stream(self.sid)
        if removed:
            logging.debug("sid=%s dropped %d stale outgoing frames before close", self.sid, removed)
        if send_close:
            await self.relay.to_local.send(FT_CLOSE, self.sid, priority=0)
            self.relay.frames_to_local += 1


class Relay:
    def __init__(self, to_local: PackWriter, from_local: PackReader, dav: WebDAVClient, *, run: str, base: str, webdav_clients: tuple[WebDAVClient, ...] = ()) -> None:
        self.to_local = to_local
        self.from_local = from_local
        self.dav = dav
        self.webdav_clients = webdav_clients or (dav,)
        self.run = run
        self.base = base
        self.started_at = time.time()
        self.started_mono = time.monotonic()
        self.streams: Dict[int, RelayStream] = {}
        self.max_streams = int_env("YD_MAX_STREAMS", 96)
        self.sem = asyncio.Semaphore(self.max_streams)
        self.opened_total = 0
        self.closed_total = 0
        self.error_total = 0
        self.rejected_total = 0
        self.bytes_from_local = 0
        self.bytes_to_local = 0
        self.frames_from_local = 0
        self.frames_to_local = 0
        self.last_error = ""
        self.expected_open_failures = 0
        self.negative_dns_cache: Dict[str, float] = {}
        self.local_status: Optional[dict] = None
        self.closed_recent: list[dict] = []
        self.reassembler = StreamReassembler("local_to_relay")
        self.early_stream_frames: Dict[int, list[Frame]] = {}
        self.early_stream_bytes = 0
        self.total_early_stream_frames = 0
        self.total_replayed_early_stream_frames = 0
        self.local_delivered_to_client = 0
        self.local_delivery_status_at = 0.0
        self.local_delivery_ewma_bps = 0.0
        self._last_delivery_sample_bytes = 0
        self._last_delivery_sample_at = 0.0
        self._last_backlog_log_at = 0.0
        self._local_status_identity: Optional[tuple[int, float]] = None
        self.early_stream_at: Dict[int, float] = {}

    def _update_local_delivery_status(self, status: dict) -> None:
        try:
            summary = status.get("summary") or {}
            delivered = int(summary.get("bytes_from_relay") or 0)
            ts = float(status.get("updated_at") or time.time())
            identity = (int(status.get("pid") or 0), float(status.get("started_at") or 0.0))
        except Exception:
            return
        if identity != self._local_status_identity:
            # local_proxy counters reset after restart; do not compare the new
            # bytes_from_relay value with the previous process' cumulative value.
            self._local_status_identity = identity
            self.local_delivered_to_client = delivered
            self.local_delivery_ewma_bps = 0.0
            self._last_delivery_sample_bytes = delivered
            self._last_delivery_sample_at = ts
            self.local_delivery_status_at = ts
            return
        if delivered < self._last_delivery_sample_bytes:
            self.local_delivered_to_client = delivered
            self.local_delivery_ewma_bps = 0.0
        else:
            self.local_delivered_to_client = max(self.local_delivered_to_client, delivered)
        self.local_delivery_status_at = max(self.local_delivery_status_at, ts)
        if self._last_delivery_sample_at > 0 and ts > self._last_delivery_sample_at and delivered >= self._last_delivery_sample_bytes:
            dt = max(0.001, ts - self._last_delivery_sample_at)
            inst = (delivered - self._last_delivery_sample_bytes) / dt
            if inst > 0:
                alpha = max(0.01, min(1.0, float_env("YD_RELAY_DELIVERY_EWMA_ALPHA", 0.25)))
                self.local_delivery_ewma_bps = inst if self.local_delivery_ewma_bps <= 0 else (self.local_delivery_ewma_bps * (1.0 - alpha) + inst * alpha)
        self._last_delivery_sample_bytes = delivered
        self._last_delivery_sample_at = ts

    def downstream_backlog_bytes(self) -> int:
        if self.local_delivery_status_at <= 0:
            return 0
        return max(0, int(self.bytes_to_local) - int(self.local_delivered_to_client))

    def downstream_backlog_limit_bytes(self) -> int:
        fixed = int_env("YD_RELAY_DOWNSTREAM_BACKLOG_LIMIT_BYTES", 0)
        if fixed > 0:
            return fixed
        floor = int_env("YD_RELAY_DOWNSTREAM_BACKLOG_MIN_BYTES", 30 * 1024 * 1024)
        default = int_env("YD_RELAY_DOWNSTREAM_BACKLOG_DEFAULT_BYTES", floor)
        cap = int_env("YD_RELAY_DOWNSTREAM_BACKLOG_MAX_BYTES", 256 * 1024 * 1024)
        window = max(1.0, float_env("YD_RELAY_DOWNSTREAM_BACKLOG_WINDOW_S", 45.0))
        if self.local_delivery_ewma_bps > 0:
            return max(floor, min(cap, int(self.local_delivery_ewma_bps * window)))
        return max(floor, min(cap, default))

    async def wait_downstream_budget(self, sid: int) -> None:
        if not bool_env("YD_RELAY_DOWNSTREAM_BACKLOG_THROTTLE", True):
            return
        while True:
            backlog = self.downstream_backlog_bytes()
            limit = self.downstream_backlog_limit_bytes()
            if backlog <= limit:
                return
            now = time.monotonic()
            if now - self._last_backlog_log_at >= float_env("YD_RELAY_DOWNSTREAM_BACKLOG_LOG_INTERVAL_S", 5.0):
                self._last_backlog_log_at = now
                logging.info("sid=%s throttling upstream read: downstream backlog=%s limit=%s delivered_ewma=%.1f KiB/s", sid, backlog, limit, self.local_delivery_ewma_bps / 1024.0)
            await asyncio.sleep(max(0.01, float_env("YD_RELAY_DOWNSTREAM_BACKLOG_SLEEP_MS", 100.0) / 1000.0))

    def _prune_early_frames(self) -> None:
        ttl = max(1.0, float_env("YD_RELAY_EARLY_STREAM_TTL_S", 30.0))
        now = time.monotonic()
        stale = [sid for sid, at in self.early_stream_at.items() if now - at > ttl]
        for sid in stale:
            frames = self.early_stream_frames.pop(sid, [])
            self.early_stream_bytes = max(0, self.early_stream_bytes - sum(len(f.payload or b"") for f in frames))
            self.early_stream_at.pop(sid, None)

    def _remember_early_frame(self, frame: Frame) -> None:
        self._prune_early_frames()
        max_bytes = int_env("YD_RELAY_EARLY_STREAM_BUFFER_BYTES", 8 * 1024 * 1024)
        max_streams = max(1, int_env("YD_RELAY_EARLY_STREAM_MAX_STREAMS", 1024))
        max_total_frames = max(1, int_env("YD_RELAY_EARLY_STREAM_MAX_FRAMES", 8192))
        max_frames_per_stream = max(1, int_env("YD_RELAY_EARLY_STREAM_MAX_FRAMES_PER_STREAM", 64))
        n = len(frame.payload or b"")
        total_frames = sum(len(v) for v in self.early_stream_frames.values())
        frames_for_sid = self.early_stream_frames.get(frame.stream_id, [])
        if (
            self.early_stream_bytes + n > max_bytes
            or (frame.stream_id not in self.early_stream_frames and len(self.early_stream_frames) >= max_streams)
            or total_frames >= max_total_frames
            or len(frames_for_sid) >= max_frames_per_stream
        ):
            logging.debug("early frame buffer full; dropping sid=%s typ=%s bytes=%s", frame.stream_id, frame.typ, n)
            return
        self.early_stream_frames.setdefault(frame.stream_id, []).append(frame)
        self.early_stream_at[frame.stream_id] = time.monotonic()
        self.early_stream_bytes += n
        self.total_early_stream_frames += 1

    async def _replay_early_frames(self, st: RelayStream) -> None:
        frames = self.early_stream_frames.pop(st.sid, [])
        self.early_stream_at.pop(st.sid, None)
        if not frames:
            return
        for frame in frames:
            self.early_stream_bytes = max(0, self.early_stream_bytes - len(frame.payload or b""))
            self.total_replayed_early_stream_frames += 1
            if frame.typ == FT_DATA:
                self.bytes_from_local += len(frame.payload)
                await st.put_data(frame.payload)
            elif frame.typ == FT_EOF:
                await st.eof()
            elif frame.typ == FT_CLOSE:
                await st.close(send_close=False, reason="client-close")

    def _apply_peer_extra_read_policy(self) -> None:
        """Runtime guard for relay->local extra packs.

        Relay chooses its own write/read backends at startup, but the actual
        reader for relay_to_local extra packs is local_proxy.  If local_proxy
        reports that REST GET is bad and it reads extra through WebDAV, cap
        relay's outgoing extra pack size to a mixed-backend value.
        """
        try:
            at = (self.local_status or {}).get("autotune") or {}
            peer_rb = str(at.get("data_read_backend") or at.get("extra_read_backend") or "").lower()
            peer_rest_get = float(at.get("rest_get_mib_s") or ((at.get("rest") or {}).get("best_get_mib_s") or 0.0))
            extra = getattr(self.to_local, "extra", None)
            if extra is None:
                return
            if peer_rb not in {"rest", "extra-rest"} or peer_rest_get <= 0:
                cap = int_env("YD_PEER_WEBDAV_EXTRA_MAX_PACK_BYTES", int_env("YD_EXTRA_MIXED_WEBDAV_MAX_PACK_BYTES", 2 * 1024 * 1024))
                if getattr(extra, "max_pack_bytes", cap) > cap:
                    old = extra.max_pack_bytes
                    extra.max_pack_bytes = cap
                    logging.info("peer local extra reader is %s/rest_get=%.3f; capped relay extra pack %s -> %s", peer_rb or "unknown", peer_rest_get, old, cap)
        except Exception as exc:
            logging.debug("peer extra read policy failed: %r", exc)

    async def incoming_loop(self) -> None:
        while True:
            frames = await self.from_local.next_frames()
            for raw_frame in frames:
                self.frames_from_local += 1
                for frame in self.reassembler.process(raw_frame):
                    logging.debug("L->R %s sid=%s bytes=%d", FRAME_NAMES.get(frame.typ, frame.typ), frame.stream_id, len(frame.payload))
                    if frame.typ == FT_STATUS:
                        try:
                            self.local_status = json.loads(frame.payload.decode("utf-8", "replace"))
                            self._update_local_delivery_status(self.local_status)
                            self._apply_peer_extra_read_policy()
                        except Exception as exc:
                            logging.debug("bad local status frame: %r", exc)
                        continue
                    if frame.typ == FT_OPEN:
                        self.from_local.boost()
                        try:
                            meta = json.loads(frame.payload.decode("utf-8"))
                            host, port = str(meta["host"]), int(meta["port"])
                        except Exception as exc:
                            await self.to_local.send(FT_ERROR, frame.stream_id, f"bad OPEN: {exc!r}".encode(), priority=0)
                            self.frames_to_local += 1
                            continue
                        if frame.stream_id in self.streams:
                            await self.to_local.send(FT_ERROR, frame.stream_id, b"duplicate stream id", priority=0)
                            self.frames_to_local += 1
                            continue
                        cache_key = f"{host.lower().rstrip('.')}:{port}"
                        cached_until = self.negative_dns_cache.get(cache_key, 0.0)
                        if cached_until > time.monotonic():
                            self.expected_open_failures += 1
                            await self.to_local.send(FT_ERROR, frame.stream_id, f"expected-upstream-open-failed cached for {host}:{port}".encode(), priority=0)
                            self.frames_to_local += 1
                            continue
                        st = RelayStream(
                            frame.stream_id,
                            host,
                            port,
                            self,
                            queue=asyncio.Queue(maxsize=int_env("YD_STREAM_QUEUE", 1024)),
                            stream_class=classify_host_port(host, port),
                            bulk=False,
                            opened_at=time.monotonic(),
                            last_activity=time.monotonic(),
                        )
                        self.streams[frame.stream_id] = st
                        self.opened_total += 1
                        asyncio.create_task(self._run_stream_with_slot(st), name=f"stream:{frame.stream_id}")
                        await self._replay_early_frames(st)
                    elif frame.typ == FT_DATA:
                        self.from_local.boost()
                        self.bytes_from_local += len(frame.payload)
                        st = self.streams.get(frame.stream_id)
                        if st:
                            await st.put_data(frame.payload)
                        else:
                            logging.debug("early DATA for unknown sid=%s buffered bytes=%d", frame.stream_id, len(frame.payload))
                            self._remember_early_frame(frame)
                    elif frame.typ == FT_EOF:
                        st = self.streams.get(frame.stream_id)
                        if st:
                            await st.eof()
                        else:
                            self._remember_early_frame(frame)
                    elif frame.typ == FT_CLOSE:
                        st = self.streams.get(frame.stream_id)
                        self.reassembler.prune_stream(frame.stream_id)
                        if st:
                            await st.close(send_close=False, reason="client-close")
                        else:
                            self._remember_early_frame(frame)

    async def _run_stream_with_slot(self, st: RelayStream) -> None:
        acquired = False
        try:
            if st.closed:
                return
            st.state = "slot-wait"
            await asyncio.wait_for(self.sem.acquire(), timeout=float_env("YD_STREAM_SLOT_TIMEOUT", 180.0))
            if st.closed:
                return
            acquired = True
            await st.run()
        except asyncio.TimeoutError:
            self.rejected_total += 1
            msg = f"relay stream limit reached ({self.max_streams})"
            st.error = msg
            self.last_error = msg
            await self.to_local.send(FT_ERROR, st.sid, msg.encode(), priority=0)
            self.frames_to_local += 1
            await st.close(send_close=True, reason="stream-limit")
        finally:
            if acquired:
                self.sem.release()

    def snapshot(self) -> dict:
        now = time.monotonic()
        active = [st.snapshot() for st in list(self.streams.values())]
        active.sort(key=lambda x: (x.get("state") != "bootstrap", x.get("class") == "background", -float(x.get("idle_s", 0))))
        local = self.local_status
        return {
            "role": "relay",
            "pid": os.getpid(),
            "host": host_name(),
            "updated_at": time.time(),
            "started_at": self.started_at,
            "uptime_s": now - self.started_mono,
            "run": self.run,
            "base": self.base,
            "transport": "pack-log",
            "upstream_proxy": upstream_proxy_status(),
            "summary": {
                "active": len(active),
                "opened": self.opened_total,
                "closed": self.closed_total,
                "errors": self.error_total,
                "rejected": self.rejected_total,
                "bytes_from_local": self.bytes_from_local,
                "bytes_to_local": self.bytes_to_local,
                "frames_from_local": self.frames_from_local,
                "frames_to_local": self.frames_to_local,
                "last_error": self.last_error,
                "expected_open_failures": self.expected_open_failures,
            },
            "dns_negative_cache": {"size": sum(1 for until in self.negative_dns_cache.values() if until > time.monotonic())},
            "webdav": aggregate_webdav(*self.webdav_clients),
            "autotune": autotune_snapshot(),
            "writer": self.to_local.snapshot(),
            "reader": self.from_local.snapshot(),
            "reassembly": self.reassembler.snapshot(),
            "downstream_backlog": {
                "bytes": self.downstream_backlog_bytes(),
                "limit_bytes": self.downstream_backlog_limit_bytes(),
                "local_delivered_to_client": self.local_delivered_to_client,
                "relay_bytes_to_local": self.bytes_to_local,
                "delivery_ewma_bps": self.local_delivery_ewma_bps,
            },
            "early_stream_buffer": {
                "streams": len(self.early_stream_frames),
                "frames": sum(len(v) for v in self.early_stream_frames.values()),
                "bytes": self.early_stream_bytes,
                "total_buffered": self.total_early_stream_frames,
                "total_replayed": self.total_replayed_early_stream_frames,
            },
            "limits": {"max_streams": self.max_streams, "free_stream_slots": getattr(self.sem, "_value", None)},
            "active": active[:250],
            "recent_closed": list(reversed(self.closed_recent[-80:])),
            "local": local,
        }


class StatusRef:
    def __init__(self) -> None:
        self.delegate = None
        self.phase = "boot"
        self.started_at = time.time()
        self.message = "starting"

    def snapshot(self) -> dict:
        if self.delegate is not None:
            return self.delegate.snapshot()
        return {
            "summary": {
                "active": 0,
                "opened": 0,
                "closed": 0,
                "rejected": 0,
                "bytes_from_local": 0,
                "bytes_to_local": 0,
                "last_error": "",
            },
            "webdav": {"configured_rps": 0, "effective_rps": 0, "total_429": 0, "total_requests": 0, "total_errors": 0},
            "autotune": autotune_snapshot(),
            "writer": {"next_seq": 0, "queue": 0, "pending_data_bytes": 0},
            "reader": {"next_seq": 0},
            "limits": {},
            "active": [],
            "recent_closed": [],
            "local": {},
            "startup": {"phase": self.phase, "message": self.message, "uptime_s": time.time() - self.started_at},
        }


HTML = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Yandex WebDAV Pack Proxy</title>
<style>
:root{color-scheme:dark}body{font-family:system-ui,-apple-system,Segoe UI,Arial,sans-serif;margin:18px;background:#0b1020;color:#e7ecff}a{color:#9ecbff}.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(185px,1fr));gap:10px;margin:12px 0}.card{background:#141b33;border:1px solid #263355;border-radius:14px;padding:12px}.card .v{font-size:28px;font-weight:750}.muted{color:#9aa7cc}table{border-collapse:collapse;width:100%;font-size:13px;background:#11182d;border-radius:12px;overflow:hidden}th,td{border-bottom:1px solid #263355;padding:6px 8px;text-align:left;white-space:nowrap}th{background:#1a2442}.bad{color:#ff9898}.ok{color:#9dffa8}.warn{color:#ffe08a}.section{margin-top:18px}code{background:#11182d;padding:2px 5px;border-radius:6px}.pill{border-radius:999px;padding:2px 7px;background:#253153}.bg{color:#9aa7cc}.bootstrap{color:#ffe08a}.closed{color:#9aa7cc}
</style>
</head>
<body>
<h1>Yandex WebDAV Pack Proxy</h1>
<div class="muted">Auto-refresh 2s · <a href="/api/status">raw JSON</a> · multiplexed pack-log transport</div>
<div id="app">Loading…</div>
<script>
function b(n){ if(n==null)return '0 B'; const u=['B','KB','MB','GB']; let i=0,x=Number(n); while(x>=1024&&i<u.length-1){x/=1024;i++} return (i?x.toFixed(1):x.toFixed(0))+' '+u[i]; }
function f(n){return (Number(n)||0).toFixed(1)}
function speedMiB(n){ const x=Number(n)||0; if(x>=0.1)return x.toFixed(2)+' MiB/s'; return (x*1024).toFixed(x*1024>=10?1:2)+' KiB/s'; }
function esc(s){return String(s??'').replace(/[&<>]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;'}[c]))}
function row(t){return '<tr>'+t.map(x=>'<td>'+x+'</td>').join('')+'</tr>'}
function table(headers, rows){return '<table><thead><tr>'+headers.map(h=>'<th>'+h+'</th>').join('')+'</tr></thead><tbody>'+(rows.length?rows.join(''):'<tr><td colspan="'+headers.length+'" class="muted">empty</td></tr>')+'</tbody></table>'}
function stateCls(x){ if(x==='bootstrap'||x==='connecting'||x==='slot-wait')return 'bootstrap'; if(x==='closed')return 'closed'; return ''; }
async function load(){
 const r=await fetch('/api/status',{cache:'no-store'}); const s=await r.json(); const q=s.summary||{}, w=s.webdav||{}, l=s.local||{}, ls=l.summary||{};
 let html='';
 html+='<div class="cards">';
 html+='<div class="card"><div class="muted">Relay active</div><div class="v">'+(q.active||0)+'</div><div class="muted">opened '+(q.opened||0)+' · closed '+(q.closed||0)+' · rejected '+(q.rejected||0)+' · expected '+(q.expected_open_failures||0)+'</div></div>';
 html+='<div class="card"><div class="muted">Local active</div><div class="v">'+(ls.active??'–')+'</div><div class="muted">opened '+(ls.opened??'–')+' · closed '+(ls.closed??'–')+'</div></div>';
 html+='<div class="card"><div class="muted">WebDAV effective RPS</div><div class="v '+((w.total_429||0)>0?'warn':'ok')+'">'+f(w.effective_rps)+'</div><div class="muted">configured '+f(w.configured_rps)+' · 429 '+(w.total_429||0)+' · req '+(w.total_requests||0)+'</div></div>';
 html+='<div class="card"><div class="muted">Transport bytes</div><div class="v">'+b(q.bytes_to_local)+'</div><div class="muted">to local · '+b(q.bytes_from_local)+' from local</div></div>';
 html+='<div class="card"><div class="muted">Pack seq</div><div class="v">'+((s.reader||{}).next_seq||0)+' / '+((s.writer||{}).next_seq||0)+'</div><div class="muted">read / write · writer q '+((s.writer||{}).queue||0)+' · pending '+b((s.writer||{}).pending_data_bytes||0)+' · bulk '+((s.writer||{}).inferred_bulk_streams||0)+' · split '+((s.writer||{}).total_resplit||0)+' · merged '+((s.writer||{}).total_merged_frames||0)+'</div></div>';
 const at=s.autotune||{}; if(at.enabled){
   const phase=at.phase||((at.failed||at.timed_out)?'failed':'done');
   const probe=(at.current_probe?(' · probe '+at.current_probe+'/'+(at.total_probes||'?')):'');
   const sz=at.current_size?(' · size '+b(at.current_size)):'';
   const pe=at.phase_elapsed_s?(' · '+f(at.phase_elapsed_s)+'s in phase'):'';
   const perf=(at.best_put_mib_s||at.best_get_mib_s)?('put '+speedMiB(at.best_put_mib_s)+' · get '+speedMiB(at.best_get_mib_s)+' · '):'';
   html+='<div class="card"><div class="muted">Autotune</div><div class="v">'+esc(phase)+'</div><div class="muted">pack '+b(at.chosen_pack_bytes||0)+' · '+perf+'429 '+(at['429_seen']||0)+probe+sz+pe+'</div></div>';
 }
 html+='</div>';
 if(q.last_error) html+='<p class="bad"><b>Relay last error:</b> '+esc(q.last_error)+'</p>';
 if((s.writer||{}).last_error) html+='<p class="bad"><b>Writer:</b> '+esc(s.writer.last_error)+'</p>';
 if((s.reader||{}).last_error) html+='<p class="warn"><b>Reader:</b> '+esc(s.reader.last_error)+'</p>';
 const wl=(s.writer||{}).lanes||{}; if(Object.keys(wl).length){ const inpf=x=>x.inflight_put_started_at?b(x.inflight_put_bytes||0)+' / '+f(x.inflight_put_age_s||0)+'s':''; const pur=x=>b(x.total_purged_bytes||0)+' / '+(x.total_purged_frames||0)+'f / '+(x.total_inflight_put_cancels||0)+'c'; const laneRows=Object.keys(wl).map(k=>{const x=wl[k]||{}; return row([k,x.next_seq||0,x.queue||0,b(x.pending_data_bytes||0),inpf(x),pur(x),b(x.max_pack_bytes||0),x.total_packs||0,x.total_frames||0,x.last_put_at?f(Date.now()/1000-x.last_put_at)+'s ago':'never']);}); html+='<div class="section"><h2>Writer lanes</h2>'+table(['lane','seq','queue','pending','in-flight PUT','purged / cancels','max pack','packs','frames','last put'], laneRows)+'</div>'; }
 html+='<div class="section"><h2>Relay active streams</h2>';
 html+=table(['sid','target','class','bulk*','state','age','idle','queue','client','server','frames'], (s.active||[]).map(x=>row([String(x.sid).slice(-8),esc(x.target),'<span class="pill '+(x.class==='background'?'bg':'')+'">'+esc(x.class)+'</span>',x.bulk?'yes':'', '<span class="'+stateCls(x.state)+'">'+esc(x.state)+'</span>',f(x.age_s)+'s',f(x.idle_s)+'s',x.queue||0,b(x.client_bytes),b(x.server_bytes),(x.client_frames||0)+'/'+(x.server_frames||0)])));
 html+='</div>';
 if(l && l.active){html+='<div class="section"><h2>Local active streams</h2>'+table(['sid','target','class','state','age','idle','client','server','frames'], l.active.map(x=>row([String(x.sid).slice(-8),esc(x.target),'<span class="pill '+(x.class==='background'?'bg':'')+'">'+esc(x.class)+'</span>','<span class="'+stateCls(x.state)+'">'+esc(x.state)+'</span>',f(x.age_s)+'s',f(x.idle_s)+'s',b(x.client_bytes),b(x.server_bytes),(x.client_frames||0)+'/'+(x.server_frames||0)])))+'</div>';}
 html+='<div class="section"><h2>Recent closed relay streams</h2>'+table(['sid','target','class','duration','reason','client','server','frames','error'], (s.recent_closed||[]).slice(0,50).map(x=>row([String(x.sid).slice(-8),esc(x.target),esc(x.class),f(x.duration_s)+'s',esc(x.reason),b(x.client_bytes),b(x.server_bytes),(x.client_frames||0)+'/'+(x.server_frames||0),esc(x.error)])))+'</div>';
 document.getElementById('app').innerHTML=html;
}
load(); setInterval(load,2000);
</script>
</body></html>"""


async def start_status_ui(relay: Relay) -> web.AppRunner:
    app = web.Application()

    async def index(_request: web.Request) -> web.Response:
        return web.Response(text=HTML, content_type="text/html")

    async def api(_request: web.Request) -> web.Response:
        return web.json_response(relay.snapshot())

    app.router.add_get("/", index)
    app.router.add_get("/api/status", api)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, os.getenv("YD_STATUS_HOST", "127.0.0.1"), int_env("YD_STATUS_PORT", 8898))
    await site.start()
    return runner


async def amain() -> None:
    load_dotenv()
    parser = argparse.ArgumentParser(description="Relay endpoint for Yandex WebDAV Pack Proxy")
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args()
    setup_logging("relay", verbose=args.verbose)
    logging.info("booting; loading config and opening WebDAV sessions")

    user, password = webdav_credentials()
    base = base_path()
    run = run_name()
    _root, l2r, r2l = transport_dirs(base, run)

    write_backend_requested = data_lane_backend("write")
    read_backend_requested = data_lane_backend("read")
    rest_available = bool(os.getenv("YD_REST_TOKEN") or os.getenv("YANDEX_DISK_TOKEN"))
    logging.info(
        "config run=%s base=%s url=%s rps(write/read)=%.2f/%.2f autotune=%s data_lane_requested(write/read)=%s/%s rest_token=%s",
        run, base, webdav_url(), directional_rps("write"), directional_rps("read"),
        bool_env("YD_STARTUP_AUTOTUNE", bool_env("YD_AUTOTUNE", True)), write_backend_requested, read_backend_requested,
        "yes" if rest_available else "no",
    )
    status_ref = StatusRef()
    if bool_env("YD_STATUS_UI", True):
        try:
            await start_status_ui(status_ref)
            logging.info("status UI on http://%s:%s/ (startup mode)", os.getenv("YD_STATUS_HOST", "127.0.0.1"), int_env("YD_STATUS_PORT", 8898))
        except OSError as exc:
            logging.warning("status UI failed to bind: %r", exc)
    async with AsyncExitStack() as stack:
        dav_write = await stack.enter_async_context(WebDAVClient(webdav_url(), user, password, timeout=float_env("YD_WEBDAV_TIMEOUT", 180.0), rps=directional_rps("write")))
        dav_read = await stack.enter_async_context(WebDAVClient(webdav_url(), user, password, timeout=float_env("YD_WEBDAV_TIMEOUT", 180.0), rps=directional_rps("read")))
        rest_write = None
        rest_read = None
        if rest_available and write_backend_requested in {"auto", "rest", "extra-rest"}:
            rest_write = await stack.enter_async_context(RestDiskClient.from_env(timeout=float_env("YD_REST_TIMEOUT", float_env("YD_WEBDAV_TIMEOUT", 180.0)), rps=float_env("YD_REST_DATA_WRITE_RPS", directional_rps("write")), name="relay-rest-write-probe"))
        if rest_available and (read_backend_requested in {"auto", "rest", "extra-rest"} or write_backend_requested in {"auto", "rest", "extra-rest"}):
            rest_read = await stack.enter_async_context(RestDiskClient.from_env(timeout=float_env("YD_REST_TIMEOUT", float_env("YD_WEBDAV_TIMEOUT", 180.0)), rps=float_env("YD_REST_DATA_READ_RPS", directional_rps("read")), name="relay-rest-read"))

        data_write = dav_write
        data_read = dav_read
        extra_write = None
        extra_read = None
        status_ref.phase = "ensure-dirs"
        status_ref.message = f"ensuring {l2r} and {r2l}"
        logging.info("ensuring transport dirs: %s and %s", l2r, r2l)
        await dav_write.ensure_dir(l2r)
        await dav_write.ensure_dir(r2l)
        logging.info("transport dirs are ready")
        status_ref.phase = "autotune"
        status_ref.message = "running startup WebDAV/REST autotune"
        await maybe_autotune_webdav(dav_write, f"{base.rstrip('/')}/runs/{run}/_bench", role="relay")
        if rest_write is not None and write_backend_requested in {"auto", "rest", "extra-rest"}:
            await maybe_autotune_rest(rest_write, f"{base.rstrip('/')}/runs/{run}/_bench", role="relay")
        write_backend = choose_data_write_backend(write_backend_requested, rest_available=rest_write is not None, role="relay")
        read_backend = choose_data_read_backend(read_backend_requested, rest_available=rest_read is not None, role="relay")
        apply_autotune_lane_policy_v74(write_backend, read_backend, role="relay")
        if write_backend == "rest":
            if rest_write is None:
                raise SystemExit("write backend resolved to REST but REST writer is unavailable")
            data_write = rest_write
        elif write_backend == "extra-rest":
            if rest_write is None:
                raise SystemExit("write backend resolved to extra-rest but REST writer is unavailable")
            extra_write = rest_write
        if read_backend == "rest":
            if rest_read is None:
                raise SystemExit("read backend resolved to REST but REST reader is unavailable")
            data_read = rest_read
        elif read_backend == "extra-rest":
            if rest_read is None:
                raise SystemExit("read backend resolved to extra-rest but REST reader is unavailable")
            extra_read = rest_read
        elif write_backend == "extra-rest":
            # Writer may use REST for extra, while this side/peer reads those same
            # pack objects through WebDAV because REST GET is bad or zero.
            extra_read = dav_read
        status_ref.phase = "starting-relay"
        status_ref.message = "building transport writer/reader"
        if bool_env("YD_PRIORITY_LANES", True):
            for _d in (f"{l2r}/urgent", f"{r2l}/urgent"):
                await dav_write.ensure_dir(_d)
            for _d in (f"{l2r}/data", f"{r2l}/data"):
                await dav_write.ensure_dir(_d)
                if data_write is not dav_write:
                    await data_write.ensure_dir(_d)
            if extra_write is not None or extra_read is not None:
                for _d in (f"{l2r}/extra", f"{r2l}/extra"):
                    await dav_write.ensure_dir(_d)
                    if extra_write is not None and extra_write is not dav_write:
                        await extra_write.ensure_dir(_d)

        writer_cls = LaneWriter if bool_env("YD_PRIORITY_LANES", True) else PackWriter
        writer_kwargs = {"data_dav": data_write, "extra_dav": extra_write} if writer_cls is LaneWriter else {}
        writer = writer_cls(
            dav_write,
            r2l,
            flush_ms=int_env("YD_FLUSH_MS", 60),
            bootstrap_flush_ms=int_env("YD_BOOTSTRAP_FLUSH_MS", 20),
            max_pack_bytes=int_env("YD_MAX_PACK_BYTES", 32 * 1024 * 1024),
            max_pack_frames=int_env("YD_MAX_PACK_FRAMES", 4096),
            bootstrap_frames=int_env("YD_BOOTSTRAP_FRAMES", 6),
            name="relay_to_local",
            **writer_kwargs,
        )
        reader_cls = LaneReader if bool_env("YD_PRIORITY_LANES", True) else PackReader
        reader_kwargs = {"data_dav": data_read, "extra_dav": extra_read} if reader_cls is LaneReader else {}
        reader = reader_cls(
            dav_read,
            l2r,
            idle_poll=float_env("YD_IDLE_POLL", 0.75),
            hot_poll=float_env("YD_HOT_POLL", 0.05),
            hot_window=float_env("YD_HOT_WINDOW", 45.0),
            max_poll=float_env("YD_MAX_POLL", 5.0),
            name="local_to_relay",
            **reader_kwargs,
        )
        writer.start()
        clients = unique_clients(dav_write, dav_read, data_write, data_read, extra_write, extra_read)
        relay = Relay(writer, reader, dav_write, run=run, base=base, webdav_clients=clients)
        status_ref.delegate = relay
        status_ref.phase = "running"
        status_ref.message = "relay is running"
        total_rps = sum(getattr(getattr(c, "limiter", None), "configured_rps", 0.0) for c in clients)
        logging.info(
            "started run=%s base=%s transport=pack-log rps=%.2f max_streams=%s data_lane(write/read)=%s/%s extra_write=%s",
            run, base, total_rps, relay.max_streams, write_backend, read_backend, "yes" if extra_write is not None else "no",
        )
        await relay.incoming_loop()


def install_windows_event_loop_policy() -> None:
    if os.name == "nt" and bool_env("YD_WINDOWS_SELECTOR_LOOP", True):
        try:
            asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())
        except Exception:
            pass


if __name__ == "__main__":
    install_windows_event_loop_policy()
    try:
        asyncio.run(amain())
    except KeyboardInterrupt:
        pass
