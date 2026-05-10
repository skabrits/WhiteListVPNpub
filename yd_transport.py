#!/usr/bin/env python3
"""Shared production transport primitives for Yandex WebDAV Pack Proxy.

The transport model is intentionally simple:
- endpoints keep TCP/session state in memory;
- WebDAV is used only as an append-only packet pipe;
- each pack file contains many frames from many TCP streams;
- hot path uses deterministic direct GET/PUT, no PROPFIND and no DELETE.
"""
from __future__ import annotations

import asyncio
import logging
import os
import random
import socket
import struct
import time
from collections import deque
from dataclasses import dataclass
from typing import Callable, Deque, Dict, List, Optional, Tuple
from urllib.parse import quote

import aiohttp

MAGIC = b"WDPACK6\n"
_HDR = struct.Struct("!QBI")  # stream_id:uint64, frame_type:uint8, payload_len:uint32

FT_OPEN = 1
FT_DATA = 2
FT_EOF = 3
FT_CLOSE = 4
FT_ERROR = 5
FT_OPEN_OK = 6
FT_STATUS = 7

FRAME_NAMES = {
    FT_OPEN: "OPEN",
    FT_DATA: "DATA",
    FT_EOF: "EOF",
    FT_CLOSE: "CLOSE",
    FT_ERROR: "ERROR",
    FT_OPEN_OK: "OPEN_OK",
    FT_STATUS: "STATUS",
}

AUTOTUNE_RESULT: dict = {}


def _set_env_default(name: str, value: object) -> None:
    """Set a runtime default without overriding a user-provided .env value.

    Set YD_AUTOTUNE_OVERRIDE=1 to let the startup probe replace tunable size/
    threshold values from .env.  Credentials, paths and safety limits are never
    changed here.
    """
    if bool_env("YD_AUTOTUNE_OVERRIDE", False) or os.getenv(name) is None or os.getenv(name, "").strip() == "":
        os.environ[name] = str(value)


def autotune_snapshot() -> dict:
    return dict(AUTOTUNE_RESULT)


@dataclass(slots=True)
class Frame:
    stream_id: int
    typ: int
    payload: bytes = b""
    # Local scheduling metadata. Not serialized into pack files.
    priority: int = 2



# Optional per-stream sequencing layer used when multiple physical transfer
# lanes (urgent/data/extra-rest) may deliver DATA frames out of order.  The
# wrapper is deliberately inside the frame payload so old pack files remain
# decodable; unwrapped peers are still accepted as pass-through.
STREAM_SEQ_MAGIC = b"WDSQ1\0"
STREAM_SEQ_HDR = struct.Struct("!6sQ")  # magic, per-stream DATA sequence
STREAM_SEQ_OVERHEAD = STREAM_SEQ_HDR.size


def bool_env(name: str, default: bool) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().lower() not in {"0", "false", "no", "off", ""}


def int_env(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, str(default)))
    except ValueError:
        return default


def float_env(name: str, default: float) -> float:
    try:
        return float(os.getenv(name, str(default)))
    except ValueError:
        return default


def stream_reassembly_enabled() -> bool:
    return bool_env("YD_STREAM_REASSEMBLY", True)


def pack_stream_sequence_payload(seq: int, payload: bytes) -> bytes:
    return STREAM_SEQ_HDR.pack(STREAM_SEQ_MAGIC, max(0, int(seq))) + (payload or b"")


def unpack_stream_sequence_payload(payload: bytes) -> Tuple[Optional[int], bytes]:
    payload = payload or b""
    if len(payload) < STREAM_SEQ_OVERHEAD or not payload.startswith(STREAM_SEQ_MAGIC):
        return None, payload
    try:
        _magic, seq = STREAM_SEQ_HDR.unpack(payload[:STREAM_SEQ_OVERHEAD])
    except struct.error:
        return None, payload
    return int(seq), payload[STREAM_SEQ_OVERHEAD:]


def is_stream_sequence_payload(payload: bytes) -> bool:
    return bool(payload) and len(payload) >= STREAM_SEQ_OVERHEAD and payload.startswith(STREAM_SEQ_MAGIC)


class StreamReassembler:
    """Per-stream ordered delivery buffer for DATA crossing multiple lanes.

    Pack lane ordering is only guaranteed inside one lane.  Once DATA for the
    same stream can travel through WebDAV data and REST extra simultaneously,
    the receiver must reconstruct the original byte/frame order before writing
    to the browser or upstream socket.  EOF/CLOSE carry the next DATA sequence
    number and are released only after all lower DATA sequences were delivered.
    """

    def __init__(self, name: str) -> None:
        self.name = name
        self.expected: Dict[int, int] = {}
        self.buffers: Dict[int, Dict[int, bytes]] = {}
        self.buffered_by_stream: Dict[int, int] = {}
        self.pending_control: Dict[int, Tuple[int, bytes, int, float]] = {}
        self.total_buffered_frames = 0
        self.total_buffered_bytes = 0
        self.total_released_frames = 0
        self.total_duplicate_frames = 0
        self.total_pending_controls = 0
        self.total_overflows = 0
        self.last_error = ""
        self.max_total_bytes = int_env("YD_STREAM_REASSEMBLY_MAX_BYTES", 128 * 1024 * 1024)
        self.max_stream_bytes = int_env("YD_STREAM_REASSEMBLY_MAX_STREAM_BYTES", 64 * 1024 * 1024)

    def _cleanup_stream(self, sid: int) -> None:
        buf = self.buffers.pop(sid, None)
        if buf:
            removed = sum(len(x) for x in buf.values())
            self.total_buffered_bytes = max(0, self.total_buffered_bytes - removed)
        self.buffered_by_stream.pop(sid, None)
        self.expected.pop(sid, None)
        self.pending_control.pop(sid, None)

    def _store_gap(self, sid: int, seq: int, data: bytes) -> None:
        buf = self.buffers.setdefault(sid, {})
        if seq in buf:
            self.total_duplicate_frames += 1
            return
        buf[seq] = data
        n = len(data)
        self.buffered_by_stream[sid] = self.buffered_by_stream.get(sid, 0) + n
        self.total_buffered_bytes += n
        self.total_buffered_frames += 1

    def _overflowed(self, sid: int) -> bool:
        return (
            self.total_buffered_bytes > self.max_total_bytes
            or self.buffered_by_stream.get(sid, 0) > self.max_stream_bytes
        )

    def _drain_ready(self, sid: int) -> List[Frame]:
        out: List[Frame] = []
        exp = self.expected.get(sid, 0)
        buf = self.buffers.get(sid)
        while buf is not None and exp in buf:
            data = buf.pop(exp)
            n = len(data)
            self.total_buffered_bytes = max(0, self.total_buffered_bytes - n)
            self.buffered_by_stream[sid] = max(0, self.buffered_by_stream.get(sid, 0) - n)
            out.append(Frame(sid, FT_DATA, data, 2))
            self.total_released_frames += 1
            exp += 1
        if buf is not None and not buf:
            self.buffers.pop(sid, None)
            self.buffered_by_stream.pop(sid, None)
        self.expected[sid] = exp
        ctrl = self.pending_control.get(sid)
        if ctrl is not None:
            typ, payload, end_seq, _at = ctrl
            if exp >= end_seq:
                out.append(Frame(sid, typ, payload, 0))
                self._cleanup_stream(sid)
        return out

    def process(self, frame: Frame) -> List[Frame]:
        if not stream_reassembly_enabled():
            return [frame]
        sid = frame.stream_id
        if frame.typ == FT_DATA:
            seq, payload = unpack_stream_sequence_payload(frame.payload)
            if seq is None:
                return [frame]
            exp = self.expected.get(sid, 0)
            if seq < exp:
                self.total_duplicate_frames += 1
                return []
            if seq == exp:
                self.expected[sid] = exp + 1
                return [Frame(sid, FT_DATA, payload, frame.priority)] + self._drain_ready(sid)
            self._store_gap(sid, seq, payload)
            if self._overflowed(sid):
                self.total_overflows += 1
                self.last_error = f"reassembly overflow sid={sid} buffered={self.total_buffered_bytes} stream={self.buffered_by_stream.get(sid, 0)}"
                logging.warning("%s", self.last_error)
                self._cleanup_stream(sid)
                return [Frame(sid, FT_CLOSE, b"", 0)]
            return []
        if frame.typ in (FT_EOF, FT_CLOSE):
            seq, payload = unpack_stream_sequence_payload(frame.payload)
            if seq is None:
                return [frame]
            exp = self.expected.get(sid, 0)
            if exp >= seq:
                self._cleanup_stream(sid)
                return [Frame(sid, frame.typ, payload, frame.priority)]
            self.pending_control[sid] = (frame.typ, payload, seq, time.monotonic())
            self.total_pending_controls += 1
            return self._drain_ready(sid)
        if frame.typ in (FT_ERROR,):
            self._cleanup_stream(sid)
        return [frame]

    def snapshot(self) -> dict:
        return {
            "enabled": stream_reassembly_enabled(),
            "name": self.name,
            "streams": len(self.expected),
            "buffered_streams": len(self.buffers),
            "buffered_frames": sum(len(b) for b in self.buffers.values()),
            "buffered_bytes": self.total_buffered_bytes,
            "pending_controls": len(self.pending_control),
            "total_buffered_frames": self.total_buffered_frames,
            "total_released_frames": self.total_released_frames,
            "total_duplicate_frames": self.total_duplicate_frames,
            "total_pending_controls": self.total_pending_controls,
            "total_overflows": self.total_overflows,
            "last_error": self.last_error,
        }


def setup_logging(role: str, verbose: bool = False) -> None:
    level_name = os.getenv("YD_LOG_LEVEL", "DEBUG" if verbose else "INFO").upper()
    level = getattr(logging, level_name, logging.INFO)
    logging.basicConfig(
        level=level,
        format=f"[%(asctime)s][{role}][%(levelname)s] %(message)s",
        datefmt="%H:%M:%S",
        force=True,
    )


def webdav_credentials() -> tuple[str, str]:
    user = os.getenv("YD_WEBDAV_USER") or os.getenv("YANDEX_WEBDAV_LOGIN") or ""
    password = os.getenv("YD_WEBDAV_PASSWORD") or os.getenv("YANDEX_WEBDAV_PASSWORD") or ""
    if not user or not password:
        raise SystemExit(
            "Set YD_WEBDAV_USER and YD_WEBDAV_PASSWORD. "
            "Compatibility aliases YANDEX_WEBDAV_LOGIN/YANDEX_WEBDAV_PASSWORD are also accepted."
        )
    return user, password


def webdav_url() -> str:
    return os.getenv("YD_WEBDAV_URL", os.getenv("YANDEX_WEBDAV_BASE", "https://webdav.yandex.ru"))


def rest_api_url() -> str:
    return os.getenv("YD_REST_API_URL", os.getenv("YANDEX_DISK_API_BASE", "https://cloud-api.yandex.net/v1/disk"))


def rest_token(optional: bool = False) -> str:
    token = os.getenv("YD_REST_TOKEN") or os.getenv("YANDEX_DISK_TOKEN") or ""
    if not token and not optional:
        raise SystemExit("Set YD_REST_TOKEN or YANDEX_DISK_TOKEN to use REST data-lane backend")
    return token


def rest_root_for_base(base: Optional[str] = None) -> str:
    explicit = os.getenv("YD_REST_ROOT") or os.getenv("YANDEX_MAINTENANCE_ROOT")
    if explicit:
        return explicit.rstrip("/")
    b = (base or base_path()).rstrip("/") or "/"
    if b.startswith(("disk:/", "app:/")):
        return b.rstrip("/")
    if b.startswith("/"):
        return ("disk:" + b).rstrip("/")
    return ("disk:/" + b.strip("/")).rstrip("/")


def base_path() -> str:
    return os.getenv("YD_BASE") or os.getenv("YANDEX_WEBDAV_ROOT") or "/yd-pack-proxy"


def run_name() -> str:
    return os.getenv("YD_RUN", "prod")


def per_process_rps(default: float = 5.0) -> float:
    if os.getenv("YD_WEBDAV_RPS"):
        return float_env("YD_WEBDAV_RPS", default)
    if os.getenv("YANDEX_WEBDAV_MAX_RPS"):
        # Backward-compatible interpretation of old global budget.  Each endpoint
        # gets a conservative share.  Explicit YD_WEBDAV_RPS wins.
        return max(0.5, float_env("YANDEX_WEBDAV_MAX_RPS", 20.0) * float_env("YD_WEBDAV_PER_PROCESS_SHARE", 0.25))
    return default


def transport_dirs(base: str, run: str) -> tuple[str, str, str]:
    root = f"{base.rstrip('/')}/runs/{run}"
    l2r = f"{root}/local_to_relay/packs"
    r2l = f"{root}/relay_to_local/packs"
    return root, l2r, r2l


def encode_pack(frames: List[Frame]) -> bytes:
    out = bytearray(MAGIC)
    for frame in frames:
        payload = frame.payload or b""
        if len(payload) > 0xFFFFFFFF:
            raise ValueError("frame payload is too large")
        out += _HDR.pack(int(frame.stream_id), int(frame.typ), len(payload))
        out += payload
    return bytes(out)


def decode_pack(data: bytes) -> List[Frame]:
    if not data.startswith(MAGIC):
        raise ValueError("bad pack magic")
    off = len(MAGIC)
    frames: List[Frame] = []
    while off < len(data):
        if off + _HDR.size > len(data):
            raise ValueError("truncated frame header")
        sid, typ, size = _HDR.unpack_from(data, off)
        off += _HDR.size
        if off + size > len(data):
            raise ValueError("truncated frame payload")
        frames.append(Frame(sid, typ, data[off : off + size]))
        off += size
    return frames


class WebDAVError(RuntimeError):
    pass


class AdaptiveLimiter:
    """Small async token bucket with gentle AIMD behavior on 429."""

    def __init__(self, rps: float, *, burst: float = 1.0) -> None:
        self.configured_rps = max(0.1, float(rps))
        self.effective_rps = self.configured_rps
        self.min_rps = max(0.1, float_env("YD_WEBDAV_MIN_RPS", 0.75))
        self.burst = max(1.0, float(burst))
        self.tokens = self.burst
        self.updated = time.monotonic()
        self.lock = asyncio.Lock()
        self.total_429 = 0
        self.total_requests = 0
        self.total_errors = 0
        self.last_429_at = 0.0
        self.last_429_info = ""

    async def wait(self) -> None:
        while True:
            async with self.lock:
                now = time.monotonic()
                self.tokens = min(self.burst, self.tokens + (now - self.updated) * self.effective_rps)
                self.updated = now
                if self.tokens >= 1.0:
                    self.tokens -= 1.0
                    self.total_requests += 1
                    return
                delay = (1.0 - self.tokens) / max(0.1, self.effective_rps)
            await asyncio.sleep(min(delay, 1.0))

    def on_429(self, *, method: str = "", path: str = "", attempt: int = 0) -> None:
        self.total_429 += 1
        self.total_errors += 1
        self.last_429_at = time.time()
        self.last_429_info = f"{method} {path} attempt={attempt}".strip()
        factor = float_env("YD_WEBDAV_429_BACKOFF_FACTOR", 0.72)
        self.effective_rps = max(self.min_rps, self.effective_rps * max(0.1, min(0.95, factor)))

    def on_error(self) -> None:
        self.total_errors += 1

    def on_success(self) -> None:
        if self.effective_rps < self.configured_rps:
            self.effective_rps = min(self.configured_rps, self.effective_rps + float_env("YD_WEBDAV_RECOVERY_STEP", 0.015))

    def snapshot(self) -> dict:
        return {
            "configured_rps": self.configured_rps,
            "effective_rps": self.effective_rps,
            "min_rps": self.min_rps,
            "total_429": self.total_429,
            "total_requests": self.total_requests,
            "total_errors": self.total_errors,
            "last_429_at": self.last_429_at,
            "last_429_info": self.last_429_info,
        }


class WebDAVClient:
    def __init__(self, base_url: str, user: str, password: str, *, timeout: float, rps: float) -> None:
        self.base_url = base_url.rstrip("/")
        self.auth = aiohttp.BasicAuth(user, password)
        self.timeout = aiohttp.ClientTimeout(total=timeout, sock_connect=min(timeout, 30), sock_read=timeout)
        self.session: Optional[aiohttp.ClientSession] = None
        self.limiter = AdaptiveLimiter(rps, burst=float_env("YD_WEBDAV_BURST", 1.0))
        self.retries = int_env("YD_WEBDAV_RETRIES", 50)
        self.retry_base = float_env("YD_WEBDAV_RETRY_BASE", 0.25)
        self.retry_max = float_env("YD_WEBDAV_RETRY_MAX", 10.0)

    async def __aenter__(self) -> "WebDAVClient":
        connector = aiohttp.TCPConnector(limit=max(2, int_env("YD_AIOHTTP_LIMIT", 8)), ttl_dns_cache=300)
        self.session = aiohttp.ClientSession(auth=self.auth, timeout=self.timeout, connector=connector)
        return self

    async def __aexit__(self, exc_type, exc, tb) -> None:
        if self.session is not None:
            await self.session.close()

    def url(self, path: str) -> str:
        if not path.startswith("/"):
            path = "/" + path
        return self.base_url + quote(path, safe="/")

    async def request(self, method: str, path: str, **kwargs) -> aiohttp.ClientResponse:
        if self.session is None:
            raise WebDAVError("WebDAV session is not open")
        delay = self.retry_base
        last_error = ""
        retry_codes = {423, 429, 500, 502, 503, 504}
        for attempt in range(self.retries + 1):
            await self.limiter.wait()
            try:
                resp = await self.session.request(method, self.url(path), **kwargs)
            except (aiohttp.ClientError, asyncio.TimeoutError) as exc:
                last_error = repr(exc)
                self.limiter.on_error()
                if attempt >= self.retries:
                    raise WebDAVError(f"WebDAV {method} {path} network failed after retries: {last_error}")
                await asyncio.sleep(min(self.retry_max, delay) + random.random() * 0.05)
                delay = min(self.retry_max, delay * 1.6)
                continue

            if resp.status not in retry_codes:
                self.limiter.on_success()
                return resp

            text = await resp.text(errors="replace")
            last_error = f"{resp.status}: {text[:300]}"
            retry_after = resp.headers.get("Retry-After")
            resp.release()
            if resp.status == 429:
                self.limiter.on_429(method=method, path=path, attempt=attempt + 1)
                if bool_env("YD_LOG_429", True):
                    logging.warning("WebDAV 429 %s %s attempt=%s/%s; effective_rps=%.2f", method, path, attempt + 1, self.retries + 1, self.limiter.effective_rps)
            else:
                self.limiter.on_error()
            if attempt >= self.retries:
                raise WebDAVError(f"WebDAV {method} {path} failed after retries: {last_error}")
            try:
                sleep_for = float(retry_after) if retry_after else delay
            except ValueError:
                sleep_for = delay
            await asyncio.sleep(min(self.retry_max, sleep_for) + random.random() * 0.05)
            delay = min(self.retry_max, delay * 1.6)
        raise WebDAVError(f"WebDAV {method} {path} failed: {last_error}")

    async def ensure_dir(self, path: str) -> None:
        current = ""
        for part in [p for p in path.strip("/").split("/") if p]:
            current += "/" + part
            for _ in range(12):
                resp = await self.request("MKCOL", current)
                text = await resp.text(errors="replace")
                if resp.status in (201, 405):
                    break
                if resp.status in (409, 423):
                    await asyncio.sleep(0.4)
                    continue
                raise WebDAVError(f"MKCOL {current} -> {resp.status}: {text[:300]}")

    async def put_bytes(self, path: str, data: bytes) -> None:
        # One direct PUT per transport packet.  The writer retries the same seq/path
        # with the same payload, so overwrite/idempotent PUT is intended.
        resp = await self.request("PUT", path, data=data, headers={"Content-Type": "application/octet-stream"})
        text = await resp.text(errors="replace")
        if resp.status not in (200, 201, 204):
            raise WebDAVError(f"PUT {path} -> {resp.status}: {text[:300]}")

    async def try_get_bytes(self, path: str) -> Optional[bytes]:
        resp = await self.request("GET", path)
        data = await resp.read()
        if resp.status == 200:
            return data
        if resp.status == 404:
            return None
        raise WebDAVError(f"GET {path} -> {resp.status}: {data[:300]!r}")




class RestDiskClient:
    """Async Yandex.Disk REST client with the same tiny interface as WebDAVClient.

    REST is not a good control/bootstrap transport because each upload/download
    needs an URL-indirection request.  For large data-lane packs, however, that
    extra metadata request can be worth it if WebDAV PUT is slow or unstable.

    Path mapping: transport code still speaks WebDAV-like absolute paths such as
    ``/test/runs/prod/local_to_relay/packs/data/000.pack``.  REST maps the
    configured WebDAV base path to ``YD_REST_ROOT``.  Example:

      YD_BASE=/test              -> YD_REST_ROOT defaults to disk:/test
      /test/runs/x/a.pack        -> disk:/test/runs/x/a.pack
    """

    def __init__(self, api_base: str, token: str, *, root: str, base: str, timeout: float, rps: float, name: str = "rest") -> None:
        self.api_base = api_base.rstrip("/")
        self.token = token
        self.root = root.rstrip("/")
        self.base = base.rstrip("/") or "/"
        self.name = name
        self.timeout = aiohttp.ClientTimeout(total=timeout, sock_connect=min(timeout, 30), sock_read=timeout)
        self.session: Optional[aiohttp.ClientSession] = None
        self.limiter = AdaptiveLimiter(rps, burst=float_env("YD_REST_BURST", float_env("YD_WEBDAV_BURST", 1.0)))
        self.retries = int_env("YD_REST_RETRIES", int_env("YD_WEBDAV_RETRIES", 50))
        self.retry_base = float_env("YD_REST_RETRY_BASE", float_env("YD_WEBDAV_RETRY_BASE", 0.25))
        self.retry_max = float_env("YD_REST_RETRY_MAX", float_env("YD_WEBDAV_RETRY_MAX", 10.0))

    async def __aenter__(self) -> "RestDiskClient":
        connector = aiohttp.TCPConnector(limit=max(2, int_env("YD_REST_AIOHTTP_LIMIT", int_env("YD_AIOHTTP_LIMIT", 8))), ttl_dns_cache=300)
        self.session = aiohttp.ClientSession(
            headers={"Authorization": f"OAuth {self.token}", "Accept": "application/json"},
            timeout=self.timeout,
            connector=connector,
        )
        return self

    async def __aexit__(self, exc_type, exc, tb) -> None:
        if self.session is not None:
            await self.session.close()

    @classmethod
    def from_env(cls, *, timeout: float, rps: float, name: str = "rest") -> "RestDiskClient":
        base = base_path()
        return cls(rest_api_url(), rest_token(False), root=rest_root_for_base(base), base=base, timeout=timeout, rps=rps, name=name)

    def _api_url(self, endpoint: str) -> str:
        return self.api_base + endpoint

    def disk_path(self, path: str) -> str:
        if path.startswith(("disk:/", "app:/")):
            return path.rstrip("/")
        p = "/" + path.strip("/")
        base = self.base.rstrip("/")
        if base and base != "/" and (p == base or p.startswith(base + "/")):
            rel = p[len(base):].strip("/")
            return self.root if not rel else self.root.rstrip("/") + "/" + rel
        # Fallback: absolute WebDAV path maps to disk:/absolute/path.
        return "disk:" + p

    async def _request(self, method: str, url: str, *, absolute: bool = False, **kwargs) -> aiohttp.ClientResponse:
        if self.session is None:
            raise WebDAVError("REST session is not open")
        full_url = url if absolute else self._api_url(url)
        delay = self.retry_base
        last_error = ""
        retry_codes = {423, 429, 500, 502, 503, 504}
        for attempt in range(self.retries + 1):
            await self.limiter.wait()
            try:
                resp = await self.session.request(method, full_url, **kwargs)
            except (aiohttp.ClientError, asyncio.TimeoutError) as exc:
                last_error = repr(exc)
                self.limiter.on_error()
                if attempt >= self.retries:
                    raise WebDAVError(f"REST {method} {url} network failed after retries: {last_error}")
                await asyncio.sleep(min(self.retry_max, delay) + random.random() * 0.05)
                delay = min(self.retry_max, delay * 1.6)
                continue

            if resp.status not in retry_codes:
                self.limiter.on_success()
                return resp

            text = await resp.text(errors="replace")
            last_error = f"{resp.status}: {text[:300]}"
            retry_after = resp.headers.get("Retry-After")
            resp.release()
            if resp.status == 429:
                self.limiter.on_429(method=method, path=url, attempt=attempt + 1)
                if bool_env("YD_LOG_429", True):
                    logging.warning("REST 429 %s %s attempt=%s/%s; effective_rps=%.2f", method, url, attempt + 1, self.retries + 1, self.limiter.effective_rps)
            else:
                self.limiter.on_error()
            if attempt >= self.retries:
                raise WebDAVError(f"REST {method} {url} failed after retries: {last_error}")
            try:
                sleep_for = float(retry_after) if retry_after else delay
            except ValueError:
                sleep_for = delay
            await asyncio.sleep(min(self.retry_max, sleep_for) + random.random() * 0.05)
            delay = min(self.retry_max, delay * 1.6)
        raise WebDAVError(f"REST {method} {url} failed: {last_error}")

    def _parent_disk_paths(self, disk_path: str) -> list[str]:
        if ":/" not in disk_path:
            return []
        scheme, tail = disk_path.split(":/", 1)
        parts = [p for p in tail.strip("/").split("/") if p]
        return [scheme + ":/" + "/".join(parts[:i]) for i in range(1, len(parts) + 1)]

    async def ensure_dir(self, path: str) -> None:
        disk_path = self.disk_path(path)
        for dp in self._parent_disk_paths(disk_path):
            # PUT /resources creates a folder.  409 usually means it already exists.
            resp = await self._request("PUT", "/resources", params={"path": dp})
            text = await resp.text(errors="replace")
            if resp.status in (201, 409):
                continue
            raise WebDAVError(f"REST MKDIR {dp} -> {resp.status}: {text[:300]}")

    async def put_bytes(self, path: str, data: bytes) -> None:
        disk_path = self.disk_path(path)
        resp = await self._request("GET", "/resources/upload", params={"path": disk_path, "overwrite": "true"})
        text = await resp.text(errors="replace")
        if resp.status != 200:
            raise WebDAVError(f"REST get upload URL {disk_path} -> {resp.status}: {text[:300]}")
        href = (await resp.json()).get("href")
        if not href:
            raise WebDAVError(f"REST get upload URL {disk_path} returned no href")
        resp2 = await self._request("PUT", href, absolute=True, data=data, headers={"Content-Type": "application/octet-stream"})
        text2 = await resp2.text(errors="replace")
        if resp2.status not in (200, 201, 202, 204):
            raise WebDAVError(f"REST upload {disk_path} -> {resp2.status}: {text2[:300]}")

    async def try_get_bytes(self, path: str) -> Optional[bytes]:
        disk_path = self.disk_path(path)
        resp = await self._request("GET", "/resources/download", params={"path": disk_path})
        text = await resp.text(errors="replace")
        if resp.status == 404:
            return None
        if resp.status != 200:
            raise WebDAVError(f"REST get download URL {disk_path} -> {resp.status}: {text[:300]}")
        href = (await resp.json()).get("href")
        if not href:
            raise WebDAVError(f"REST get download URL {disk_path} returned no href")
        resp2 = await self._request("GET", href, absolute=True)
        data = await resp2.read()
        if resp2.status == 200:
            return data
        if resp2.status == 404:
            return None
        raise WebDAVError(f"REST download {disk_path} -> {resp2.status}: {data[:300]!r}")

    def snapshot(self) -> dict:
        out = self.limiter.snapshot()
        out["backend"] = "rest"
        out["name"] = self.name
        return out



def _parse_autotune_sizes() -> list[int]:
    raw = os.getenv("YD_AUTOTUNE_SIZES", "65536,524288,2097152")
    sizes: list[int] = []
    for part in raw.replace(";", ",").split(","):
        part = part.strip()
        if not part:
            continue
        try:
            sizes.append(max(4096, int(part)))
        except ValueError:
            pass
    if bool_env("YD_AUTOTUNE_EXTENDED", False):
        sizes.extend([8 * 1024 * 1024, 16 * 1024 * 1024])
    cap = int_env("YD_AUTOTUNE_MAX_TEST_BYTES", 16 * 1024 * 1024)
    sizes = [s for s in sorted(set(sizes)) if s <= cap]
    return sizes or [64 * 1024, 512 * 1024, 2 * 1024 * 1024]


def _round_probe_size(n: int) -> int:
    quantum = max(1024, int_env("YD_AUTOTUNE_PROBE_SIZE_QUANTUM", 4096))
    n = max(int_env("YD_AUTOTUNE_MIN_TEST_BYTES", 16 * 1024), int(n))
    return max(4096, (n // quantum) * quantum)


def _adaptive_probe_size(nominal_size: int, results: list[dict], *, transport: str) -> tuple[int, str]:
    """Cap or skip the next startup probe using speed measured by earlier probes.

    The old fixed 64 KiB / 512 KiB / 2 MiB sequence was painful on bad WebDAV
    links: at 15 KiB/s the third PUT alone takes more than two minutes.  The
    first successful probes already tell us the order of magnitude, so the next
    payload is allowed to shrink to a size that should finish within the
    configured time budget.  If that would not test anything larger than the
    previous probe, we skip it instead of repeating a slow upload.
    """
    if not results or not bool_env("YD_AUTOTUNE_ADAPTIVE_PROBES", True):
        return nominal_size, "nominal"
    good = [r for r in results if r.get("ok") and r.get("put_bps", 0) > 0]
    if not good:
        return nominal_size, "nominal"
    # PUT is the expensive / blocking side for Yandex Disk packet transport.
    observed_put_bps = min(float(r.get("put_bps") or 0.0) for r in good)
    observed_get_bps = min(float(r.get("get_bps") or observed_put_bps) for r in good)
    observed_bps = max(1.0, min(observed_put_bps, observed_get_bps or observed_put_bps))
    max_s = max(2.0, float_env(f"YD_{transport.upper()}_AUTOTUNE_MAX_PROBE_SECONDS", float_env("YD_AUTOTUNE_MAX_PROBE_SECONDS", 50.0)))
    estimated_s = nominal_size / observed_bps
    if estimated_s <= max_s:
        return nominal_size, "nominal"
    adjusted = min(nominal_size, _round_probe_size(int(observed_bps * max_s)))
    last_size = max(int(r.get("size") or 0) for r in good)
    min_growth = max(1.0, float_env("YD_AUTOTUNE_MIN_PROBE_GROWTH", 1.50))
    if adjusted <= int(last_size * min_growth):
        return 0, f"skip: estimated {estimated_s:.1f}s exceeds {max_s:.1f}s and adaptive size {adjusted} is not meaningfully larger than previous {last_size}"
    return adjusted, f"adapted from {nominal_size} to {adjusted}: estimated {estimated_s:.1f}s exceeds {max_s:.1f}s"


def _choose_pack_bytes(best_put_bps: float, best_get_bps: float, probe_results: Optional[list[dict]] = None, *, transport: str = "webdav") -> int:
    """Choose runtime pack size from actual autotune measurements.

    WebDAV stays conservative and candidate-based: if the largest safe measured
    WebDAV object is 512 KiB, keep 512 KiB.  REST is different: it is used for
    bulk DATA, usually has much lower per-object overhead, and the startup probe
    may stop at 2 MiB even though a 50s budget says a larger object is safe.
    Therefore REST may extrapolate from measured PUT throughput to a runtime
    pack that should still fit within the same time budget.  This is not a
    hardcoded 5 MiB floor; it is derived from measured bytes/sec and clamped by
    REST-specific caps.
    """
    cap = int_env(f"YD_{transport.upper()}_AUTOTUNE_MAX_PACK_BYTES", int_env("YD_AUTOTUNE_MAX_PACK_BYTES", 32 * 1024 * 1024))
    # Optional manual override only.  Default 0 means: no artificial floor.
    configured_floor = max(0, int_env("YD_AUTOTUNE_MIN_PACK_BYTES", 0))
    buckets = [64*1024, 128*1024, 256*1024, 512*1024, 1024*1024, 2*1024*1024, 4*1024*1024, 8*1024*1024, 16*1024*1024, 32*1024*1024]

    good: list[dict] = []
    if probe_results:
        for r in probe_results:
            if r.get("ok") and int(r.get("size") or 0) > 0:
                put_bps = float(r.get("put_bps") or 0.0)
                get_bps = float(r.get("get_bps") or put_bps or 0.0)
                score = min(put_bps, get_bps or put_bps)
                if score > 0:
                    rr = dict(r)
                    rr["_score_bps"] = score
                    good.append(rr)

    if good:
        # Keep the measured winner, but prefer a larger measured object if its
        # score is close.  This captures the WebDAV per-object overhead without
        # hardcoding any specific packet size.
        best_score = max(float(r["_score_bps"]) for r in good)
        tolerance = max(0.10, min(1.0, float_env("YD_AUTOTUNE_PACK_SCORE_TOLERANCE", 0.85)))
        max_probe_s = max(2.0, float_env(f"YD_{transport.upper()}_AUTOTUNE_MAX_PROBE_SECONDS", float_env("YD_AUTOTUNE_MAX_PROBE_SECONDS", 50.0)))
        candidates = []
        for r in good:
            size = int(r.get("size") or 0)
            if size > cap:
                continue
            # A completed probe that exceeded the budget should not become the
            # default packet size unless the operator explicitly raises budget.
            if max(float(r.get("put_s") or 0.0), float(r.get("get_s") or 0.0)) > max_probe_s * 1.15:
                continue
            if float(r["_score_bps"]) >= best_score * tolerance:
                candidates.append(r)
        if not candidates:
            candidates = [r for r in good if int(r.get("size") or 0) <= cap]
        if candidates:
            chosen = max(int(r.get("size") or 0) for r in candidates)
            if transport.lower() == "rest" and bool_env("YD_REST_AUTOTUNE_EXTRAPOLATE_PACK", True):
                # Use the same measured throughput that made REST win over
                # WebDAV.  If REST can upload ~0.12 MiB/s and the allowed probe
                # budget is 50s, a ~5 MiB runtime pack is reasonable; if REST is
                # slower, the value shrinks automatically.
                max_probe_s = max(2.0, float_env("YD_REST_AUTOTUNE_MAX_PROBE_SECONDS", float_env("YD_AUTOTUNE_MAX_PROBE_SECONDS", 50.0)))
                target_fraction = max(0.10, min(1.0, float_env("YD_REST_AUTOTUNE_RUNTIME_PACK_FRACTION", 0.90)))
                extrapolated = _round_probe_size(int(max(float(r.get("put_bps") or 0.0) for r in good) * max_probe_s * target_fraction))
                min_growth = max(1.0, float_env("YD_REST_AUTOTUNE_EXTRAPOLATE_MIN_GROWTH", 1.50))
                if extrapolated >= int(chosen * min_growth):
                    chosen = extrapolated
            if configured_floor:
                chosen = max(configured_floor, chosen)
            return min(cap, max(buckets[0], chosen))

    # Fallback for old call sites / failed partial probes: estimate from speed.
    # This is deliberately not allowed to impose a 512 KiB floor.
    bps = max(1.0, min(best_put_bps or 0.0, best_get_bps or best_put_bps or 0.0))
    target_s = max(0.25, min(60.0, float_env("YD_AUTOTUNE_TARGET_PACK_SECONDS", 1.5)))
    raw = int(bps * target_s)
    chosen = buckets[0]
    for b in buckets:
        if b <= raw:
            chosen = b
    if configured_floor:
        chosen = max(configured_floor, chosen)
    return min(cap, chosen)


async def maybe_autotune_webdav(dav: WebDAVClient, bench_dir: str, *, role: str) -> dict:
    """Run startup WebDAV throughput probes and set sane runtime defaults.

    The probe intentionally has no artificial global timeout.  If WebDAV is
    slow or stuck, the process must show exactly where it is instead of
    silently giving up and continuing with misleading defaults.  Progress is
    published to AUTOTUNE_RESULT and logged periodically while each WebDAV
    operation is in flight.  Explicit .env values still win unless
    YD_AUTOTUNE_OVERRIDE=1.
    """
    enabled = bool_env("YD_STARTUP_AUTOTUNE", bool_env("YD_AUTOTUNE", True))
    if not enabled:
        AUTOTUNE_RESULT.update({"enabled": False, "role": role, "reason": "disabled"})
        logging.info("autotune %s: disabled", role)
        return {}

    verbose = bool_env("YD_AUTOTUNE_VERBOSE", True)
    progress_interval = max(0.5, float_env("YD_AUTOTUNE_PROGRESS_INTERVAL", 2.0))
    hard_timeout_s = max(5.0, float_env("YD_WEBDAV_AUTOTUNE_PROBE_HARD_TIMEOUT_S", float_env("YD_AUTOTUNE_PROBE_HARD_TIMEOUT_S", 60.0)))

    async def _progress(label: str, awaitable, *, timeout: Optional[float] = None):
        task = asyncio.create_task(awaitable)
        started = time.monotonic()
        last_log = 0.0
        while not task.done():
            elapsed = time.monotonic() - started
            AUTOTUNE_RESULT.update({
                "enabled": True,
                "role": role,
                "phase": label,
                "phase_elapsed_s": elapsed,
                "last_progress_at": time.time(),
            })
            if timeout is not None and elapsed >= timeout:
                task.cancel()
                try:
                    await task
                except BaseException:
                    pass
                raise TimeoutError(f"{label} exceeded {timeout:.1f}s")
            if verbose and elapsed - last_log >= progress_interval:
                logging.info("autotune %s: still %s after %.1fs", role, label, elapsed)
                last_log = elapsed
            try:
                return await asyncio.wait_for(asyncio.shield(task), timeout=progress_interval)
            except asyncio.TimeoutError:
                continue
        return await task

    async def _run_probe() -> dict:
        start = time.monotonic()
        bench_dir2 = bench_dir.rstrip("/") + f"/{host_name()}-{os.getpid()}-{int(time.time())}"
        AUTOTUNE_RESULT.update({
            "enabled": True,
            "role": role,
            "phase": "starting",
            "bench_dir": bench_dir2,
            "started_at": time.time(),
            "hard_timeout_s": hard_timeout_s,
        })
        logging.info("autotune %s: starting, bench_dir=%s", role, bench_dir2)
        await _progress(f"ensure_dir {bench_dir2}", dav.ensure_dir(bench_dir2))
        sizes = _parse_autotune_sizes()
        AUTOTUNE_RESULT.update({"sizes": sizes, "total_probes": len(sizes)})
        results: list[dict] = []
        pattern = b"0123456789abcdef"
        skipped: list[dict] = []
        for idx, nominal_size in enumerate(sizes):
            size, sizing_reason = _adaptive_probe_size(nominal_size, results, transport="webdav")
            if size <= 0:
                skipped_i = {"nominal_size": nominal_size, "reason": sizing_reason}
                skipped.append(skipped_i)
                AUTOTUNE_RESULT.update({
                    "phase": "probe-skipped",
                    "current_probe": idx + 1,
                    "total_probes": len(sizes),
                    "current_size": nominal_size,
                    "skipped_probes": list(skipped),
                    "last_progress_at": time.time(),
                })
                logging.warning("autotune %s: skipping probe %s/%s nominal_size=%s: %s", role, idx + 1, len(sizes), nominal_size, sizing_reason)
                continue
            data = (pattern * ((size // len(pattern)) + 1))[:size]
            path = f"{bench_dir2}/{idx:02d}-{size}.bin"
            AUTOTUNE_RESULT.update({
                "phase": "probe",
                "current_probe": idx + 1,
                "total_probes": len(sizes),
                "nominal_size": nominal_size,
                "current_size": size,
                "current_path": path,
                "probe_sizing_reason": sizing_reason,
                "skipped_probes": list(skipped),
                "last_progress_at": time.time(),
            })
            logging.info("autotune %s: probe %s/%s nominal_size=%s actual_size=%s path=%s (%s)", role, idx + 1, len(sizes), nominal_size, size, path, sizing_reason)
            put_t0 = time.monotonic()
            await _progress(f"PUT probe {idx + 1}/{len(sizes)} size={size}", dav.put_bytes(path, data), timeout=hard_timeout_s)
            put_s = max(0.001, time.monotonic() - put_t0)
            logging.info("autotune %s: PUT size=%s done in %.3fs (%.2f MiB/s)", role, size, put_s, size / put_s / (1024 * 1024))
            get_t0 = time.monotonic()
            got = await _progress(f"GET probe {idx + 1}/{len(sizes)} size={size}", dav.try_get_bytes(path), timeout=hard_timeout_s)
            get_s = max(0.001, time.monotonic() - get_t0)
            ok = got == data
            result_i = {
                "size": size,
                "nominal_size": nominal_size,
                "sizing_reason": sizing_reason,
                "ok": ok,
                "put_s": put_s,
                "get_s": get_s,
                "put_bps": size / put_s,
                "get_bps": size / get_s,
            }
            results.append(result_i)
            AUTOTUNE_RESULT.update({
                "completed_probes": len(results),
                "last_probe": result_i,
                "phase": "probe-done",
            })
            logging.info("autotune %s: GET size=%s done in %.3fs (%.2f MiB/s), ok=%s", role, size, get_s, size / get_s / (1024 * 1024), ok)
            if not ok:
                logging.warning("autotune %s size=%s readback mismatch", role, size)
                break
        good = [r for r in results if r.get("ok")]
        if not good:
            AUTOTUNE_RESULT.update({"enabled": True, "role": role, "failed": True, "reason": "no successful probes"})
            return {}
        best_put = max(r["put_bps"] for r in good)
        best_get = max(r["get_bps"] for r in good)
        med_get_latency = sorted(r["get_s"] for r in good)[len(good)//2]
        pack_bytes = _choose_pack_bytes(best_put, best_get, good, transport="webdav")
        bulk_read = max(256 * 1024, min(pack_bytes, int(pack_bytes * float_env("YD_AUTOTUNE_BULK_READ_PACK_FRACTION", 0.75))))

        _set_env_default("YD_MAX_PACK_BYTES", pack_bytes)
        _set_env_default("YD_BULK_FRAME_MAX_BYTES", pack_bytes)
        _set_env_default("YD_BULK_READ_TARGET_BYTES", bulk_read)
        _set_env_default("YD_FOREGROUND_FRAME_BYTES", max(256 * 1024, min(1024 * 1024, pack_bytes // 4)))
        _set_env_default("YD_WRITER_MAX_PENDING_BYTES", max(64 * 1024 * 1024, pack_bytes * 4))
        _set_env_default("YD_STREAM_MAX_PENDING_BYTES", max(16 * 1024 * 1024, pack_bytes * 2))
        _set_env_default("YD_BULK_STREAM_MAX_PENDING_BYTES", max(16 * 1024 * 1024, pack_bytes * 2))
        # Bulk must be detected before a stream has already created thousands of
        # tiny frames.  Use behaviour thresholds, not hostnames.
        _set_env_default("YD_BULK_INFER_TOTAL_BYTES", max(192 * 1024, min(1024 * 1024, pack_bytes // 16)))
        _set_env_default("YD_BULK_INFER_RECENT_BYTES", max(128 * 1024, min(768 * 1024, pack_bytes // 24)))
        _set_env_default("YD_BULK_INFER_FRAME_BYTES", max(96 * 1024, min(512 * 1024, pack_bytes // 32)))
        _set_env_default("YD_BULK_INFER_PENDING_BYTES", max(256 * 1024, min(1024 * 1024, pack_bytes // 16)))
        _set_env_default("YD_BOOTSTRAP_MAX_SINGLE_DATA_BYTES", 64 * 1024)
        if med_get_latency < 0.08:
            _set_env_default("YD_HOT_POLL", 0.03)
            _set_env_default("YD_URGENT_HOT_POLL", 0.02)
        elif med_get_latency < 0.25:
            _set_env_default("YD_HOT_POLL", 0.05)
            _set_env_default("YD_URGENT_HOT_POLL", 0.03)
        else:
            _set_env_default("YD_HOT_POLL", 0.08)
            _set_env_default("YD_URGENT_HOT_POLL", 0.05)

        result = {
            "enabled": True,
            "role": role,
            "duration_s": time.monotonic() - start,
            "sizes": sizes,
            "completed_probes": len(results),
            "skipped_probes": skipped,
            "best_put_mib_s": best_put / (1024 * 1024),
            "best_get_mib_s": best_get / (1024 * 1024),
            "median_get_s": med_get_latency,
            "chosen_pack_bytes": pack_bytes,
            "chosen_bulk_read_bytes": bulk_read,
            "429_seen": dav.limiter.total_429,
            "hard_timeout_s": hard_timeout_s,
        }
        AUTOTUNE_RESULT.update(result)
        logging.info(
            "autotune %s: put=%.2f MiB/s get=%.2f MiB/s pack=%s bulk_read=%s 429=%s",
            role,
            result["best_put_mib_s"],
            result["best_get_mib_s"],
            pack_bytes,
            bulk_read,
            result["429_seen"],
        )
        return result

    try:
        return await _run_probe()
    except Exception as exc:
        AUTOTUNE_RESULT.update({"enabled": True, "role": role, "failed": True, "phase": "failed", "error": repr(exc)})
        logging.warning("autotune %s: failed: %r; continuing with configured/default parameters", role, exc)
        return {}


async def maybe_autotune_rest(rest: RestDiskClient, bench_dir: str, *, role: str) -> dict:
    """Benchmark REST upload/download without changing WebDAV urgent defaults.

    REST is a separate transport.  It must earn DATA-lane traffic by measured
    throughput, not merely by the presence of an OAuth token.  Results are kept
    under AUTOTUNE_RESULT['rest']; the WebDAV probe remains the source for
    urgent/control lane sizing.
    """
    enabled = bool_env("YD_STARTUP_AUTOTUNE", bool_env("YD_AUTOTUNE", True)) and bool_env("YD_REST_AUTOTUNE", True)
    if not enabled:
        AUTOTUNE_RESULT["rest"] = {"enabled": False, "role": role, "reason": "disabled"}
        logging.info("autotune %s/rest: disabled", role)
        return {}

    verbose = bool_env("YD_AUTOTUNE_VERBOSE", True)
    progress_interval = max(0.5, float_env("YD_AUTOTUNE_PROGRESS_INTERVAL", 2.0))
    hard_timeout_s = max(5.0, float_env("YD_REST_AUTOTUNE_PROBE_HARD_TIMEOUT_S", float_env("YD_AUTOTUNE_PROBE_HARD_TIMEOUT_S", 60.0)))

    async def _progress(label: str, awaitable, *, timeout: Optional[float] = None):
        task = asyncio.create_task(awaitable)
        started = time.monotonic()
        last_log = 0.0
        while not task.done():
            elapsed = time.monotonic() - started
            rest_state = dict(AUTOTUNE_RESULT.get("rest") or {})
            rest_state.update({
                "enabled": True,
                "role": role,
                "transport": "rest",
                "phase": label,
                "phase_elapsed_s": elapsed,
                "last_progress_at": time.time(),
            })
            AUTOTUNE_RESULT["rest"] = rest_state
            if timeout is not None and elapsed >= timeout:
                task.cancel()
                try:
                    await task
                except BaseException:
                    pass
                raise TimeoutError(f"{label} exceeded {timeout:.1f}s")
            if verbose and elapsed - last_log >= progress_interval:
                logging.info("autotune %s/rest: still %s after %.1fs", role, label, elapsed)
                last_log = elapsed
            try:
                return await asyncio.wait_for(asyncio.shield(task), timeout=progress_interval)
            except asyncio.TimeoutError:
                continue
        return await task

    try:
        start = time.monotonic()
        bench_dir2 = bench_dir.rstrip("/") + f"/rest-{host_name()}-{os.getpid()}-{int(time.time())}"
        state = {
            "enabled": True,
            "role": role,
            "transport": "rest",
            "phase": "starting",
            "bench_dir": bench_dir2,
            "started_at": time.time(),
            "hard_timeout_s": hard_timeout_s,
        }
        AUTOTUNE_RESULT["rest"] = state
        logging.info("autotune %s/rest: starting, bench_dir=%s", role, bench_dir2)
        await _progress(f"REST ensure_dir {bench_dir2}", rest.ensure_dir(bench_dir2))
        sizes = _parse_autotune_sizes()
        state.update({"sizes": sizes, "total_probes": len(sizes)})
        results: list[dict] = []
        skipped: list[dict] = []
        pattern = b"rest-probe-0123456789abcdef"
        for idx, nominal_size in enumerate(sizes):
            size, sizing_reason = _adaptive_probe_size(nominal_size, results, transport="rest")
            if size <= 0:
                skipped_i = {"nominal_size": nominal_size, "reason": sizing_reason}
                skipped.append(skipped_i)
                state.update({
                    "phase": "probe-skipped",
                    "current_probe": idx + 1,
                    "total_probes": len(sizes),
                    "current_size": nominal_size,
                    "skipped_probes": list(skipped),
                    "last_progress_at": time.time(),
                })
                AUTOTUNE_RESULT["rest"] = dict(state)
                logging.warning("autotune %s/rest: skipping probe %s/%s nominal_size=%s: %s", role, idx + 1, len(sizes), nominal_size, sizing_reason)
                continue
            data = (pattern * ((size // len(pattern)) + 1))[:size]
            path = f"{bench_dir2}/{idx:02d}-{size}.bin"
            state.update({
                "phase": "probe",
                "current_probe": idx + 1,
                "total_probes": len(sizes),
                "nominal_size": nominal_size,
                "current_size": size,
                "current_path": path,
                "probe_sizing_reason": sizing_reason,
                "skipped_probes": list(skipped),
                "last_progress_at": time.time(),
            })
            AUTOTUNE_RESULT["rest"] = dict(state)
            logging.info("autotune %s/rest: probe %s/%s nominal_size=%s actual_size=%s path=%s (%s)", role, idx + 1, len(sizes), nominal_size, size, path, sizing_reason)
            put_t0 = time.monotonic()
            await _progress(f"REST PUT probe {idx + 1}/{len(sizes)} size={size}", rest.put_bytes(path, data), timeout=hard_timeout_s)
            put_s = max(0.001, time.monotonic() - put_t0)
            logging.info("autotune %s/rest: PUT size=%s done in %.3fs (%.2f MiB/s)", role, size, put_s, size / put_s / (1024 * 1024))
            get_t0 = time.monotonic()
            got = await _progress(f"REST GET probe {idx + 1}/{len(sizes)} size={size}", rest.try_get_bytes(path), timeout=hard_timeout_s)
            get_s = max(0.001, time.monotonic() - get_t0)
            ok = got == data
            result_i = {"size": size, "nominal_size": nominal_size, "sizing_reason": sizing_reason, "ok": ok, "put_s": put_s, "get_s": get_s, "put_bps": size / put_s, "get_bps": size / get_s}
            results.append(result_i)
            state.update({"completed_probes": len(results), "last_probe": result_i, "phase": "probe-done"})
            AUTOTUNE_RESULT["rest"] = dict(state)
            logging.info("autotune %s/rest: GET size=%s done in %.3fs (%.2f MiB/s), ok=%s", role, size, get_s, size / get_s / (1024 * 1024), ok)
            if not ok:
                logging.warning("autotune %s/rest size=%s readback mismatch", role, size)
                break
        good = [r for r in results if r.get("ok")]
        if not good:
            state.update({"failed": True, "reason": "no successful probes"})
            AUTOTUNE_RESULT["rest"] = dict(state)
            return {}
        best_put = max(r["put_bps"] for r in good)
        best_get = max(r["get_bps"] for r in good)
        pack_bytes = _choose_pack_bytes(best_put, best_get, good, transport="rest")
        bulk_read = max(256 * 1024, min(pack_bytes, int(pack_bytes * float_env("YD_AUTOTUNE_BULK_READ_PACK_FRACTION", 0.75))))
        result = {
            "enabled": True,
            "role": role,
            "transport": "rest",
            "duration_s": time.monotonic() - start,
            "sizes": sizes,
            "completed_probes": len(results),
            "skipped_probes": skipped,
            "best_put_mib_s": best_put / (1024 * 1024),
            "best_get_mib_s": best_get / (1024 * 1024),
            "chosen_pack_bytes": pack_bytes,
            "chosen_bulk_read_bytes": bulk_read,
            "429_seen": rest.limiter.total_429,
            "total_requests": rest.limiter.total_requests,
            "hard_timeout_s": hard_timeout_s,
        }
        AUTOTUNE_RESULT["rest"] = result
        logging.info("autotune %s/rest: put=%.2f MiB/s get=%.2f MiB/s pack=%s bulk_read=%s 429=%s", role, result["best_put_mib_s"], result["best_get_mib_s"], pack_bytes, bulk_read, result["429_seen"])
        return result
    except Exception as exc:
        AUTOTUNE_RESULT["rest"] = {"enabled": True, "role": role, "transport": "rest", "failed": True, "phase": "failed", "error": repr(exc)}
        logging.warning("autotune %s/rest: failed: %r; REST will not be preferred automatically", role, exc)
        return {}


def choose_data_write_backend(requested: str, *, rest_available: bool, role: str = "") -> str:
    """Return 'webdav', 'rest', or 'extra-rest'.

    In v65 'auto' meant 'REST if token exists'.  That was wrong: REST is just
    another transport and must be benchmarked.  In v66 auto prefers REST only
    when REST PUT is faster than WebDAV PUT by a configurable margin.  The
    default winning-REST topology is three lanes: urgent+normal DATA on WebDAV,
    extra-large bulk DATA on REST.
    """
    raw = (requested or "auto").strip().lower()
    if raw in {"webdav", "rest", "extra-rest"}:
        return raw
    if raw not in {"auto", ""}:
        logging.warning("unknown DATA write backend %r; using auto", requested)
    if not rest_available:
        AUTOTUNE_RESULT.update({"data_write_backend": "webdav", "data_write_reason": "no_rest_token"})
        return "webdav"
    web_put = float(AUTOTUNE_RESULT.get("best_put_mib_s") or 0.0)
    rest_put = float((AUTOTUNE_RESULT.get("rest") or {}).get("best_put_mib_s") or 0.0)
    margin = max(1.0, float_env("YD_REST_PREFER_PUT_RATIO", 1.15))
    min_abs = max(0.0, float_env("YD_REST_PREFER_MIN_MIB_S", 0.0))
    if rest_put > 0 and rest_put >= max(web_put * margin, min_abs):
        mode = os.getenv("YD_AUTO_REST_MODE", "extra-rest").strip().lower()
        if mode not in {"rest", "extra-rest"}:
            mode = "extra-rest"
        AUTOTUNE_RESULT.update({"data_write_backend": mode, "data_write_reason": "rest_faster", "webdav_put_mib_s": web_put, "rest_put_mib_s": rest_put, "rest_prefer_ratio": margin})
        logging.info("autotune %s: REST DATA write wins: webdav=%.3f MiB/s rest=%.3f MiB/s mode=%s", role, web_put, rest_put, mode)
        return mode
    AUTOTUNE_RESULT.update({"data_write_backend": "webdav", "data_write_reason": "webdav_not_slower", "webdav_put_mib_s": web_put, "rest_put_mib_s": rest_put, "rest_prefer_ratio": margin})
    logging.info("autotune %s: keeping WebDAV DATA write: webdav=%.3f MiB/s rest=%.3f MiB/s", role, web_put, rest_put)
    return "webdav"


def _measured_lane_pack(
    *,
    env_key: str,
    measured: int,
    default_value: int,
    clamp_env_key: str,
    ratio_env_key: str = "YD_AUTOTUNE_REST_PACK_CLAMP_RATIO",
) -> tuple[int, int, bool]:
    """Return (before, applied, clamped) for an autotuned lane pack.

    v69 only used the measured REST pack when YD_EXTRA_MAX_PACK_BYTES was
    absent.  That failed with shipped/copied configs containing the old
    32 MiB value: autotune correctly measured ~2 MiB, but the extra REST lane
    still emitted huge 5--7+ MiB objects.

    This is not a hardcoded packet size.  The cap is derived from the measured
    successful REST probe.  Manual oversize values can still be kept by setting
    the clamp flag to 0, but the safe default is to trust autotune.
    """
    before = int_env(env_key, default_value)
    applied = before
    clamped = False
    if measured > 0:
        ratio = max(1.0, float_env(ratio_env_key, 1.25))
        should_clamp = bool_env(clamp_env_key, bool_env("YD_AUTOTUNE_CLAMP_REST_LANES_ALWAYS", True))
        if os.getenv(env_key) is None:
            applied = measured
            clamped = before != applied
        elif should_clamp and before > int(measured * ratio):
            applied = measured
            clamped = True
    os.environ[env_key] = str(applied)
    return before, applied, clamped


def _cap_env_to_pack(env_key: str, pack_bytes: int) -> int:
    """Clamp frame/read target env values to the selected pack payload budget."""
    if pack_bytes <= 0:
        return int_env(env_key, 0)
    current = int_env(env_key, pack_bytes)
    applied = min(current, pack_bytes) if current > 0 else pack_bytes
    os.environ[env_key] = str(applied)
    return applied


def apply_autotune_lane_policy(data_write_backend: str, *, role: str = "") -> None:
    """Apply startup probe results to lane sizes without hiding manual intent.

    Older configs often carry v56-era 32 MiB pack defaults.  That is fine when
    PUT is fast or the DATA lane uses REST, but it is catastrophic when WebDAV
    PUT is measured in KiB/s: one large data pack can occupy the sequential
    data lane for minutes while 7+ MiB sits as pending.  Therefore we safety-
    clamp WebDAV DATA packs when the probe says PUT is slow.

    For REST DATA writes the opposite is true: keep WebDAV urgent/control small,
    but allow DATA packs to be large unless YD_DATA_MAX_PACK_BYTES is explicit.
    """
    at = autotune_snapshot()
    chosen = int(at.get("chosen_pack_bytes") or 0)
    put_mib_s = float(at.get("best_put_mib_s") or 0.0)
    if not chosen:
        return

    backend = (data_write_backend or "webdav").strip().lower()
    if backend == "rest":
        # REST data lane is sized from REST autotune, not from stale v56/v66
        # defaults that may still exist in .env.  The chosen value is measured,
        # not hardcoded.
        rest_at = AUTOTUNE_RESULT.get("rest") or {}
        rest_chosen = int(rest_at.get("chosen_pack_bytes") or 0)
        rest_bulk = int(rest_at.get("chosen_bulk_read_bytes") or int_env("YD_REST_DATA_BULK_READ_TARGET_BYTES", 4 * 1024 * 1024))
        before, applied, clamped = _measured_lane_pack(
            env_key="YD_DATA_MAX_PACK_BYTES",
            measured=rest_chosen,
            default_value=int_env("YD_REST_DATA_MAX_PACK_BYTES", 32 * 1024 * 1024),
            clamp_env_key="YD_AUTOTUNE_CLAMP_REST_DATA_PACK",
        )
        data_frame = _cap_env_to_pack("YD_DATA_BULK_FRAME_MAX_BYTES", applied)
        os.environ["YD_DATA_BULK_READ_TARGET_BYTES"] = str(min(applied, rest_bulk))
        logging.info(
            "autotune %s: DATA lane uses REST writes; measured_rest_pack=%s configured_before=%s applied_data_pack=%s data_bulk_frame=%s clamped=%s; WebDAV chosen_pack=%s applies only to urgent/control",
            role, rest_chosen, before, applied, data_frame, clamped, chosen,
        )
        AUTOTUNE_RESULT.update({
            "data_write_backend": backend,
            "applied_data_pack_bytes": applied,
            "configured_data_pack_bytes_before_autotune": before,
            "data_pack_autotune_clamped": clamped,
            "webdav_chosen_pack_bytes": chosen,
        })
        return

    if backend == "extra-rest":
        # Three-lane mode: keep normal DATA on WebDAV and let only extra-large
        # bulk DATA use REST.  v69 bug: if .env copied the old
        # YD_EXTRA_MAX_PACK_BYTES=33554432 default, autotune never overrode it.
        # Here the REST extra lane is capped by the measured REST probe unless
        # explicitly disabled.
        rest_at = AUTOTUNE_RESULT.get("rest") or {}
        rest_chosen = int(rest_at.get("chosen_pack_bytes") or 0)
        rest_bulk = int(rest_at.get("chosen_bulk_read_bytes") or int_env("YD_REST_DATA_BULK_READ_TARGET_BYTES", 4 * 1024 * 1024))
        before, applied, clamped = _measured_lane_pack(
            env_key="YD_EXTRA_MAX_PACK_BYTES",
            measured=rest_chosen,
            default_value=int_env("YD_REST_DATA_MAX_PACK_BYTES", 32 * 1024 * 1024),
            clamp_env_key="YD_AUTOTUNE_CLAMP_EXTRA_PACK",
        )
        extra_frame = _cap_env_to_pack("YD_EXTRA_BULK_FRAME_MAX_BYTES", applied)
        os.environ["YD_EXTRA_BULK_READ_TARGET_BYTES"] = str(min(applied, rest_bulk))
        logging.info(
            "autotune %s: EXTRA lane uses REST writes; measured_rest_pack=%s configured_before=%s applied_extra_pack=%s extra_bulk_frame=%s clamped=%s; normal WebDAV data_pack=%s",
            role, rest_chosen, before, applied, extra_frame, clamped, chosen,
        )
        AUTOTUNE_RESULT.update({
            "data_write_backend": backend,
            "applied_extra_pack_bytes": applied,
            "configured_extra_pack_bytes_before_autotune": before,
            "extra_pack_autotune_clamped": clamped,
            "webdav_chosen_pack_bytes": chosen,
        })
        # Continue to possible WebDAV safety clamp below for the normal data lane.


    if not bool_env("YD_AUTOTUNE_SAFETY_CLAMP", True):
        return
    slow_threshold = float_env("YD_AUTOTUNE_SLOW_PUT_MIB_S", 0.25)
    ratio = max(1.0, float_env("YD_AUTOTUNE_CLAMP_RATIO", 2.0))
    configured = int_env("YD_MAX_PACK_BYTES", 32 * 1024 * 1024)
    slow = put_mib_s > 0 and put_mib_s < slow_threshold
    always_clamp = bool_env("YD_AUTOTUNE_CLAMP_WEBDAV_ALWAYS", True)
    too_large = configured > int(chosen * ratio)
    if (slow or always_clamp) and too_large:
        os.environ["YD_MAX_PACK_BYTES"] = str(chosen)
        os.environ["YD_BULK_FRAME_MAX_BYTES"] = str(chosen)
        os.environ["YD_BULK_READ_TARGET_BYTES"] = str(max(256 * 1024, min(chosen, int(chosen * float_env("YD_AUTOTUNE_BULK_READ_PACK_FRACTION", 0.75)))))
        os.environ["YD_FOREGROUND_FRAME_BYTES"] = str(max(64 * 1024, min(256 * 1024, chosen // 4)))
        reason = "slow PUT" if slow else "measured WebDAV pack policy"
        logging.warning(
            "autotune %s: WebDAV DATA pack clamped from %s to %s (%s, %.3f MiB/s). "
            "Set YD_AUTOTUNE_SAFETY_CLAMP=0 / YD_AUTOTUNE_CLAMP_WEBDAV_ALWAYS=0 to disable, or use REST extra lane for large packs.",
            role, configured, chosen, reason, put_mib_s,
        )
        AUTOTUNE_RESULT.update({
            "data_write_backend": backend,
            "safety_clamped": True,
            "configured_pack_bytes_before_clamp": configured,
            "applied_data_pack_bytes": chosen,
        })
    else:
        AUTOTUNE_RESULT.update({
            "data_write_backend": backend,
            "safety_clamped": False,
            "applied_data_pack_bytes": configured,
        })


class PackWriter:
    """Priority/fair pack writer with dynamic DATA classification.

    WebDAV is a transport pipe, not a stream database.  The expensive thing is
    the number of WebDAV objects/requests, not keeping tens of MB in endpoint
    memory.  Therefore v56 intentionally prefers large DATA frames and large
    packs for sustained flows.  Scheduler priority is still dynamic, but it no
    longer "fixes" congestion by chopping bulk data into thousands of tiny
    frames.

    Design rules:
      * P0/P1 control/bootstrap always bypass bulk queues;
      * flow class is inferred from size/rate/backlog, never from hostname;
      * bulk frames are large, and adjacent same-stream DATA frames are merged
        when building a pack;
      * DATA is split only when it cannot fit into the configured pack size.
    """

    def __init__(
        self,
        dav: WebDAVClient,
        packs_dir: str,
        *,
        flush_ms: int,
        bootstrap_flush_ms: int,
        max_pack_bytes: int,
        max_pack_frames: int,
        bootstrap_frames: int,
        name: str,
        data_wrap: Optional[Callable[[int, bytes], bytes]] = None,
        control_wrap: Optional[Callable[[int, int, bytes], bytes]] = None,
    ) -> None:
        self.dav = dav
        self.packs_dir = packs_dir.rstrip("/")
        self.flush_s = max(0.001, flush_ms / 1000.0)
        self.bootstrap_flush_s = max(0.001, bootstrap_flush_ms / 1000.0)
        self.max_pack_bytes = max(4096, max_pack_bytes)
        self.max_pack_frames = max(1, max_pack_frames)
        self.bootstrap_frames = max(0, bootstrap_frames)
        self.bootstrap_bytes = int_env("YD_BOOTSTRAP_BYTES", 16 * 1024)
        self.name = name
        self.data_wrap = data_wrap
        self.control_wrap = control_wrap
        self.seq = 0
        self.closed = False
        self.task: Optional[asyncio.Task] = None
        self.total_packs = 0
        self.total_frames = 0
        # Backward-compatible name: bytes written as pack objects on the
        # transport, including pack headers.  This is NOT the same as useful
        # application bytes delivered to the browser/client.
        self.total_bytes = 0
        self.total_pack_bytes = 0
        self.total_payload_bytes = 0
        self.total_data_payload_bytes = 0
        self.last_error = ""
        self.last_put_at = 0.0

        self.queues: list[Deque[Frame]] = [deque() for _ in range(5)]
        self.cond = asyncio.Condition()
        self.queue_items = 0
        self.pending_data_bytes = 0
        self.pending_data_by_stream: Dict[int, int] = {}
        self.pending_data_by_prio: Dict[int, int] = {i: 0 for i in range(5)}

        # Observed traffic statistics; not based on hostnames.
        self.data_count: Dict[int, int] = {}
        self.stream_total_bytes: Dict[int, int] = {}
        self.stream_first_at: Dict[int, float] = {}
        self.stream_last_at: Dict[int, float] = {}
        self.stream_recent_start: Dict[int, float] = {}
        self.stream_recent_bytes: Dict[int, int] = {}
        self.inferred_bulk: Dict[int, bool] = {}

        self.max_queue_items = int_env("YD_FRAME_QUEUE", 16384)
        self.max_pending_bytes = int_env("YD_WRITER_MAX_PENDING_BYTES", 64 * 1024 * 1024)
        self.max_pending_stream_bytes = int_env("YD_STREAM_MAX_PENDING_BYTES", 32 * 1024 * 1024)
        self.bulk_pending_stream_bytes = int_env("YD_BULK_STREAM_MAX_PENDING_BYTES", 32 * 1024 * 1024)
        self.high_water_sleep = max(0.001, float_env("YD_BACKPRESSURE_SLEEP_MS", 20.0) / 1000.0)

        # Dynamic bulk detection thresholds.  These are content/flow based, not hostname based.
        self.bulk_frame_bytes = int_env("YD_BULK_INFER_FRAME_BYTES", 96 * 1024)
        self.bulk_total_bytes = int_env("YD_BULK_INFER_TOTAL_BYTES", 256 * 1024)
        self.bulk_recent_window_s = max(0.25, float_env("YD_BULK_INFER_RECENT_WINDOW", 3.0))
        self.bulk_recent_bytes = int_env("YD_BULK_INFER_RECENT_BYTES", 192 * 1024)
        self.bulk_pending_bytes = int_env("YD_BULK_INFER_PENDING_BYTES", 256 * 1024)
        self.congested_global_bytes = int_env("YD_CONGESTED_GLOBAL_BYTES", 8 * 1024 * 1024)

        # Frame sizes are adaptive by role, not by panic.  v55 shrank frames
        # under congestion; in practice that created thousands of WebDAV-level
        # frames.  v56 keeps bulk large and relies on priority scheduling plus
        # backpressure.
        self.bootstrap_frame_bytes = int_env("YD_BOOTSTRAP_FRAME_BYTES", 8 * 1024)
        self.foreground_frame_bytes = int_env("YD_FOREGROUND_FRAME_BYTES", 256 * 1024)
        self.is_data_lane = name.endswith(":data")
        self.is_extra_lane = name.endswith(":extra")
        if self.is_extra_lane:
            self.bulk_frame_max_bytes = int_env("YD_EXTRA_BULK_FRAME_MAX_BYTES", self.max_pack_bytes)
            self.foreground_frame_bytes = int_env("YD_EXTRA_FOREGROUND_FRAME_BYTES", self.foreground_frame_bytes)
        elif self.is_data_lane:
            self.bulk_frame_max_bytes = int_env("YD_DATA_BULK_FRAME_MAX_BYTES", self.max_pack_bytes)
            self.foreground_frame_bytes = int_env("YD_DATA_FOREGROUND_FRAME_BYTES", self.foreground_frame_bytes)
        else:
            self.bulk_frame_max_bytes = int_env("YD_BULK_FRAME_MAX_BYTES", self.max_pack_bytes)
        self.min_frame_bytes = int_env("YD_MIN_FRAME_BYTES", 4096)
        self.bulk_frames_per_pack = max(1, int_env("YD_DATA_BULK_FRAMES_PER_PACK" if self.is_data_lane else "YD_BULK_FRAMES_PER_PACK", int_env("YD_BULK_FRAMES_PER_PACK", 4)))
        self.background_frames_per_pack = max(1, int_env("YD_BACKGROUND_FRAMES_PER_PACK", 16))
        self.merge_adjacent_data = bool_env("YD_MERGE_ADJACENT_DATA", True)
        self.dynamic_resplit = bool_env("YD_DYNAMIC_RESPLIT", False)
        self.reclassify_enabled = bool_env("YD_DYNAMIC_RECLASSIFY", True)
        self.reclassify_queue_min = int_env("YD_RECLASSIFY_QUEUE_MIN", 16)
        self.reclassify_interval_s = max(0.005, float_env("YD_RECLASSIFY_INTERVAL_MS", 25.0) / 1000.0)
        self._last_reclassify_at = 0.0
        self.total_reclassified = 0
        self.total_resplit = 0
        self.total_merged_frames = 0
        self.inflight_put_path = ""
        self.inflight_put_started_at = 0.0
        self.inflight_put_bytes = 0
        self.inflight_put_frames = 0
        self.inflight_put_task: Optional[asyncio.Task] = None
        self.inflight_frames: List[Frame] = []
        self.inflight_rebuild_requested = False
        self.cancelled_streams: Dict[int, float] = {}
        self.cancelled_stream_ttl_s = max(10.0, float_env("YD_CANCELLED_STREAM_TTL_S", 300.0))
        self.purge_closed_streams = bool_env("YD_PURGE_CLOSED_STREAM_DATA", True)
        self.purge_min_bytes = int_env("YD_PURGE_CLOSED_STREAM_MIN_BYTES", 256 * 1024)
        self.purge_priority_min = int_env("YD_PURGE_CLOSED_STREAM_PRIORITY_MIN", 3)
        self.purge_urgent_lane = bool_env("YD_PURGE_URGENT_LANE_ON_CLOSE", False)
        self.purge_linger_s = max(0.0, float_env("YD_PURGE_CLOSED_STREAM_LINGER_S", 75.0))
        self.purge_extra_linger_s = max(self.purge_linger_s, float_env("YD_PURGE_EXTRA_STREAM_LINGER_S", 90.0))
        self.delayed_purge_tasks: Dict[int, asyncio.Task] = {}
        self.total_delayed_purge_scheduled = 0
        self.total_delayed_purge_cancelled = 0
        self.total_delayed_purge_executed = 0
        self.total_slow_put_warnings = 0
        self.total_purged_frames = 0
        self.total_purged_bytes = 0
        self.total_inflight_put_cancels = 0

    def start(self) -> None:
        self.task = asyncio.create_task(self._loop(), name=f"pack-writer:{self.name}")

    def _explicit_priority(self, priority: Optional[int]) -> Optional[int]:
        if priority is None:
            return None
        p = max(0, min(4, int(priority)))
        # Priority 3 used to be host-regex bulk.  Do not blindly trust it unless
        # explicitly requested; dynamic inference below is safer.
        if p == 3 and not bool_env("YD_TRUST_EXPLICIT_BULK_PRIORITY", True):
            return None
        return p

    def _stream_rate_locked(self, sid: int, now: float) -> float:
        start = self.stream_recent_start.get(sid, now)
        dt = max(0.001, now - start)
        return self.stream_recent_bytes.get(sid, 0) / dt

    def _infer_data_priority_locked(self, sid: int, size: int, explicit: Optional[int], *, preserve_bootstrap: bool = True) -> int:
        exp = self._explicit_priority(explicit)
        if exp is not None and exp in (0, 1, 4):
            return exp
        count = self.data_count.get(sid, 0)
        total = self.stream_total_bytes.get(sid, 0)
        bootstrap_single_cap = int_env("YD_BOOTSTRAP_MAX_SINGLE_DATA_BYTES", 64 * 1024)
        projected_total_for_bootstrap = total + max(0, size)
        if (
            preserve_bootstrap
            and count < self.bootstrap_frames
            and total < self.bootstrap_bytes
            and size <= bootstrap_single_cap
            and projected_total_for_bootstrap <= max(self.bootstrap_bytes, bootstrap_single_cap)
        ):
            return 1
        now = time.monotonic()
        stream_pending = self.pending_data_by_stream.get(sid, 0)
        projected_total = total + max(0, size)
        projected_recent = self.stream_recent_bytes.get(sid, 0) + max(0, size)
        recent_rate = self._stream_rate_locked(sid, now)
        global_congested = self.pending_data_bytes >= self.congested_global_bytes
        dynamic_bulk = (
            size >= self.bulk_frame_bytes
            or projected_total >= self.bulk_total_bytes
            or projected_recent >= self.bulk_recent_bytes
            or recent_rate >= self.bulk_recent_bytes / self.bulk_recent_window_s
            or stream_pending >= self.bulk_pending_bytes
            or (global_congested and stream_pending >= self.foreground_frame_bytes)
        )
        self.inferred_bulk[sid] = dynamic_bulk
        return 3 if dynamic_bulk else 2

    def _commit_data_stats_locked(self, sid: int, size: int, prio: int) -> None:
        now = time.monotonic()
        self.data_count[sid] = self.data_count.get(sid, 0) + 1
        self.stream_total_bytes[sid] = self.stream_total_bytes.get(sid, 0) + size
        self.stream_first_at.setdefault(sid, now)
        self.stream_last_at[sid] = now
        start = self.stream_recent_start.get(sid)
        if start is None or now - start > self.bulk_recent_window_s:
            self.stream_recent_start[sid] = now
            self.stream_recent_bytes[sid] = size
        else:
            self.stream_recent_bytes[sid] = self.stream_recent_bytes.get(sid, 0) + size
        self.inferred_bulk[sid] = prio == 3

    def _chunk_size_for_locked(self, prio: int, sid: int, size_hint: int = 0) -> int:
        # The limiting unit is the pack size, not an arbitrary tiny frame.
        # Bootstrap stays small for latency.  Interactive foreground is medium.
        # Bulk is allowed to be huge because WebDAV pressure is dominated by
        # request/file count.
        if prio <= 1:
            target = self.bootstrap_frame_bytes
        elif prio >= 3:
            target = self.bulk_frame_max_bytes
        else:
            target = self.foreground_frame_bytes
        max_payload = max(1, self.max_pack_bytes - len(MAGIC) - _HDR.size)
        # Never let the minimum frame size push a chunk beyond physical pack
        # capacity.  v63 could produce a 4096-byte frame for a 4075-byte pack
        # payload budget and then the writer could not pop it anymore.
        target = min(max(self.min_frame_bytes, target), max_payload)
        return max(1, target)

    async def _enqueue_one(self, frame: Frame, *, is_data: bool) -> None:
        size = len(frame.payload) if is_data else 0
        while not self.closed:
            async with self.cond:
                if is_data and self._is_cancelled_locked(frame.stream_id):
                    self.total_purged_frames += 1
                    self.total_purged_bytes += size
                    return
                stream_pending = self.pending_data_by_stream.get(frame.stream_id, 0)
                stream_limit = self.bulk_pending_stream_bytes if frame.priority >= 3 else self.max_pending_stream_bytes
                queue_full = self.queue_items >= self.max_queue_items and frame.priority > 0
                byte_full = is_data and (
                    (self.pending_data_bytes + size > self.max_pending_bytes and self.pending_data_bytes > 0)
                    or (stream_pending + size > stream_limit and stream_pending > 0)
                )
                if not queue_full and not byte_full:
                    self.queues[frame.priority].append(frame)
                    self.queue_items += 1
                    if is_data:
                        self.pending_data_bytes += size
                        self.pending_data_by_stream[frame.stream_id] = stream_pending + size
                        self.pending_data_by_prio[frame.priority] = self.pending_data_by_prio.get(frame.priority, 0) + size
                        self._commit_data_stats_locked(frame.stream_id, size, frame.priority)
                    self.cond.notify_all()
                    return
                await self.cond.wait()
            await asyncio.sleep(self.high_water_sleep)

    async def send(self, typ: int, sid: int, payload: bytes = b"", *, priority: Optional[int] = None) -> None:
        if self.closed:
            return
        payload = payload or b""
        if typ != FT_DATA or not payload:
            if typ in (FT_OPEN, FT_OPEN_OK, FT_ERROR):
                prio = 0
            elif typ in (FT_EOF, FT_CLOSE):
                # EOF/CLOSE are normally urgent.  With stream reassembly enabled
                # their payload carries end_seq, so the receiver can safely hold
                # them until all lower DATA frames from any lane are delivered.
                explicit = self._explicit_priority(priority)
                prio = explicit if explicit is not None and explicit >= 2 and bool_env("YD_ORDER_CLOSE_AFTER_DATA", True) else 0
                if self.control_wrap is not None and stream_reassembly_enabled():
                    payload = self.control_wrap(sid, typ, payload)
            elif typ == FT_STATUS:
                prio = 4
            else:
                prio = self._explicit_priority(priority) if self._explicit_priority(priority) is not None else 2
            await self._enqueue_one(Frame(sid, typ, payload, prio), is_data=False)
            return

        # Split only to the current role target / max pack payload.  For bulk this
        # target is intentionally large; a 30 MB stream burst should become one
        # or a few frames, not thousands.
        pos = 0
        total = len(payload)
        while pos < total and not self.closed:
            async with self.cond:
                remaining = total - pos
                prio = self._infer_data_priority_locked(sid, remaining, priority)
                chunk_size = self._chunk_size_for_locked(prio, sid, remaining)
                if self.data_wrap is not None and stream_reassembly_enabled():
                    chunk_size = max(1, min(chunk_size, max(1, self.max_pack_bytes - len(MAGIC) - _HDR.size - STREAM_SEQ_OVERHEAD)))
            raw_chunk = payload[pos : pos + chunk_size]
            chunk = self.data_wrap(sid, raw_chunk) if self.data_wrap is not None and stream_reassembly_enabled() else raw_chunk
            await self._enqueue_one(Frame(sid, FT_DATA, chunk, prio), is_data=True)
            pos += len(raw_chunk)

    async def wait_can_accept(self, sid: int, *, priority: int = 2, incoming_bytes: int = 0) -> None:
        incoming_bytes = max(0, incoming_bytes)
        while not self.closed:
            async with self.cond:
                prio = self._infer_data_priority_locked(sid, incoming_bytes, priority, preserve_bootstrap=True)
                stream_limit = self.bulk_pending_stream_bytes if prio >= 3 else self.max_pending_stream_bytes
                stream_pending = self.pending_data_by_stream.get(sid, 0)
                if (
                    self.queue_items < self.max_queue_items
                    and (self.pending_data_bytes + incoming_bytes <= self.max_pending_bytes or self.pending_data_bytes == 0)
                    and (stream_pending + incoming_bytes <= stream_limit or stream_pending == 0)
                ):
                    return
                await self.cond.wait()
            await asyncio.sleep(self.high_water_sleep)

    def _prune_cancelled_locked(self) -> None:
        if not self.cancelled_streams:
            return
        now = time.monotonic()
        expired = [sid for sid, until in self.cancelled_streams.items() if until <= now]
        for sid in expired:
            self.cancelled_streams.pop(sid, None)

    def _is_cancelled_locked(self, sid: int) -> bool:
        self._prune_cancelled_locked()
        return sid in self.cancelled_streams

    def _drop_data_account_locked(self, frame: Frame) -> int:
        if frame.typ != FT_DATA or not frame.payload:
            return 0
        size = len(frame.payload)
        self.pending_data_bytes = max(0, self.pending_data_bytes - size)
        self.pending_data_by_prio[frame.priority] = max(0, self.pending_data_by_prio.get(frame.priority, 0) - size)
        left = self.pending_data_by_stream.get(frame.stream_id, 0) - size
        if left > 0:
            self.pending_data_by_stream[frame.stream_id] = left
        else:
            self.pending_data_by_stream.pop(frame.stream_id, None)
        self.total_purged_bytes += size
        return size

    def _drop_cancelled_frames_locked(self, frames: List[Frame]) -> List[Frame]:
        """Drop DATA frames for streams that were closed while a pack was being built.

        Control frames are intentionally kept: a CLOSE/ERROR may still be the
        thing that makes the opposite endpoint release its own state.  DATA is
        safe to drop once the stream is known dead.
        """
        if not frames:
            return frames
        self._prune_cancelled_locked()
        if not self.cancelled_streams:
            return frames
        kept: List[Frame] = []
        dropped = 0
        for frame in frames:
            if frame.typ == FT_DATA and frame.stream_id in self.cancelled_streams:
                dropped += 1
                self._drop_data_account_locked(frame)
            else:
                kept.append(frame)
        if dropped:
            self.total_purged_frames += dropped
            self.cond.notify_all()
        return kept

    def _requeue_after_cancelled_put_locked(self, frames: List[Frame]) -> int:
        """Requeue live frames after a cancelled stale PUT and purge dead DATA.

        DATA frames were already removed from queues but still counted as
        pending.  Requeueing live frames must therefore NOT add pending bytes
        again; only queue item counters are restored.
        """
        requeued = 0
        # Preserve original order at the front of their priority queues.
        for frame in reversed(frames):
            if frame.typ == FT_DATA and self._is_cancelled_locked(frame.stream_id):
                self._drop_data_account_locked(frame)
                self.total_purged_frames += 1
                continue
            self.queues[frame.priority].appendleft(frame)
            self.queue_items += 1
            requeued += 1
        self.cond.notify_all()
        return requeued

    async def _purge_stream_now(self, sid: int) -> int:
        """Actually purge stale/heavy DATA for a stream after its linger window.

        cancel_stream() intentionally does not set a tombstone immediately: doing
        that was the v67 regression where a normal request/response tail was
        marked closed and DATA got dropped later in enqueue/requeue.  The
        tombstone is installed only here, when the delayed purge really fires.
        """
        if not self.purge_closed_streams:
            return 0
        if self.name.endswith(":urgent") and not self.purge_urgent_lane:
            return 0

        removed = 0
        inflight_hit = False
        async with self.cond:
            pending_for_stream = self.pending_data_by_stream.get(sid, 0)

            def purgeable(frame: Frame) -> bool:
                if frame.stream_id != sid or frame.typ != FT_DATA or not frame.payload:
                    return False
                if pending_for_stream < self.purge_min_bytes and len(frame.payload) < self.purge_min_bytes:
                    return False
                if frame.priority >= self.purge_priority_min:
                    return True
                return pending_for_stream >= self.purge_min_bytes

            has_purgeable = pending_for_stream >= self.purge_min_bytes or any(
                purgeable(frame) for queue in self.queues for frame in queue
            ) or any(purgeable(frame) for frame in self.inflight_frames)
            if not has_purgeable:
                return 0

            self.cancelled_streams[sid] = time.monotonic() + self.cancelled_stream_ttl_s
            for prio, queue in enumerate(self.queues):
                if not queue:
                    continue
                newq: Deque[Frame] = deque()
                while queue:
                    frame = queue.popleft()
                    # Never drop EOF/CLOSE/ERROR here.  Those control frames are
                    # exactly how the other endpoint releases state.
                    if purgeable(frame):
                        removed += 1
                        self.queue_items = max(0, self.queue_items - 1)
                        self._drop_data_account_locked(frame)
                        continue
                    newq.append(frame)
                self.queues[prio] = newq

            # A large DATA pack may have already been popped and be stuck in PUT.
            # Cancel/rebuild only after the linger window proves it is stale.
            if any(purgeable(frame) for frame in self.inflight_frames):
                inflight_hit = True
                self.inflight_rebuild_requested = True
                task = self.inflight_put_task
                if task is not None and not task.done():
                    task.cancel()
                    self.total_inflight_put_cancels += 1

            for d in (self.data_count, self.stream_total_bytes, self.stream_first_at, self.stream_last_at, self.stream_recent_start, self.stream_recent_bytes, self.inferred_bulk):
                d.pop(sid, None)
            if removed or inflight_hit:
                self.cond.notify_all()
        return removed

    async def cancel_stream(self, sid: int) -> int:
        """Schedule stale DATA purge without racing useful tail DATA.

        v66/v67 immediate purge was too aggressive for multi-lane routing: CLOSE
        could arrive before DATA that had been moved to data/extra REST lanes, so
        the stream got tombstoned and later DATA was purged.  This keeps cleanup
        for genuinely abandoned streams, but only after a linger window.  Until
        then DATA remains eligible to be written in-order.
        """
        if not self.purge_closed_streams:
            return 0
        if self.name.endswith(":urgent") and not self.purge_urgent_lane:
            return 0
        if not bool_env("YD_DELAYED_PURGE_CLOSED_STREAMS", True):
            return await self._purge_stream_now(sid)
        async with self.cond:
            pending_for_stream = self.pending_data_by_stream.get(sid, 0)
            if pending_for_stream < self.purge_min_bytes and not any(
                f.stream_id == sid and f.typ == FT_DATA and f.payload and len(f.payload) >= self.purge_min_bytes
                for q in self.queues for f in q
            ) and not any(
                f.stream_id == sid and f.typ == FT_DATA and f.payload and len(f.payload) >= self.purge_min_bytes
                for f in self.inflight_frames
            ):
                return 0
        tasks = self.delayed_purge_tasks
        old = tasks.get(sid)
        if old is not None and not old.done():
            return 0
        linger = self.purge_extra_linger_s if self.name.endswith(":extra") else self.purge_linger_s
        self.total_delayed_purge_scheduled += 1

        async def delayed_purge() -> None:
            try:
                await asyncio.sleep(linger)
                removed = await self._purge_stream_now(sid)
                if removed:
                    logging.debug("delayed purge lane=%s sid=%s removed=%s after %.1fs", self.name, sid, removed, linger)
                self.total_delayed_purge_executed += 1
            except asyncio.CancelledError:
                self.total_delayed_purge_cancelled += 1
                raise
            finally:
                tasks.pop(sid, None)

        tasks[sid] = asyncio.create_task(delayed_purge(), name=f"delayed-purge:{self.name}:{sid}")
        return 0

    def _maybe_reclassify_locked(self, *, force: bool = False) -> None:
        if not self.reclassify_enabled:
            return
        now = time.monotonic()
        if self.queue_items < self.reclassify_queue_min and not force:
            return
        if not force and now - self._last_reclassify_at < self.reclassify_interval_s:
            return
        self._last_reclassify_at = now
        old_queues = self.queues
        new_queues: list[Deque[Frame]] = [deque() for _ in range(5)]
        new_items = 0
        new_prio_bytes: Dict[int, int] = {i: 0 for i in range(5)}
        reclassified = 0
        resplit = 0
        for old_prio, queue in enumerate(old_queues):
            while queue:
                frame = queue.popleft()
                if frame.typ != FT_DATA or not frame.payload:
                    new_queues[frame.priority].append(frame)
                    new_items += 1
                    continue
                # Preserve already-bootstrap frames; otherwise re-infer using current backlog/recent-rate.
                new_prio = frame.priority if frame.priority <= 1 else self._infer_data_priority_locked(frame.stream_id, len(frame.payload), None, preserve_bootstrap=False)
                if new_prio != frame.priority:
                    reclassified += 1
                max_piece = self._chunk_size_for_locked(new_prio, frame.stream_id, len(frame.payload))
                payload = frame.payload
                if self.dynamic_resplit and not (stream_reassembly_enabled() and is_stream_sequence_payload(payload)):
                    while len(payload) > max_piece:
                        head = payload[:max_piece]
                        payload = payload[max_piece:]
                        new_queues[new_prio].append(Frame(frame.stream_id, FT_DATA, head, new_prio))
                        new_items += 1
                        new_prio_bytes[new_prio] = new_prio_bytes.get(new_prio, 0) + len(head)
                        resplit += 1
                new_queues[new_prio].append(Frame(frame.stream_id, FT_DATA, payload, new_prio))
                new_items += 1
                new_prio_bytes[new_prio] = new_prio_bytes.get(new_prio, 0) + len(payload)
        self.queues = new_queues
        self.queue_items = new_items
        self.pending_data_by_prio = new_prio_bytes
        self.total_reclassified += reclassified
        self.total_resplit += resplit
        if reclassified or resplit:
            self.cond.notify_all()

    def _pop_next_locked(self) -> Optional[Frame]:
        self._maybe_reclassify_locked()
        for prio in range(len(self.queues)):
            if not self.queues[prio]:
                continue
            frame = self.queues[prio][0]
            desired_prio = frame.priority
            if frame.typ == FT_DATA and frame.payload:
                desired_prio = frame.priority if frame.priority <= 1 else self._infer_data_priority_locked(frame.stream_id, len(frame.payload), None, preserve_bootstrap=False)
                max_payload = max(1, self.max_pack_bytes - len(MAGIC) - _HDR.size)
                selected = self._split_for_pack_locked(frame, prio, desired_prio, max_payload)
                if selected is not None:
                    return selected
                # Should only happen for pathological max_pack/min_frame values.
                continue
            frame = self.queues[prio].popleft()
            self.queue_items -= 1
            return frame
        return None

    def _queued_prios_locked(self) -> list[int]:
        return [i for i, q in enumerate(self.queues) if q]

    async def _get_first(self) -> Frame:
        async with self.cond:
            while not self.closed:
                frame = self._pop_next_locked()
                if frame is not None:
                    return frame
                await self.cond.wait()
            raise asyncio.CancelledError

    def _account_sent_locked(self, frames: List[Frame]) -> None:
        for frame in frames:
            if frame.typ != FT_DATA or not frame.payload:
                continue
            size = len(frame.payload)
            self.pending_data_bytes = max(0, self.pending_data_bytes - size)
            self.pending_data_by_prio[frame.priority] = max(0, self.pending_data_by_prio.get(frame.priority, 0) - size)
            left = self.pending_data_by_stream.get(frame.stream_id, 0) - size
            if left > 0:
                self.pending_data_by_stream[frame.stream_id] = left
            else:
                self.pending_data_by_stream.pop(frame.stream_id, None)

    def _deadline_for(self, first: Frame) -> float:
        urgent = first.priority <= 1 or first.typ in (FT_OPEN, FT_OPEN_OK, FT_EOF, FT_CLOSE, FT_ERROR)
        return time.monotonic() + (self.bootstrap_flush_s if urgent else self.flush_s)

    def _can_add_to_pack(self, frame: Frame, frames: List[Frame], size: int, bulk_count: int, bg_count: int) -> bool:
        if size + _HDR.size + len(frame.payload) > self.max_pack_bytes:
            return False
        if len(frames) >= self.max_pack_frames:
            return False
        if frame.priority == 3 and bulk_count >= self.bulk_frames_per_pack:
            return False
        if frame.priority == 4 and bg_count >= self.background_frames_per_pack:
            return False
        return True

    def _merge_adjacent_data_locked(self, frame: Frame, pack_size: int, bulk_count: int, bg_count: int) -> Frame:
        if not self.merge_adjacent_data or frame.typ != FT_DATA or not frame.payload:
            return frame
        if stream_reassembly_enabled() and is_stream_sequence_payload(frame.payload):
            # Each wrapped DATA payload is one sequenced transport packet.
            # Merging would concatenate two sequence headers into one frame and
            # break receiver-side reassembly.
            return frame
        # Merge queued DATA for the same stream and priority into this outgoing
        # frame, but never beyond the *remaining* capacity of the current pack.
        # v62/v63 could over-merge against the whole pack capacity, which made
        # small bootstrap/data mixes accidentally create oversized, very slow
        # packs.
        remaining_capacity = max(0, self.max_pack_bytes - pack_size - _HDR.size)
        if remaining_capacity <= len(frame.payload):
            return frame
        max_payload = min(
            self._chunk_size_for_locked(frame.priority, frame.stream_id, len(frame.payload)),
            remaining_capacity,
        )
        if len(frame.payload) >= max_payload:
            return frame
        q = self.queues[frame.priority]
        if not q:
            return frame
        parts = [frame.payload]
        total = len(frame.payload)
        merged = 0
        while q and total < max_payload:
            nxt = q[0]
            if nxt.typ != FT_DATA or nxt.stream_id != frame.stream_id or nxt.priority != frame.priority:
                break
            room = max_payload - total
            if room <= 0:
                break
            q.popleft()
            self.queue_items = max(0, self.queue_items - 1)
            if len(nxt.payload) <= room:
                parts.append(nxt.payload)
                total += len(nxt.payload)
                merged += 1
            else:
                parts.append(nxt.payload[:room])
                tail = nxt.payload[room:]
                total += room
                q.appendleft(Frame(nxt.stream_id, FT_DATA, tail, nxt.priority))
                self.queue_items += 1
                merged += 1
                break
        if merged:
            self.total_merged_frames += merged
            return Frame(frame.stream_id, FT_DATA, b"".join(parts), frame.priority)
        return frame

    def _move_prio_account_locked(self, old_prio: int, new_prio: int, size: int) -> None:
        if old_prio == new_prio or size <= 0:
            return
        self.pending_data_by_prio[old_prio] = max(0, self.pending_data_by_prio.get(old_prio, 0) - size)
        self.pending_data_by_prio[new_prio] = self.pending_data_by_prio.get(new_prio, 0) + size

    def _split_for_pack_locked(self, frame: Frame, prio_queue: int, desired_prio: int, room: int) -> Optional[Frame]:
        """Pop and return a frame that fits the current pack, leaving tail queued.

        This function is deliberately conservative: it never consumes a queued
        frame unless at least one byte range can actually be emitted into the
        current pack.  This fixes the v62/v63 dead-pending bug where an
        oversized candidate was popped, found not to fit after a small frame,
        and then the head was lost while its bytes stayed counted as pending.
        """
        if room <= 0:
            return None
        if frame.typ != FT_DATA or not frame.payload:
            if len(frame.payload or b"") > room:
                return None
            self.queues[prio_queue].popleft()
            self.queue_items -= 1
            return frame

        original_size = len(frame.payload)
        if stream_reassembly_enabled() and is_stream_sequence_payload(frame.payload) and original_size > room:
            return None
        emit_size = min(original_size, room)
        if emit_size <= 0:
            return None

        self.queues[prio_queue].popleft()
        self.queue_items -= 1
        self._move_prio_account_locked(frame.priority, desired_prio, original_size)

        head = frame.payload[:emit_size]
        tail = frame.payload[emit_size:]
        if tail:
            self.queues[desired_prio].appendleft(Frame(frame.stream_id, FT_DATA, tail, desired_prio))
            self.queue_items += 1
            self.total_resplit += 1
        return Frame(frame.stream_id, FT_DATA, head, desired_prio)

    def _take_candidate_locked(self, size: int, bulk_count: int, bg_count: int) -> Optional[Frame]:
        self._maybe_reclassify_locked()
        for prio in self._queued_prios_locked():
            if not self.queues[prio]:
                continue
            cand = self.queues[prio][0]
            desired_prio = cand.priority
            if cand.typ == FT_DATA and cand.payload:
                desired_prio = cand.priority if cand.priority <= 1 else self._infer_data_priority_locked(cand.stream_id, len(cand.payload), None, preserve_bootstrap=False)

            room = self.max_pack_bytes - size - _HDR.size
            if room <= 0:
                return None
            # Respect per-pack fair limits before consuming anything.
            if desired_prio == 3 and bulk_count >= self.bulk_frames_per_pack:
                continue
            if desired_prio == 4 and bg_count >= self.background_frames_per_pack:
                continue

            if cand.typ == FT_DATA and cand.payload:
                selected = self._split_for_pack_locked(cand, prio, desired_prio, room)
                if selected is None:
                    continue
                return self._merge_adjacent_data_locked(selected, size, bulk_count, bg_count)

            if self._can_add_to_pack(cand, frames=[], size=size, bulk_count=bulk_count, bg_count=bg_count):
                self.queues[prio].popleft()
                self.queue_items -= 1
                return cand
        return None

    async def _put_pack_with_progress(self, path: str, payload: bytes, frame_count: int) -> None:
        self.inflight_put_path = path
        self.inflight_put_started_at = time.time()
        self.inflight_put_bytes = len(payload)
        self.inflight_put_frames = frame_count
        interval = max(5.0, float_env("YD_PACK_PUT_PROGRESS_INTERVAL", 15.0))
        slow_after = max(0.0, float_env("YD_PACK_PUT_SLOW_LOG_S", 30.0))
        task = asyncio.create_task(self.dav.put_bytes(path, payload), name=f"pack-put:{self.name}")
        self.inflight_put_task = task
        warned = 0
        try:
            while True:
                try:
                    return await asyncio.wait_for(asyncio.shield(task), timeout=interval)
                except asyncio.TimeoutError:
                    elapsed = time.time() - self.inflight_put_started_at
                    if elapsed >= slow_after:
                        warned += 1
                        self.total_slow_put_warnings += 1
                        logging.warning(
                            "slow pack PUT lane=%s path=%s bytes=%s frames=%s elapsed=%.1fs pending=%s queue=%s",
                            self.name, path, len(payload), frame_count, elapsed, self.pending_data_bytes, self.queue_items,
                        )
                    # keep waiting; this is visibility, not an artificial timeout
        finally:
            if task.done() and not task.cancelled():
                try:
                    task.result()
                except Exception:
                    pass
            if self.inflight_put_task is task:
                self.inflight_put_task = None
            self.inflight_put_path = ""
            self.inflight_put_started_at = 0.0
            self.inflight_put_bytes = 0
            self.inflight_put_frames = 0

    async def _loop(self) -> None:
        while not self.closed:
            first = await self._get_first()
            frames = [first]
            size = len(MAGIC) + _HDR.size + len(first.payload)
            bulk_count = 1 if first.priority == 3 else 0
            bg_count = 1 if first.priority == 4 else 0
            deadline = self._deadline_for(first)

            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                async with self.cond:
                    candidate = self._take_candidate_locked(size, bulk_count, bg_count)
                    if candidate is None:
                        try:
                            await asyncio.wait_for(self.cond.wait(), timeout=min(remaining, 0.01))
                        except asyncio.TimeoutError:
                            pass
                        continue
                frames.append(candidate)
                size += _HDR.size + len(candidate.payload)
                if candidate.priority == 3:
                    bulk_count += 1
                elif candidate.priority == 4:
                    bg_count += 1
                if candidate.priority <= 1:
                    deadline = min(deadline, time.monotonic() + self.bootstrap_flush_s)

            path = f"{self.packs_dir}/{self.seq:012d}.pack"
            retry_delay = float_env("YD_PACK_PUT_RETRY_BASE", 0.5)
            abandon_current = False
            while not self.closed:
                async with self.cond:
                    frames = self._drop_cancelled_frames_locked(frames)
                    if not frames:
                        # Every frame in this not-yet-published pack belonged
                        # to a stream that has since closed.  Do not publish an
                        # empty seq file and do not increment seq: the next real
                        # pack will reuse the same deterministic path.
                        self.inflight_frames = []
                        abandon_current = True
                        break
                    self.inflight_frames = list(frames)

                payload = encode_pack(frames)
                try:
                    await self._put_pack_with_progress(path, payload, len(frames))
                    self.last_put_at = time.time()
                    payload_bytes = sum(len(f.payload or b"") for f in frames)
                    data_payload_bytes = sum(len(f.payload or b"") for f in frames if f.typ == FT_DATA)
                    self.total_packs += 1
                    self.total_frames += len(frames)
                    self.total_bytes += len(payload)
                    self.total_pack_bytes += len(payload)
                    self.total_payload_bytes += payload_bytes
                    self.total_data_payload_bytes += data_payload_bytes
                    self.last_error = ""
                    async with self.cond:
                        self._account_sent_locked(frames)
                        self.inflight_frames = []
                        self.inflight_rebuild_requested = False
                        self.seq += 1
                        self.cond.notify_all()
                    logging.debug("PUT %s frames=%d bytes=%d", path, len(frames), len(payload))
                    break
                except asyncio.CancelledError:
                    async with self.cond:
                        if self.inflight_rebuild_requested:
                            requeued = self._requeue_after_cancelled_put_locked(frames)
                            logging.debug(
                                "cancelled stale in-flight PUT lane=%s path=%s requeued=%s pending=%s queue=%s",
                                self.name, path, requeued, self.pending_data_bytes, self.queue_items,
                            )
                            self.inflight_frames = []
                            self.inflight_rebuild_requested = False
                            abandon_current = True
                            break
                    raise
                except WebDAVError as exc:
                    self.last_error = repr(exc)[:500]
                    logging.warning("pack PUT retry %s after %r", path, exc)
                    await asyncio.sleep(min(float_env("YD_PACK_PUT_RETRY_MAX", 10.0), retry_delay + random.random() * 0.05))
                    retry_delay = min(float_env("YD_PACK_PUT_RETRY_MAX", 10.0), retry_delay * 1.5)
            if abandon_current:
                continue

    def snapshot(self) -> dict:
        return {
            "name": self.name,
            "next_seq": self.seq,
            "queue": self.queue_items,
            "queue_by_priority": [len(q) for q in self.queues],
            "pending_data_bytes": self.pending_data_bytes,
            "pending_data_by_priority": dict(self.pending_data_by_prio),
            "pending_streams": len(self.pending_data_by_stream),
            "inferred_bulk_streams": sum(1 for v in self.inferred_bulk.values() if v),
            "total_reclassified": self.total_reclassified,
            "total_resplit": self.total_resplit,
            "total_merged_frames": self.total_merged_frames,
            "total_packs": self.total_packs,
            "total_frames": self.total_frames,
            "total_bytes": self.total_bytes,
            "total_pack_bytes": self.total_pack_bytes,
            "total_payload_bytes": self.total_payload_bytes,
            "total_data_payload_bytes": self.total_data_payload_bytes,
            "total_useful_payload_bytes": max(0, self.total_data_payload_bytes - self.total_purged_bytes),
            "last_error": self.last_error,
            "last_put_at": self.last_put_at,
            "inflight_put_path": self.inflight_put_path,
            "inflight_put_started_at": self.inflight_put_started_at,
            "inflight_put_age_s": max(0.0, time.time() - self.inflight_put_started_at) if self.inflight_put_started_at else 0.0,
            "inflight_put_bytes": self.inflight_put_bytes,
            "inflight_put_frames": self.inflight_put_frames,
            "total_slow_put_warnings": self.total_slow_put_warnings,
            "total_purged_frames": self.total_purged_frames,
            "total_purged_bytes": self.total_purged_bytes,
            "total_inflight_put_cancels": self.total_inflight_put_cancels,
            "delayed_purge_tasks": len(self.delayed_purge_tasks),
            "total_delayed_purge_scheduled": self.total_delayed_purge_scheduled,
            "total_delayed_purge_executed": self.total_delayed_purge_executed,
            "total_delayed_purge_cancelled": self.total_delayed_purge_cancelled,
            "cancelled_streams": len(self.cancelled_streams),
            "inflight_frame_count": len(self.inflight_frames),
            "inflight_streams": len({f.stream_id for f in self.inflight_frames}),
            "inflight_rebuild_requested": self.inflight_rebuild_requested,
            "max_pack_bytes": self.max_pack_bytes,
        }


class PackReader:
    def __init__(
        self,
        dav: WebDAVClient,
        packs_dir: str,
        *,
        idle_poll: float,
        hot_poll: float,
        hot_window: float,
        max_poll: float,
        name: str,
    ) -> None:
        self.dav = dav
        self.packs_dir = packs_dir.rstrip("/")
        self.idle_poll = max(0.05, idle_poll)
        self.hot_poll = max(0.02, hot_poll)
        self.hot_window = max(0.5, hot_window)
        self.max_poll = max(self.idle_poll, max_poll)
        self.name = name
        self.seq = 0
        self.hot_until = 0.0
        self.wake = asyncio.Event()
        self.total_packs = 0
        self.total_frames = 0
        # Transport pack bytes read from this lane.  Useful application bytes
        # are accounted at local_proxy/relay_worker after stream-state checks.
        self.total_bytes = 0
        self.total_pack_bytes = 0
        self.total_payload_bytes = 0
        self.total_data_payload_bytes = 0
        self.last_error = ""
        self.last_get_at = 0.0
        self.empty_misses = 0

    def boost(self, duration: Optional[float] = None) -> None:
        # A local event (new outbound data, OPEN, received pack) makes the next
        # expected pack more likely.  Reset miss backoff so bootstrap response
        # is not delayed by a previously idle connection.
        self.hot_until = max(self.hot_until, time.monotonic() + (duration if duration is not None else self.hot_window))
        self.empty_misses = 0
        self.wake.set()

    async def _sleep(self, delay: float) -> None:
        woke = False
        try:
            await asyncio.wait_for(self.wake.wait(), timeout=delay)
            woke = True
        except asyncio.TimeoutError:
            pass
        finally:
            self.wake.clear()
            if woke:
                self.empty_misses = 0

    def _current_delay(self) -> float:
        # Do not hammer GET <next>.pack forever while the other side is idle.
        # The first few misses after a boost are fast; then we back off.  This
        # preserves bootstrap latency without burning the whole WebDAV budget
        # on 404 polling and starving writer PUTs.
        base = self.hot_poll if time.monotonic() < self.hot_until else self.idle_poll
        factor = float_env("YD_EMPTY_POLL_BACKOFF", 1.45) ** min(self.empty_misses, 12)
        return min(self.max_poll, max(self.hot_poll, base * factor))

    async def next_frames(self, active: Callable[[], bool] = lambda: True) -> List[Frame]:
        while active():
            path = f"{self.packs_dir}/{self.seq:012d}.pack"
            try:
                data = await self.dav.try_get_bytes(path)
            except WebDAVError as exc:
                self.last_error = repr(exc)[:500]
                logging.warning("pack GET retry %s after %r", path, exc)
                await self._sleep(min(self.max_poll, max(self.hot_poll, 0.5)))
                continue

            if data is not None:
                try:
                    frames = decode_pack(data)
                except ValueError as exc:
                    # Direct PUT normally appears atomically, but retrying same seq is safer.
                    self.last_error = f"decode {exc}"
                    logging.warning("pack %s not decodable yet (%s); retrying same seq", path, exc)
                    await self._sleep(0.15)
                    continue
                self.seq += 1
                payload_bytes = sum(len(f.payload or b"") for f in frames)
                data_payload_bytes = sum(len(f.payload or b"") for f in frames if f.typ == FT_DATA)
                self.total_packs += 1
                self.total_frames += len(frames)
                self.total_bytes += len(data)
                self.total_pack_bytes += len(data)
                self.total_payload_bytes += payload_bytes
                self.total_data_payload_bytes += data_payload_bytes
                self.last_error = ""
                self.last_get_at = time.time()
                self.boost()
                logging.debug("GET %s frames=%d bytes=%d", path, len(frames), len(data))
                return frames

            # Missing expected pack: back off deterministically.  v52 used
            # an uninitialised local variable `delay` here and crashed on an
            # empty fresh run before the first local_to_relay pack appeared.
            # Compute delay from current hot/idle state instead; increment the
            # miss counter after computing it so the first miss after boost
            # remains fast.
            delay = self._current_delay()
            self.empty_misses += 1
            await self._sleep(delay)
        return []

    def snapshot(self) -> dict:
        return {
            "name": self.name,
            "next_seq": self.seq,
            "hot_left_s": max(0.0, self.hot_until - time.monotonic()),
            "total_packs": self.total_packs,
            "total_frames": self.total_frames,
            "total_bytes": self.total_bytes,
            "total_pack_bytes": self.total_pack_bytes,
            "total_payload_bytes": self.total_payload_bytes,
            "total_data_payload_bytes": self.total_data_payload_bytes,
            "last_error": self.last_error,
            "last_get_at": self.last_get_at,
            "empty_misses": self.empty_misses,
        }


class LaneWriter:
    """Multi-lane writer: urgent bootstrap/control is never blocked by data.

    v66 can run either two lanes (urgent + data) or three lanes (urgent +
    normal data on WebDAV, extra-large bulk data on REST) when autotune proves
    REST write is faster.
    """

    def __init__(
        self,
        dav: WebDAVClient,
        packs_dir: str,
        *,
        flush_ms: int,
        bootstrap_flush_ms: int,
        max_pack_bytes: int,
        max_pack_frames: int,
        bootstrap_frames: int,
        name: str,
        data_dav: Optional[object] = None,
        extra_dav: Optional[object] = None,
    ) -> None:
        self.name = name
        self.urgent_dav = dav
        self.data_dav = data_dav or dav
        self.extra_dav = extra_dav
        self.extra_enabled = extra_dav is not None and bool_env("YD_EXTRA_LARGE_REST_LANE", True)
        # Cross-lane routing can otherwise reorder stream EOF/CLOSE ahead of
        # already queued DATA.  Track the lane that last carried DATA for each
        # stream so graceful/normal close is published behind the data tail
        # instead of through the urgent lane.
        self.stream_last_data_lane: Dict[int, str] = {}
        self.stream_last_data_priority: Dict[int, int] = {}
        # A stream may briefly have DATA in more than one lane: small/bootstrap
        # chunks in WebDAV data and later bulk chunks in REST extra.  Ordering
        # EOF/CLOSE by the last DATA lane alone is not enough in that case,
        # because a data-lane CLOSE can overtake older extra-lane DATA.
        self.stream_data_lanes: Dict[int, set[str]] = {}
        # Once a stream starts carrying non-bootstrap DATA on a lane, keep all
        # subsequent DATA for that stream on the same lane.  Without this, REST
        # extra packs can arrive before older WebDAV data packs and corrupt
        # byte order inside media responses (browser then reports unsupported
        # format).
        self.stream_data_lane_lock: Dict[int, str] = {}
        self.total_lane_lock_hits = 0
        self.total_lane_lock_blocks = 0
        # Shared per-stream DATA sequence numbers for all physical lanes.
        # PackWriter calls these wrappers after its own chunking, so each actual
        # transmitted DATA frame receives exactly one monotonically increasing
        # sequence number independent of urgent/data/extra routing.
        self.stream_tx_seq: Dict[int, int] = {}
        self.total_seq_wrapped_data = 0
        self.total_seq_wrapped_controls = 0
        self.urgent = PackWriter(
            dav,
            f"{packs_dir.rstrip('/')}/urgent",
            flush_ms=min(flush_ms, int_env("YD_URGENT_FLUSH_MS", 10)),
            bootstrap_flush_ms=min(bootstrap_flush_ms, int_env("YD_URGENT_BOOTSTRAP_FLUSH_MS", 10)),
            max_pack_bytes=min(max_pack_bytes, int_env("YD_URGENT_MAX_PACK_BYTES", 512 * 1024)),
            max_pack_frames=min(max_pack_frames, int_env("YD_URGENT_MAX_PACK_FRAMES", 512)),
            bootstrap_frames=bootstrap_frames,
            name=f"{name}:urgent",
            data_wrap=self._wrap_data_payload,
            control_wrap=self._wrap_control_payload,
        )
        data_max_pack_bytes = int_env("YD_DATA_MAX_PACK_BYTES", max_pack_bytes)
        data_max_pack_frames = int_env("YD_DATA_MAX_PACK_FRAMES", max_pack_frames)
        self.data = PackWriter(
            self.data_dav,
            f"{packs_dir.rstrip('/')}/data",
            flush_ms=flush_ms,
            bootstrap_flush_ms=bootstrap_flush_ms,
            max_pack_bytes=data_max_pack_bytes,
            max_pack_frames=data_max_pack_frames,
            bootstrap_frames=bootstrap_frames,
            name=f"{name}:data",
            data_wrap=self._wrap_data_payload,
            control_wrap=self._wrap_control_payload,
        )
        self.extra: Optional[PackWriter] = None
        if self.extra_enabled:
            extra_max_pack_bytes = int_env("YD_EXTRA_MAX_PACK_BYTES", int_env("YD_DATA_MAX_PACK_BYTES", data_max_pack_bytes))
            extra_max_pack_frames = int_env("YD_EXTRA_MAX_PACK_FRAMES", int_env("YD_DATA_MAX_PACK_FRAMES", data_max_pack_frames))
            self.extra = PackWriter(
                self.extra_dav,
                f"{packs_dir.rstrip('/')}/extra",
                flush_ms=int_env("YD_EXTRA_FLUSH_MS", flush_ms),
                bootstrap_flush_ms=bootstrap_flush_ms,
                max_pack_bytes=extra_max_pack_bytes,
                max_pack_frames=extra_max_pack_frames,
                bootstrap_frames=bootstrap_frames,
                name=f"{name}:extra",
                data_wrap=self._wrap_data_payload,
                control_wrap=self._wrap_control_payload,
            )

    def _wrap_data_payload(self, sid: int, payload: bytes) -> bytes:
        if not stream_reassembly_enabled():
            return payload or b""
        seq = self.stream_tx_seq.get(sid, 0)
        self.stream_tx_seq[sid] = seq + 1
        self.total_seq_wrapped_data += 1
        return pack_stream_sequence_payload(seq, payload or b"")

    def _wrap_control_payload(self, sid: int, typ: int, payload: bytes) -> bytes:
        if not stream_reassembly_enabled() or typ not in (FT_EOF, FT_CLOSE):
            return payload or b""
        end_seq = self.stream_tx_seq.get(sid, 0)
        self.total_seq_wrapped_controls += 1
        return pack_stream_sequence_payload(end_seq, payload or b"")

    def start(self) -> None:
        self.urgent.start()
        self.data.start()
        if self.extra is not None:
            self.extra.start()

    def _route_to_urgent(self, typ: int, priority: Optional[int], payload: bytes) -> bool:
        if typ in (FT_OPEN, FT_OPEN_OK, FT_ERROR):
            return True
        if typ == FT_CLOSE:
            return True
        if typ == FT_DATA:
            return priority is not None and int(priority) <= 1
        return False

    def _route_to_extra(self, typ: int, priority: Optional[int], payload: bytes) -> bool:
        if self.extra is None or typ != FT_DATA:
            return False
        p = 2 if priority is None else int(priority)
        threshold = int_env("YD_EXTRA_LARGE_FRAME_BYTES", int_env("YD_BULK_INFER_FRAME_BYTES", 96 * 1024))
        return p >= 3 and len(payload or b"") >= threshold

    def _writer_for_lane(self, lane: str) -> PackWriter:
        if lane == "extra" and self.extra is not None:
            return self.extra
        if lane == "urgent":
            return self.urgent
        return self.data

    def _tail_lane_for_stream(self, sid: int) -> str:
        lanes = self.stream_data_lanes.get(sid) or set()
        # Prefer the slowest/most delayed lane that has ever carried DATA for
        # this stream.  This prevents CLOSE/EOF from overtaking older DATA on
        # another lane.  If extra was used, it is the safe tail lane.
        if "extra" in lanes and self.extra is not None:
            return "extra"
        if "data" in lanes:
            return "data"
        if "urgent" in lanes:
            return "urgent"
        return self.stream_last_data_lane.get(sid, "urgent")

    def _locked_data_lane_for_send(self, sid: int, priority: Optional[int], payload: bytes) -> Optional[str]:
        if not payload:
            return None
        # v72 default: do not pin streams to one physical lane.  DATA frames are
        # sequenced and reassembled on the receiver, so small bootstrap chunks
        # may use urgent/data while later bulk chunks move to REST extra.
        if stream_reassembly_enabled() and bool_env("YD_DISABLE_LANE_LOCK_WITH_REASSEMBLY", True):
            return None
        locked = self.stream_data_lane_lock.get(sid)
        if locked is not None:
            self.total_lane_lock_hits += 1
            return locked
        # Do not lock the very first tiny bootstrap frame.  It may be a TLS or
        # HTTP header fragment and is intentionally latency-sensitive.  The first
        # normal/bulk DATA frame decides the stable lane for this stream.
        p = 2 if priority is None else max(0, min(4, int(priority)))
        if p <= 1:
            return None
        if self._route_to_extra(FT_DATA, priority, payload):
            lane = "extra"
        else:
            lane = "data"
        self.stream_data_lane_lock[sid] = lane
        return lane

    async def send(self, typ: int, sid: int, payload: bytes = b"", *, priority: Optional[int] = None) -> None:
        payload = payload or b""
        lane = "data"
        tail_priority = priority
        if typ == FT_DATA and payload:
            locked_lane = self._locked_data_lane_for_send(sid, priority, payload)
            if locked_lane is not None:
                lane = locked_lane
                writer = self._writer_for_lane(lane)
            elif self._route_to_urgent(typ, priority, payload):
                lane = "urgent"
                writer = self.urgent
            elif self._route_to_extra(typ, priority, payload):
                lane = "extra"
                writer = self.extra
            else:
                lane = "data"
                writer = self.data
        elif typ in (FT_EOF, FT_CLOSE) and stream_reassembly_enabled():
            # v72: control frames may travel urgent again.  They carry end_seq,
            # so the receiver reassembler will not expose EOF/CLOSE until every
            # DATA frame with a lower sequence number has arrived from any lane.
            lane = "urgent"
            writer = self.urgent
            tail_priority = 0
        elif typ == FT_EOF:
            # Legacy mode without reassembly: EOF must still follow the slowest
            # lane that carried DATA.
            lane = self._tail_lane_for_stream(sid)
            writer = self._writer_for_lane(lane)
            if sid in self.stream_last_data_lane or sid in self.stream_data_lanes:
                tail_priority = 4
        elif typ == FT_CLOSE and bool_env("YD_ORDER_CLOSE_AFTER_DATA", True) and (sid in self.stream_last_data_lane or sid in self.stream_data_lanes):
            # Legacy mode without reassembly: do not let CLOSE overtake DATA.
            lane = self._tail_lane_for_stream(sid)
            writer = self._writer_for_lane(lane)
            tail_priority = 4
        elif self._route_to_urgent(typ, priority, payload):
            lane = "urgent"
            writer = self.urgent
        elif self._route_to_extra(typ, priority, payload):
            lane = "extra"
            writer = self.extra
        else:
            lane = "data"
            writer = self.data
        await writer.send(typ, sid, payload, priority=tail_priority)
        if typ == FT_DATA and payload:
            self.stream_last_data_lane[sid] = lane
            self.stream_data_lanes.setdefault(sid, set()).add(lane)
            self.stream_last_data_priority[sid] = 2 if priority is None else max(0, min(4, int(priority)))
        elif typ in (FT_EOF, FT_CLOSE, FT_ERROR):
            self.stream_last_data_lane.pop(sid, None)
            self.stream_last_data_priority.pop(sid, None)
            self.stream_data_lanes.pop(sid, None)
            self.stream_data_lane_lock.pop(sid, None)
            self.stream_tx_seq.pop(sid, None)

    async def wait_can_accept(self, sid: int, *, priority: int = 2, incoming_bytes: int = 0) -> None:
        locked = self.stream_data_lane_lock.get(sid)
        if locked is not None:
            writer = self._writer_for_lane(locked)
        elif int(priority) <= 1:
            writer = self.urgent
        elif self.extra is not None and int(priority) >= 3 and incoming_bytes >= int_env("YD_EXTRA_LARGE_FRAME_BYTES", int_env("YD_BULK_INFER_FRAME_BYTES", 96 * 1024)):
            writer = self.extra
        else:
            writer = self.data
        await writer.wait_can_accept(sid, priority=priority, incoming_bytes=incoming_bytes)

    async def cancel_stream(self, sid: int) -> int:
        removed = await self.data.cancel_stream(sid)
        if self.extra is not None:
            removed += await self.extra.cancel_stream(sid)
        if bool_env("YD_PURGE_URGENT_LANE_ON_CLOSE", False):
            removed += await self.urgent.cancel_stream(sid)
        self.stream_last_data_lane.pop(sid, None)
        self.stream_last_data_priority.pop(sid, None)
        self.stream_data_lanes.pop(sid, None)
        self.stream_data_lane_lock.pop(sid, None)
        self.stream_tx_seq.pop(sid, None)
        return removed

    def boost(self) -> None:
        return None

    @property
    def pending_data_by_stream(self) -> Dict[int, int]:
        merged: Dict[int, int] = {}
        writers = [self.urgent, self.data] + ([self.extra] if self.extra is not None else [])
        for writer in writers:
            for sid, n in writer.pending_data_by_stream.items():
                merged[sid] = merged.get(sid, 0) + n
        return merged

    def snapshot(self) -> dict:
        lane_snaps = {"urgent": self.urgent.snapshot(), "data": self.data.snapshot()}
        if self.extra is not None:
            lane_snaps["extra"] = self.extra.snapshot()
        qbp = [sum(snap["queue_by_priority"][i] for snap in lane_snaps.values()) for i in range(5)]
        pbp: Dict[str, int] = {}
        for i in range(5):
            pbp[str(i)] = sum(int(snap["pending_data_by_priority"].get(str(i), snap["pending_data_by_priority"].get(i, 0))) for snap in lane_snaps.values())
        pending_stream_keys = set()
        writers = [self.urgent, self.data] + ([self.extra] if self.extra is not None else [])
        for writer in writers:
            pending_stream_keys.update(writer.pending_data_by_stream)
        return {
            "name": self.name,
            "lanes": lane_snaps,
            "next_seq": "/".join(str(s["next_seq"]) for s in lane_snaps.values()),
            "queue": sum(s["queue"] for s in lane_snaps.values()),
            "queue_by_priority": qbp,
            "pending_data_bytes": sum(s["pending_data_bytes"] for s in lane_snaps.values()),
            "pending_data_by_priority": pbp,
            "pending_streams": len(pending_stream_keys),
            "inferred_bulk_streams": sum(s["inferred_bulk_streams"] for s in lane_snaps.values()),
            "total_reclassified": sum(s["total_reclassified"] for s in lane_snaps.values()),
            "total_resplit": sum(s["total_resplit"] for s in lane_snaps.values()),
            "total_merged_frames": sum(s["total_merged_frames"] for s in lane_snaps.values()),
            "total_packs": sum(s["total_packs"] for s in lane_snaps.values()),
            "total_frames": sum(s["total_frames"] for s in lane_snaps.values()),
            "total_bytes": sum(s["total_bytes"] for s in lane_snaps.values()),
            "total_pack_bytes": sum(s.get("total_pack_bytes", s.get("total_bytes", 0)) for s in lane_snaps.values()),
            "total_payload_bytes": sum(s.get("total_payload_bytes", 0) for s in lane_snaps.values()),
            "total_data_payload_bytes": sum(s.get("total_data_payload_bytes", 0) for s in lane_snaps.values()),
            "total_useful_payload_bytes": sum(s.get("total_useful_payload_bytes", 0) for s in lane_snaps.values()),
            "last_error": next((s["last_error"] for s in lane_snaps.values() if s["last_error"]), ""),
            "last_put_at": max(s["last_put_at"] for s in lane_snaps.values()),
            "tracked_last_data_lanes": len(self.stream_last_data_lane),
            "tracked_stream_data_lanes": len(self.stream_data_lanes),
            "tracked_stream_data_lane_locks": len(self.stream_data_lane_lock),
            "total_lane_lock_hits": self.total_lane_lock_hits,
            "total_lane_lock_blocks": self.total_lane_lock_blocks,
            "stream_seq_enabled": stream_reassembly_enabled(),
            "tracked_stream_tx_seq": len(self.stream_tx_seq),
            "total_seq_wrapped_data": self.total_seq_wrapped_data,
            "total_seq_wrapped_controls": self.total_seq_wrapped_controls,
        }


class LaneReader:
    """Read from urgent, data and optional extra lanes; urgent wins."""

    def __init__(
        self,
        dav: WebDAVClient,
        packs_dir: str,
        *,
        idle_poll: float,
        hot_poll: float,
        hot_window: float,
        max_poll: float,
        name: str,
        data_dav: Optional[object] = None,
        extra_dav: Optional[object] = None,
    ) -> None:
        self.name = name
        self.urgent_dav = dav
        self.data_dav = data_dav or dav
        self.extra_dav = extra_dav
        self.extra_enabled = extra_dav is not None and bool_env("YD_EXTRA_LARGE_REST_LANE", True)
        self.urgent = PackReader(
            dav,
            f"{packs_dir.rstrip('/')}/urgent",
            idle_poll=idle_poll,
            hot_poll=min(hot_poll, float_env("YD_URGENT_HOT_POLL", 0.03)),
            hot_window=hot_window,
            max_poll=max_poll,
            name=f"{name}:urgent",
        )
        self.data = PackReader(
            self.data_dav,
            f"{packs_dir.rstrip('/')}/data",
            idle_poll=idle_poll,
            hot_poll=hot_poll,
            hot_window=hot_window,
            max_poll=max_poll,
            name=f"{name}:data",
        )
        self.extra: Optional[PackReader] = None
        if self.extra_enabled:
            self.extra = PackReader(
                self.extra_dav,
                f"{packs_dir.rstrip('/')}/extra",
                idle_poll=idle_poll,
                hot_poll=float_env("YD_EXTRA_HOT_POLL", hot_poll),
                hot_window=hot_window,
                max_poll=max_poll,
                name=f"{name}:extra",
            )

    def boost(self, duration: Optional[float] = None) -> None:
        self.urgent.boost(duration)
        self.data.boost(duration)
        if self.extra is not None:
            self.extra.boost(duration)

    async def _read_one(self, reader: PackReader, active: Callable[[], bool]) -> List[Frame]:
        return await reader.next_frames(active=active)

    async def next_frames(self, active: Callable[[], bool] = lambda: True) -> List[Frame]:
        while active():
            tasks: Dict[str, asyncio.Task] = {
                "urgent": asyncio.create_task(self.urgent.next_frames(active=active), name=f"lane-read:{self.name}:urgent"),
                "data": asyncio.create_task(self.data.next_frames(active=active), name=f"lane-read:{self.name}:data"),
            }
            if self.extra is not None:
                tasks["extra"] = asyncio.create_task(self.extra.next_frames(active=active), name=f"lane-read:{self.name}:extra")
            done, pending = await asyncio.wait(set(tasks.values()), return_when=asyncio.FIRST_COMPLETED)
            if tasks["urgent"] in done:
                chosen = tasks["urgent"]
            else:
                if not tasks["urgent"].done():
                    try:
                        await asyncio.wait_for(asyncio.shield(tasks["urgent"]), timeout=float_env("YD_URGENT_LANE_GRACE_MS", 2.0) / 1000.0)
                    except asyncio.TimeoutError:
                        pass
                if tasks["urgent"].done():
                    chosen = tasks["urgent"]
                elif tasks["data"] in done:
                    chosen = tasks["data"]
                else:
                    chosen = next(iter(done))
            for task in set(tasks.values()) - {chosen}:
                task.cancel()
            try:
                frames = await chosen
            except asyncio.CancelledError:
                frames = []
            except Exception:
                for task in pending:
                    task.cancel()
                raise
            if frames:
                self.boost()
                return frames
        return []

    def snapshot(self) -> dict:
        lane_snaps = {"urgent": self.urgent.snapshot(), "data": self.data.snapshot()}
        if self.extra is not None:
            lane_snaps["extra"] = self.extra.snapshot()
        return {
            "name": self.name,
            "lanes": lane_snaps,
            "next_seq": "/".join(str(s["next_seq"]) for s in lane_snaps.values()),
            "hot_left_s": max(s["hot_left_s"] for s in lane_snaps.values()),
            "total_packs": sum(s["total_packs"] for s in lane_snaps.values()),
            "total_frames": sum(s["total_frames"] for s in lane_snaps.values()),
            "total_bytes": sum(s["total_bytes"] for s in lane_snaps.values()),
            "total_pack_bytes": sum(s.get("total_pack_bytes", s.get("total_bytes", 0)) for s in lane_snaps.values()),
            "total_payload_bytes": sum(s.get("total_payload_bytes", 0) for s in lane_snaps.values()),
            "total_data_payload_bytes": sum(s.get("total_data_payload_bytes", 0) for s in lane_snaps.values()),
            "last_error": next((s["last_error"] for s in lane_snaps.values() if s["last_error"]), ""),
            "last_get_at": max(s["last_get_at"] for s in lane_snaps.values()),
            "empty_misses": sum(s["empty_misses"] for s in lane_snaps.values()),
        }


def classify_host_port(host: str, port: int) -> str:
    h = host.lower().rstrip(".")
    background_suffixes = tuple(x.strip().lower() for x in os.getenv(
        "YD_BACKGROUND_HOST_SUFFIXES",
        "imap.gmail.com,imap.mail.ru,mesu.apple.com,gdmf.apple.com,gsas.apple.com,app-site-association.cdn-apple.com",
    ).split(",") if x.strip())
    if h.endswith("courier.push.apple.com") or h in background_suffixes:
        return "background"
    if port in {993, 5223}:
        return "background"
    return "foreground"


def host_name() -> str:
    try:
        return socket.gethostname()
    except Exception:
        return "unknown"
