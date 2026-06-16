#!/usr/bin/env python3
"""Local HTTP CONNECT proxy for Yandex WebDAV Pack Proxy.

Production transport model:
- browser TCP streams are kept in memory on endpoints;
- all streams are multiplexed into ordered pack files;
- WebDAV hot path is only deterministic GET/PUT of pack files.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import random
import socket
import time
from contextlib import AsyncExitStack
from dataclasses import dataclass, field
from typing import Dict, Optional, Tuple
from urllib.parse import urlsplit

from dotenv import load_dotenv
from aiohttp import web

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


@dataclass
class ClientStream:
    sid: int
    writer: asyncio.StreamWriter
    opened: asyncio.Event
    mode: str = "unknown"
    host: str = ""
    port: int = 0
    stream_class: str = "foreground"
    opened_at: float = 0.0
    last_activity: float = 0.0
    client_bytes: int = 0
    server_bytes: int = 0
    client_frames: int = 0
    server_frames: int = 0
    state: str = "alloc"
    close_reason: str = ""
    closed: bool = False
    error: str = ""
    connect_accepted: bool = False
    out_queue: asyncio.Queue[Optional[bytes]] = field(default_factory=lambda: asyncio.Queue(maxsize=int_env("YD_LOCAL_CLIENT_WRITE_QUEUE", 256)))
    out_task: Optional[asyncio.Task] = None




def directional_rps(direction: str) -> float:
    """RPS budget for one WebDAV direction.

    Pack transport is full-duplex: local->relay PUTs must not starve
    relay->local GETs during TLS bootstrap.  By default every direction gets
    the configured per-process RPS; if YD_WEBDAV_FULL_DUPLEX_RPS=0, split the
    old budget between read/write.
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


class LocalProxy:
    def __init__(self, to_relay: PackWriter, from_relay: PackReader, *, run: str, base: str, webdav_clients: tuple[WebDAVClient, ...] = ()) -> None:
        self.to_relay = to_relay
        self.from_relay = from_relay
        self.reassembler = StreamReassembler("relay_to_local")
        self.run = run
        self.base = base
        self.next_sid = random.randint(1, 2**40)
        self.streams: Dict[int, ClientStream] = {}
        self.started_at = time.time()
        self.started_mono = time.monotonic()
        self.opened_total = 0
        self.closed_total = 0
        self.error_total = 0
        self.bytes_to_relay = 0
        self.bytes_from_relay = 0
        self.frames_to_relay = 0
        self.frames_from_relay = 0
        self.last_error = ""
        self.closed_recent: list[dict] = []
        self.status_interval = float_env("YD_STATUS_INTERVAL", 5.0)
        self.webdav_clients = webdav_clients

    def alloc(self, writer: asyncio.StreamWriter) -> ClientStream:
        self.next_sid += 1
        now = time.monotonic()
        st = ClientStream(self.next_sid, writer, asyncio.Event(), opened_at=now, last_activity=now)
        st.out_task = asyncio.create_task(self.client_writer_loop(st), name=f"client-writer:{st.sid}")
        self.streams[st.sid] = st
        self.opened_total += 1
        self.from_relay.boost()
        return st

    def touch(self, st: ClientStream) -> None:
        st.last_activity = time.monotonic()

    def snapshot(self) -> dict:
        now = time.monotonic()
        active = []
        for st in list(self.streams.values()):
            active.append({
                "sid": st.sid,
                "target": f"{st.host}:{st.port}" if st.host else "",
                "mode": st.mode,
                "class": st.stream_class,
                "state": st.state,
                "age_s": max(0.0, now - st.opened_at),
                "idle_s": max(0.0, now - st.last_activity),
                "client_bytes": st.client_bytes,
                "server_bytes": st.server_bytes,
                "client_frames": st.client_frames,
                "server_frames": st.server_frames,
                "closed": st.closed,
                "close_reason": st.close_reason,
                "error": st.error,
            })
        active.sort(key=lambda x: (x.get("state") != "bootstrap", x.get("class") == "background", -float(x.get("idle_s", 0))))
        return {
            "role": "local-proxy",
            "pid": os.getpid(),
            "host": host_name(),
            "updated_at": time.time(),
            "started_at": self.started_at,
            "uptime_s": now - self.started_mono,
            "run": self.run,
            "base": self.base,
            "transport": "pack-log",
            "summary": {
                "active": len(active),
                "opened": self.opened_total,
                "closed": self.closed_total,
                "errors": self.error_total,
                "bytes_to_relay": self.bytes_to_relay,
                "bytes_from_relay": self.bytes_from_relay,
                "frames_to_relay": self.frames_to_relay,
                "frames_from_relay": self.frames_from_relay,
                "last_error": self.last_error,
            },
            "writer": self.to_relay.snapshot(),
            "reader": self.from_relay.snapshot(),
            "reassembly": self.reassembler.snapshot(),
            "webdav": aggregate_webdav(*self.webdav_clients),
            "autotune": autotune_snapshot(),
            "active": active[:250],
            "recent_closed": list(reversed(self.closed_recent[-80:])),
        }

    async def status_loop(self) -> None:
        while True:
            try:
                payload = json.dumps(self.snapshot(), ensure_ascii=False, separators=(",", ":")).encode("utf-8")
                await self.to_relay.send(FT_STATUS, 0, payload, priority=4)
            except Exception as exc:
                logging.debug("status publish failed: %r", exc)
            await asyncio.sleep(max(1.0, self.status_interval))

    async def watchdog_loop(self) -> None:
        """Close streams that never receive relay acknowledgement/data.

        Lazy CONNECT is kept for latency, but it must not leave sockets in
        bootstrap forever when the relay does not see OPEN or cannot answer.
        """
        while True:
            timeout = max(5.0, float_env("YD_OPEN_TIMEOUT", 120.0))
            now = time.monotonic()
            for st in list(self.streams.values()):
                if st.closed:
                    continue
                if st.state == "bootstrap" and now - st.opened_at > timeout:
                    st.error = f"open timeout after {timeout:.1f}s; relay did not acknowledge stream"
                    self.last_error = st.error
                    self.error_total += 1
                    logging.warning("sid=%s %s target=%s:%s", st.sid, st.error, st.host, st.port)
                    await self.close_stream(st, notify=True, reason="open-timeout", notify_type=FT_CLOSE)
            await asyncio.sleep(max(1.0, float_env("YD_WATCHDOG_INTERVAL", 2.0)))

    async def client_writer_loop(self, st: ClientStream) -> None:
        """Write relay->browser DATA without blocking the shared incoming loop."""
        try:
            while True:
                payload = await st.out_queue.get()
                if payload is None or st.closed:
                    return
                st.writer.write(payload)
                await st.writer.drain()
        except Exception as exc:
            if not st.closed:
                logging.debug("client writer failed sid=%s: %r", st.sid, exc)
                try:
                    await self.to_relay.send(FT_CLOSE, st.sid, priority=0)
                    self.frames_to_relay += 1
                except Exception:
                    pass
                await self.close_stream(st, notify=False, reason="client-write-failed")

    async def incoming_loop(self) -> None:
        while True:
            # No active local streams means relay->local data would be stale/no-op;
            # avoid hot polling empty r2l in that state.
            while not self.streams:
                await asyncio.sleep(0.05)
            frames = await self.from_relay.next_frames(active=lambda: bool(self.streams))
            for raw_frame in frames:
                self.frames_from_relay += 1
                for frame in self.reassembler.process(raw_frame):
                    st = self.streams.get(frame.stream_id)
                    logging.debug("R->L %s sid=%s bytes=%d", FRAME_NAMES.get(frame.typ, frame.typ), frame.stream_id, len(frame.payload))
                    if st is None:
                        continue
                    self.touch(st)
                    if frame.typ == FT_OPEN_OK:
                        st.state = "open"
                        st.opened.set()
                    elif frame.typ == FT_ERROR:
                        st.error = frame.payload.decode("utf-8", "replace")
                        st.state = "error"
                        expected = st.error.startswith("expected-upstream-open-failed")
                        if not expected:
                            self.error_total += 1
                            self.last_error = st.error[:300]
                        st.opened.set()
                        if not st.closed and not st.connect_accepted:
                            try:
                                body = st.error.encode("utf-8", "replace")
                                st.writer.write(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Type: text/plain\r\n\r\n" + body)
                                await st.writer.drain()
                            except Exception:
                                pass
                        await self.close_stream(st, notify=False, reason="expected-open-failed" if expected else "relay-error")
                    elif frame.typ == FT_DATA:
                        if st.closed:
                            continue
                        try:
                            st.server_frames += 1
                            st.server_bytes += len(frame.payload)
                            self.bytes_from_relay += len(frame.payload)
                            st.state = "open"
                            st.out_queue.put_nowait(frame.payload)
                            self.from_relay.boost()
                        except asyncio.QueueFull:
                            await self.close_stream(st, notify=True, reason="client-write-queue-full", notify_type=FT_CLOSE)
                        except Exception:
                            await self.close_stream(st, notify=True, reason="client-write-failed", notify_type=FT_CLOSE)
                    elif frame.typ == FT_EOF:
                        st.opened.set()
                        await self.close_stream(st, notify=False, reason="remote-eof")
                    elif frame.typ == FT_CLOSE:
                        st.opened.set()
                        await self.close_stream(st, notify=False, reason="remote-close")

    async def close_stream(self, st: ClientStream, *, notify: bool, reason: str = "finished", notify_type: int = FT_CLOSE) -> None:
        if st.closed:
            return
        st.closed = True
        st.close_reason = reason
        st.state = "closed"
        self.closed_total += 1
        self.reassembler.prune_stream(st.sid)
        # If we are about to send EOF/CLOSE, preserve the current per-stream
        # DATA sequence until the control frame is wrapped.  Forgetting it before
        # send() makes CLOSE carry end_seq=0 and can make the peer close before
        # already-sent DATA is released by reassembly.
        forget_sequence = not notify
        try:
            removed = await self.to_relay.cancel_stream(st.sid, forget_sequence=forget_sequence)
        except TypeError:
            removed = await self.to_relay.cancel_stream(st.sid)
        if removed:
            logging.debug("sid=%s dropped %d stale outgoing frames before close", st.sid, removed)
        if notify:
            await self.to_relay.send(notify_type, st.sid, priority=0)
            self.frames_to_relay += 1
        current = asyncio.current_task()
        if st.out_task is not None and st.out_task is not current:
            try:
                st.out_queue.put_nowait(None)
            except Exception:
                pass
        try:
            st.writer.close()
            await st.writer.wait_closed()
        except Exception:
            pass
        if st.out_task is not None and st.out_task is not current and not st.out_task.done():
            st.out_task.cancel()
        self.streams.pop(st.sid, None)
        self.closed_recent.append({
            "sid": st.sid,
            "target": f"{st.host}:{st.port}" if st.host else "",
            "class": st.stream_class,
            "duration_s": max(0.0, time.monotonic() - st.opened_at),
            "client_bytes": st.client_bytes,
            "server_bytes": st.server_bytes,
            "reason": reason,
            "error": st.error,
            "closed_at": time.time(),
        })
        self.closed_recent = self.closed_recent[-100:]

    async def handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        st = self.alloc(writer)
        peer = writer.get_extra_info("peername")
        try:
            header = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=float_env("YD_CLIENT_HEADER_TIMEOUT", 30.0))
            mode, host, port, initial = parse_proxy_request(header)
        except Exception as exc:
            logging.debug("bad proxy request from %s: %r", peer, exc)
            try:
                writer.write(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                await writer.drain()
            finally:
                await self.close_stream(st, notify=False, reason="bad-request")
            return

        st.mode = mode
        st.host = host
        st.port = port
        st.stream_class = classify_host_port(host, port)
        st.state = "bootstrap"
        self.touch(st)
        logging.info("sid=%s %s %s:%s [%s] from %s", st.sid, mode, host, port, st.stream_class, peer)

        await self.to_relay.send(FT_OPEN, st.sid, json.dumps({"host": host, "port": port}).encode("utf-8"), priority=0)
        self.frames_to_relay += 1
        self.from_relay.boost()

        lazy_connect = bool_env("YD_LAZY_CONNECT_200", True)
        if mode == "CONNECT" and lazy_connect:
            writer.write(b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: yd-pack-proxy\r\n\r\n")
            await writer.drain()
            st.connect_accepted = True
        else:
            try:
                await asyncio.wait_for(st.opened.wait(), timeout=float_env("YD_OPEN_TIMEOUT", 120.0))
            except asyncio.TimeoutError:
                try:
                    writer.write(b"HTTP/1.1 504 Gateway Timeout\r\nConnection: close\r\n\r\n")
                    await writer.drain()
                finally:
                    await self.to_relay.send(FT_CLOSE, st.sid, priority=0)
                    self.frames_to_relay += 1
                    await self.close_stream(st, notify=False, reason="open-timeout")
                return
            if st.error or st.closed:
                return
            if mode == "CONNECT":
                writer.write(b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: yd-pack-proxy\r\n\r\n")
                await writer.drain()
                st.connect_accepted = True
            else:
                await self.send_client_data(st, initial)

        try:
            while not st.closed:
                data = await reader.read(int_env("YD_SOCKET_READ", 262144))
                if not data:
                    # For CONNECT, browser EOF means the TCP tunnel is gone, not
                    # a useful half-close.  Tell relay to stop upstream reads
                    # immediately; otherwise it can keep receiving TLS/server
                    # data for a stream that local has already removed.
                    await self.close_stream(st, notify=True, reason="client-closed", notify_type=FT_CLOSE if st.mode == "CONNECT" else FT_EOF)
                    return
                await self.send_client_data(st, data)
        except Exception as exc:
            logging.debug("client read failed sid=%s: %r", st.sid, exc)
            await self.close_stream(st, notify=True, reason="client-read-failed", notify_type=FT_CLOSE)
        finally:
            await self.close_stream(st, notify=False, reason="client-closed")

    def data_priority(self, st: ClientStream) -> int:
        if st.client_frames < int_env("YD_BOOTSTRAP_FRAMES", 6) and st.client_bytes < int_env("YD_BOOTSTRAP_BYTES", 16 * 1024):
            return 1
        if st.stream_class == "background":
            return 4
        return 2

    async def send_client_data(self, st: ClientStream, data: bytes) -> None:
        if not data or st.closed:
            return
        prio = self.data_priority(st)
        await self.to_relay.wait_can_accept(st.sid, priority=prio, incoming_bytes=len(data))
        await self.to_relay.send(FT_DATA, st.sid, data, priority=prio)
        st.client_frames += 1
        st.client_bytes += len(data)
        self.frames_to_relay += 1
        self.bytes_to_relay += len(data)
        self.touch(st)
        self.from_relay.boost()


def parse_host_port(authority: str, default_port: int) -> Tuple[str, int]:
    authority = authority.strip()
    if authority.startswith("["):
        end = authority.find("]")
        if end < 0:
            raise ValueError("bad IPv6 authority")
        host = authority[1:end]
        rest = authority[end + 1 :]
        return host, int(rest[1:]) if rest.startswith(":") else default_port
    if ":" in authority:
        host, port = authority.rsplit(":", 1)
        return host, int(port)
    return authority, default_port


def parse_proxy_request(header: bytes) -> Tuple[str, str, int, bytes]:
    lines = header.split(b"\r\n")
    method, target, version = lines[0].decode("latin1").split(" ", 2)
    if method.upper() == "CONNECT":
        host, port = parse_host_port(target, 443)
        return "CONNECT", host, port, b""

    parsed = urlsplit(target)
    if parsed.scheme and parsed.hostname:
        host = parsed.hostname
        port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
    else:
        host_header = None
        for line in lines[1:]:
            if line.lower().startswith(b"host:"):
                host_header = line.split(b":", 1)[1].decode("latin1").strip()
                break
        if not host_header:
            raise ValueError("missing Host header")
        host, port = parse_host_port(host_header, 80)
        path = target or "/"

    hop_by_hop = {
        b"connection", b"proxy-connection", b"proxy-authorization", b"proxy-authenticate",
        b"keep-alive", b"te", b"trailer", b"transfer-encoding", b"upgrade",
    }
    connection_tokens: set[bytes] = set()
    for line in lines[1:]:
        if b":" not in line:
            continue
        name, value = line.split(b":", 1)
        if name.strip().lower() == b"connection":
            connection_tokens.update(tok.strip().lower() for tok in value.split(b",") if tok.strip())
    filtered = []
    for line in lines[1:]:
        if not line or b":" not in line:
            continue
        name = line.split(b":", 1)[0].strip().lower()
        if name in hop_by_hop or name in connection_tokens:
            continue
        filtered.append(line)
    request = f"{method} {path} {version}\r\n".encode("latin1") + b"\r\n".join(filtered) + b"\r\n\r\n"
    return "HTTP", host, port, request



LOCAL_HTML = """<!doctype html><html><head><meta charset="utf-8"><title>YD local proxy</title>
<style>body{font-family:system-ui,Segoe UI,Arial,sans-serif;margin:24px;background:#111;color:#eee}a{color:#8cf}.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:12px}.card,.section{background:#1b1b1b;border:1px solid #333;border-radius:12px;padding:14px}.muted{color:#aaa;font-size:12px}.v{font-size:28px;font-weight:700}.ok{color:#7fdb7f}.warn{color:#ffd166}.bad{color:#ff6b6b}table{width:100%;border-collapse:collapse}td,th{border-bottom:1px solid #333;padding:6px;text-align:left;font-size:13px}th{color:#aaa}.pill{padding:2px 6px;border-radius:99px;background:#333}.bg{background:#3b2f14}</style></head>
<body><h1>YD local proxy</h1><div class="muted">Auto-refresh 2s · <a href="/api/status">raw JSON</a></div><div id="app">loading…</div>
<script>
function b(n){n=Number(n||0); if(n>1073741824)return(n/1073741824).toFixed(2)+' GiB'; if(n>1048576)return(n/1048576).toFixed(2)+' MiB'; if(n>1024)return(n/1024).toFixed(1)+' KiB'; return n+' B'}
function f(n){return Number(n||0).toFixed(2)}
function esc(s){return String(s??'').replace(/[&<>]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;'}[c]))}
function row(t){return '<tr>'+t.map(x=>'<td>'+x+'</td>').join('')+'</tr>'}
function table(h,rs){return '<table><thead><tr>'+h.map(x=>'<th>'+x+'</th>').join('')+'</tr></thead><tbody>'+(rs.length?rs.join(''):'<tr><td colspan="'+h.length+'" class="muted">empty</td></tr>')+'</tbody></table>'}
async function load(){const r=await fetch('/api/status',{cache:'no-store'}); const s=await r.json(); const q=s.summary||{}, w=s.webdav||{}; let html='<div class="cards">';
html+='<div class="card"><div class="muted">Active</div><div class="v">'+(q.active||0)+'</div><div class="muted">opened '+(q.opened||0)+' · closed '+(q.closed||0)+' · errors '+(q.errors||0)+'</div></div>';
html+='<div class="card"><div class="muted">Browser ⇄ relay</div><div class="v">'+b(q.bytes_from_relay)+'</div><div class="muted">from relay · '+b(q.bytes_to_relay)+' to relay</div></div>';
html+='<div class="card"><div class="muted">WebDAV effective RPS</div><div class="v '+((w.total_429||0)>0?'warn':'ok')+'">'+f(w.effective_rps)+'</div><div class="muted">configured '+f(w.configured_rps)+' · 429 '+(w.total_429||0)+' · req '+(w.total_requests||0)+'</div></div>';
html+='<div class="card"><div class="muted">Reassembly</div><div class="v">'+b((s.reassembly||{}).buffered_bytes)+'</div><div class="muted">streams '+((s.reassembly||{}).streams||0)+' · pending controls '+((s.reassembly||{}).pending_controls||0)+'</div></div></div>';
if(q.last_error) html+='<p class="bad"><b>Last error:</b> '+esc(q.last_error)+'</p>';
const wl=(s.writer||{}).lanes||{}; if(Object.keys(wl).length){html+='<div class="section"><h2>Writer lanes</h2>'+table(['lane','seq','queue','pending','max pack','packs','last put'],Object.keys(wl).map(k=>{const x=wl[k]||{};return row([k,x.next_seq||0,x.queue||0,b(x.pending_data_bytes),b(x.max_pack_bytes),x.total_packs||0,x.last_put_at?f(Date.now()/1000-x.last_put_at)+'s ago':'never'])}))+'</div>'}
html+='<div class="section"><h2>Active streams</h2>'+table(['sid','target','class','state','age','idle','client','server','frames'],(s.active||[]).map(x=>row([String(x.sid).slice(-8),esc(x.target),'<span class="pill '+(x.class==='background'?'bg':'')+'">'+esc(x.class)+'</span>',esc(x.state),f(x.age_s)+'s',f(x.idle_s)+'s',b(x.client_bytes),b(x.server_bytes),(x.client_frames||0)+'/'+(x.server_frames||0)])))+'</div>';
html+='<div class="section"><h2>Recent closed</h2>'+table(['sid','target','duration','reason','client','server','error'],(s.recent_closed||[]).slice(0,50).map(x=>row([String(x.sid).slice(-8),esc(x.target),f(x.duration_s)+'s',esc(x.reason),b(x.client_bytes),b(x.server_bytes),esc(x.error)])))+'</div>';
document.getElementById('app').innerHTML=html} load(); setInterval(load,2000);
</script></body></html>"""

async def start_status_ui(proxy: LocalProxy) -> web.AppRunner:
    app = web.Application()

    async def index(_request: web.Request) -> web.Response:
        return web.Response(text=LOCAL_HTML, content_type="text/html")

    async def api(_request: web.Request) -> web.Response:
        return web.json_response(proxy.snapshot())

    app.router.add_get("/", index)
    app.router.add_get("/api/status", api)
    runner = web.AppRunner(app)
    await runner.setup()
    host = os.getenv("YD_LOCAL_STATUS_HOST", os.getenv("YD_STATUS_HOST", "127.0.0.1"))
    port = int_env("YD_LOCAL_STATUS_PORT", 8897)
    site = web.TCPSite(runner, host, port)
    await site.start()
    return runner

async def amain() -> None:
    load_dotenv()
    parser = argparse.ArgumentParser(description="Local HTTP proxy endpoint for Yandex WebDAV Pack Proxy")
    parser.add_argument("--host", "--listen-host", default=os.getenv("YD_PROXY_HOST", "127.0.0.1"))
    parser.add_argument("--port", "--listen-port", type=int, default=int_env("YD_PROXY_PORT", 8899))
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args()
    setup_logging("local-proxy", verbose=args.verbose)
    logging.info("booting; loading config and opening WebDAV sessions")

    user, password = webdav_credentials()
    base = base_path()
    run = run_name()
    _root, l2r, r2l = transport_dirs(base, run)

    write_backend_requested = data_lane_backend("write")
    read_backend_requested = data_lane_backend("read")
    rest_available = bool(os.getenv("YD_REST_TOKEN") or os.getenv("YANDEX_DISK_TOKEN"))
    logging.info(
        "config listen=%s:%s run=%s base=%s url=%s rps(write/read)=%.2f/%.2f autotune=%s data_lane_requested(write/read)=%s/%s rest_token=%s",
        args.host, args.port, run, base, webdav_url(), directional_rps("write"), directional_rps("read"),
        bool_env("YD_STARTUP_AUTOTUNE", bool_env("YD_AUTOTUNE", True)), write_backend_requested, read_backend_requested,
        "yes" if rest_available else "no",
    )
    async with AsyncExitStack() as stack:
        dav_write = await stack.enter_async_context(WebDAVClient(webdav_url(), user, password, timeout=float_env("YD_WEBDAV_TIMEOUT", 180.0), rps=directional_rps("write")))
        dav_read = await stack.enter_async_context(WebDAVClient(webdav_url(), user, password, timeout=float_env("YD_WEBDAV_TIMEOUT", 180.0), rps=directional_rps("read")))
        rest_write = None
        rest_read = None
        if rest_available and write_backend_requested in {"auto", "rest", "extra-rest"}:
            rest_write = await stack.enter_async_context(RestDiskClient.from_env(timeout=float_env("YD_REST_TIMEOUT", float_env("YD_WEBDAV_TIMEOUT", 180.0)), rps=float_env("YD_REST_DATA_WRITE_RPS", directional_rps("write")), name="local-rest-write-probe"))
        if rest_available and (read_backend_requested in {"auto", "rest", "extra-rest"} or write_backend_requested in {"auto", "rest", "extra-rest"}):
            rest_read = await stack.enter_async_context(RestDiskClient.from_env(timeout=float_env("YD_REST_TIMEOUT", float_env("YD_WEBDAV_TIMEOUT", 180.0)), rps=float_env("YD_REST_DATA_READ_RPS", directional_rps("read")), name="local-rest-read"))

        data_write = dav_write
        data_read = dav_read
        extra_write = None
        extra_read = None

        logging.info("ensuring transport dirs: %s and %s", l2r, r2l)
        await dav_write.ensure_dir(l2r)
        await dav_write.ensure_dir(r2l)
        logging.info("transport dirs are ready")
        await maybe_autotune_webdav(dav_write, f"{base.rstrip('/')}/runs/{run}/_bench", role="local")
        if rest_write is not None and write_backend_requested in {"auto", "rest", "extra-rest"}:
            await maybe_autotune_rest(rest_write, f"{base.rstrip('/')}/runs/{run}/_bench", role="local")
        write_backend = choose_data_write_backend(write_backend_requested, rest_available=rest_write is not None, role="local")
        read_backend = choose_data_read_backend(read_backend_requested, rest_available=rest_read is not None, role="local")
        apply_autotune_lane_policy_v74(write_backend, read_backend, role="local")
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
            l2r,
            flush_ms=int_env("YD_FLUSH_MS", 60),
            bootstrap_flush_ms=int_env("YD_BOOTSTRAP_FLUSH_MS", 20),
            max_pack_bytes=int_env("YD_MAX_PACK_BYTES", 32 * 1024 * 1024),
            max_pack_frames=int_env("YD_MAX_PACK_FRAMES", 4096),
            bootstrap_frames=int_env("YD_BOOTSTRAP_FRAMES", 6),
            name="local_to_relay",
            **writer_kwargs,
        )
        reader_cls = LaneReader if bool_env("YD_PRIORITY_LANES", True) else PackReader
        reader_kwargs = {"data_dav": data_read, "extra_dav": extra_read} if reader_cls is LaneReader else {}
        reader = reader_cls(
            dav_read,
            r2l,
            idle_poll=float_env("YD_IDLE_POLL", 0.75),
            hot_poll=float_env("YD_HOT_POLL", 0.05),
            hot_window=float_env("YD_HOT_WINDOW", 45.0),
            max_poll=float_env("YD_MAX_POLL", 5.0),
            name="relay_to_local",
            **reader_kwargs,
        )
        writer.start()
        clients = unique_clients(dav_write, dav_read, data_write, data_read, extra_write, extra_read)
        proxy = LocalProxy(writer, reader, run=run, base=base, webdav_clients=clients)
        asyncio.create_task(proxy.incoming_loop(), name="relay-to-local")
        if bool_env("YD_LOCAL_STATUS_UI", True):
            try:
                await start_status_ui(proxy)
                logging.info("local status UI on http://%s:%s/", os.getenv("YD_LOCAL_STATUS_HOST", os.getenv("YD_STATUS_HOST", "127.0.0.1")), int_env("YD_LOCAL_STATUS_PORT", 8897))
            except OSError as exc:
                logging.warning("local status UI failed to bind: %r", exc)
        asyncio.create_task(proxy.status_loop(), name="local-status")
        asyncio.create_task(proxy.watchdog_loop(), name="local-watchdog")
        server = await asyncio.start_server(proxy.handle_client, args.host, args.port, backlog=int_env("YD_PROXY_BACKLOG", 256))
        total_rps = sum(getattr(getattr(c, "limiter", None), "configured_rps", 0.0) for c in clients)
        logging.info(
            "started on %s:%s run=%s base=%s transport=pack-log rps=%.2f lazy_connect=%s data_lane(write/read)=%s/%s extra_write=%s",
            args.host, args.port, run, base, total_rps, bool_env("YD_LAZY_CONNECT_200", True), write_backend, read_backend, "yes" if extra_write is not None else "no",
        )
        async with server:
            await server.serve_forever()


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
