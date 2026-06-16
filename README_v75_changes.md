# v75 changes applied

This build modifies the uploaded v74 package with the requested robustness changes.

## 1. Autotune/readback retries

`maybe_autotune_webdav()` and `maybe_autotune_rest()` now retry probe readback before declaring GET/download bad. This avoids false negative REST/WebDAV read decisions caused by short Yandex.Disk propagation delays or transient `GET` denial immediately after successful upload.

New env knobs:

```env
YD_AUTOTUNE_READBACK_RETRIES=3
YD_REST_AUTOTUNE_READBACK_RETRIES=3
YD_AUTOTUNE_READBACK_RETRY_DELAY_S=0.75
```

## 2. Restart/reconnect hardening

`PackWriter` and `PackReader` persist lane sequence counters locally under `YD_STATE_DIR`, keyed by lane name and transport directory. Restarting either endpoint no longer blindly resets pack seq to zero.

A conservative reader resync scan is also added for cases where local state is missing but already consumed packs were cleaned from Yandex.Disk.

```env
YD_PERSIST_PACK_SEQ=1
YD_STATE_DIR=.yd-pack-proxy-state
YD_READER_RESYNC_MISSING_PREFIX=1
YD_READER_RESYNC_AFTER_MISSES=20
YD_READER_RESYNC_SCAN_WINDOW=256
YD_READER_RESYNC_MAX_GAP=1048576
```

This does not resurrect TCP streams that died with a process crash; it makes the transport logs restart-tolerant so new client connections can work after either side is restarted.

## 3. Client-side GUI

`local_proxy.py` now has its own status UI:

```text
http://127.0.0.1:8897/
http://127.0.0.1:8897/api/status
```

Env:

```env
YD_LOCAL_STATUS_UI=1
YD_LOCAL_STATUS_HOST=127.0.0.1
YD_LOCAL_STATUS_PORT=8897
```

Relay UI remains on `YD_STATUS_PORT`, default `8898`.

## 4. Reassembly prune on closed connections

`StreamReassembler` now exposes `prune_stream()` and stale pending-control cleanup. `local_proxy.close_stream()` and relay close handling call it, so out-of-order DATA buffered for a dead connection is removed immediately rather than waiting for EOF/CLOSE sequencing that may never complete.

```env
YD_STREAM_REASSEMBLY_PENDING_TTL_S=300
YD_PURGE_CLOSED_STREAM_DATA=1
```

## 5. Backend/channel override without autotune

Added `YD_FORCE_DATA_BACKEND`, which overrides the data read/write backend choice regardless of autotune result.

Examples:

```env
YD_FORCE_DATA_BACKEND=webdav
# or:
YD_DATA_LANE_WRITE_BACKEND=webdav
YD_DATA_LANE_READ_BACKEND=webdav
```

Use `webdav` to enforce WebDAV-only DATA/extra behavior. Urgent/control lanes are still WebDAV as before.


## 6. Conservative bugfix patch notes

This patched build keeps latency-oriented behavior such as `YD_LAZY_CONNECT_200=1` as an explicit feature. The fixes below target clear correctness/safety bugs rather than changing transport policy.

### Fixed transport correctness bugs

- `LaneReader` now buffers completed-but-not-chosen lane reads. Previously a DATA/extra pack could be consumed, sequence-advanced, and then discarded if urgent won the grace window.
- In-flight pack PUT cancellation on stream close is now disabled by default via `YD_CANCEL_INFLIGHT_PUT_ON_CLOSE=0`, because remote HTTP/WebDAV PUT cancellation is not transactional. The old behavior remains opt-in.
- A dynamically capped extra lane no longer deadlocks when an already-sequenced DATA frame is larger than the new cap; the frame may pass as one oversized pack when `YD_ALLOW_OVERSIZE_SEQUENCED_FRAME=1`.
- Reader resync now scans progressively up to `YD_READER_RESYNC_MAX_GAP` instead of retrying the same small window forever.
- Forced REST/extra-REST backend selection now fails loudly when REST credentials/client are unavailable, instead of silently falling back to another backend.
- Autotune readback hard timeout is no longer multiplied by retry count.

### Fixed local/relay blocking and cleanup bugs

- `local_proxy` now writes relay-to-browser DATA through a per-stream writer queue, so one slow browser connection cannot block all incoming relay frames.
- `relay_worker` no longer blocks the global local-to-relay loop on one full upstream queue by default; `YD_CLOSE_STREAM_ON_QUEUE_FULL=1` closes that stream instead.
- Relay delivery/backlog accounting now resets when the local proxy process identity changes after restart.
- Early frames for unknown streams now have TTL/count limits, preventing zero-byte CLOSE/EOF spam from growing memory indefinitely.
- Closed stream sequence state is forgotten more aggressively to avoid per-stream sequence leaks.

### Fixed HTTP/config hygiene

- Plain HTTP forwarding strips proxy/hop-by-hop headers, including `Proxy-Authorization`.
- `YD_PROXY_HOST` in `.env.example` is now `127.0.0.1` instead of exposing an unauthenticated proxy on all interfaces by default.
- v75 example run name was updated to avoid confusing v74 state reuse.

### Still intentionally not changed

- Lazy CONNECT behavior is preserved and remains controlled by `YD_LAZY_CONNECT_200`.
- The package still does not implement a full remote commit/ACK protocol for perfect crash consistency. Sequence persistence and progressive resync make restarts much safer for new streams, but they cannot mathematically guarantee recovery from every crash timing around a just-finished PUT.


## 7. Normalized bugfix3 transport changes

This build adds recovery and routing changes that replace the fragile parts of the previous conservative patch:

- Writer startup now lists the remote lane directory once and advances its next seq beyond already existing `*.pack` files. This prevents overwriting unread packs after restart.
- Reader startup/stall recovery now uses WebDAV `PROPFIND` or REST `/resources` listing to jump to the first existing pack at or after the current seq, instead of probing a huge missing prefix by repeated GETs.
- Lane-level bulk inference now happens before choosing `data` vs `extra`: a stream can move to REST `extra` after cumulative bytes/recent bytes/frame count even if each socket read is smaller than `YD_EXTRA_LARGE_FRAME_BYTES`.
- Stale per-stream EOF/CLOSE controls are emitted after `YD_STREAM_REASSEMBLY_PENDING_TTL_S` instead of being silently dropped; this avoids sockets hanging forever when DATA was purged or a peer restarted.
- Local lazy CONNECT remains available, but a watchdog closes bootstrap streams that never receive relay acknowledgement by `YD_OPEN_TIMEOUT`.

Recommended new run for this version:

```env
YD_RUN=prod-v75-fixed-003
YD_READER_LIST_RESYNC=1
YD_READER_STARTUP_LIST_RESYNC=1
YD_WRITER_STARTUP_LIST_RESYNC=1
YD_READER_RESYNC_AFTER_MISSES=8
YD_STREAM_REASSEMBLY_PENDING_TTL_S=45
```
