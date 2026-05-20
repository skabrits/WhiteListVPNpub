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
