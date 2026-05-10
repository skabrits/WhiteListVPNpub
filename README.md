# Yandex WebDAV Pack Proxy v72

HTTP CONNECT proxy that uses Yandex WebDAV / Yandex.Disk REST only as a packet transport. Both endpoints keep TCP state in memory; Disk carries ordered binary pack files with multiplexed frames from many TCP streams.

## v72 changes

v72 replaces the v71 lane-lock workaround with a real per-stream reassembly layer. Pack lanes may now deliver DATA out of order; the receiver buffers sequenced DATA frames and writes to the browser/upstream socket only when all earlier packets for that stream are present.

- DATA frames now carry a per-stream sequence number after PackWriter chunking, so every actual transport packet has one sequence.
- EOF/CLOSE carry `end_seq`; they can travel urgent again, but the receiver holds them until all lower DATA sequences arrive. This should address media errors such as “unsupported format” caused by out-of-order bytes or early close.
- Stream-to-lane pinning is disabled by default when reassembly is enabled, so a stream may start with tiny urgent/data chunks and later move heavy chunks to REST extra without corrupting byte order.
- REST runtime pack sizing from v71 is preserved: REST can extrapolate from measured PUT throughput and the 50s probe budget, so ~0.11--0.12 MiB/s REST can choose roughly 5 MiB instead of stopping at the 2 MiB probe.
- Relay-side downstream backlog throttle is preserved: the relay stops reading upstream when queued-to-local bytes exceed a throughput-based delivery window.
- v70 fixes are preserved: extra REST pack values are applied from autotune, stale 32 MiB `.env` values are clamped, and stats distinguish transport pack bytes from delivered DATA payload.

The model is:

```text
local/relay keep state, queues, windows, retransmit intent
WebDAV/REST only move ordered pack files
urgent lane: bootstrap/control, small and fast
data lane: ordinary WebDAV DATA, measured pack size, typically 512 KiB on slow-but-stable WebDAV
extra lane: REST bulk DATA only when REST wins autotune
EOF/CLOSE must not overtake queued DATA
purge must clean dead streams, not valid tails
```

## Run

Create `.env` from `.env.example` on both sides and use the same `YD_BASE` + `YD_RUN`. Change `YD_RUN` for every clean start.

Relay side:

```bash
python relay_worker.py
```

Local proxy side:

```bash
python local_proxy.py --host 0.0.0.0 --port 8899
```

Status UI:

```text
http://127.0.0.1:8898/
```

Raw status:

```text
http://127.0.0.1:8898/api/status
```

## Suggested starting values

```env
YD_RUN=prod-v72-001
YD_WEBDAV_RPS=8.0
YD_WEBDAV_FULL_DUPLEX_RPS=1
YD_STARTUP_AUTOTUNE=1
YD_AUTOTUNE_OVERRIDE=0
YD_AUTOTUNE_SIZES=65536,524288,2097152
YD_AUTOTUNE_ADAPTIVE_PROBES=1
YD_AUTOTUNE_MAX_PROBE_SECONDS=50
YD_AUTOTUNE_PROBE_HARD_TIMEOUT_S=60
YD_AUTOTUNE_MIN_PROBE_GROWTH=1.5
YD_AUTOTUNE_PACK_SCORE_TOLERANCE=0.85
YD_AUTOTUNE_SAFETY_CLAMP=1
YD_AUTOTUNE_CLAMP_WEBDAV_ALWAYS=1
YD_MAX_STREAMS=96
YD_MAX_PACK_BYTES=524288
YD_MAX_PACK_FRAMES=4096
YD_FLUSH_MS=60
YD_BOOTSTRAP_FLUSH_MS=20
YD_HOT_POLL=0.05
YD_WRITER_MAX_PENDING_BYTES=67108864
YD_STREAM_MAX_PENDING_BYTES=33554432
YD_BULK_STREAM_MAX_PENDING_BYTES=33554432
YD_READ_TARGET_BYTES=262144
YD_BULK_READ_TARGET_BYTES=393216
YD_BULK_COALESCE_MS=80
YD_BULK_FRAME_MAX_BYTES=524288
YD_DYNAMIC_RESPLIT=0
YD_MERGE_ADJACENT_DATA=1
YD_STREAM_REASSEMBLY=1
YD_DISABLE_LANE_LOCK_WITH_REASSEMBLY=1
YD_STREAM_REASSEMBLY_MAX_BYTES=134217728
YD_STREAM_REASSEMBLY_MAX_STREAM_BYTES=67108864
YD_DELAYED_PURGE_CLOSED_STREAMS=1
YD_ORDER_CLOSE_AFTER_DATA=1
YD_PURGE_CLOSED_STREAM_LINGER_S=75
YD_PURGE_EXTRA_STREAM_LINGER_S=90
YD_SUPPRESS_EXPECTED_DNS_ERRORS=1
YD_SUPPRESS_DNS_ERROR_RE=(^|\.)ipv6-internet\.yandex\.net$
YD_DNS_NEGATIVE_CACHE_S=300
```

## Autotune behavior

The nominal probe list can stay:

```env
YD_AUTOTUNE_SIZES=65536,524288,2097152
```

With `YD_AUTOTUNE_MAX_PROBE_SECONDS=50`, v72 should normally run the 64 KiB probe and the important 512 KiB probe. If the measured speed predicts that the 2 MiB probe would exceed the budget, v72 shrinks it or skips it when the shrunken size is not meaningfully larger than the already completed 512 KiB probe.

The pack chooser does not use a hardcoded 512 KiB floor. Instead, successful probe sizes become candidates. v72 chooses the largest measured size whose effective PUT/GET score is close to the best measured score:

```env
YD_AUTOTUNE_PACK_SCORE_TOLERANCE=0.85
# Optional manual override only, normally leave unset:
# YD_AUTOTUNE_MIN_PACK_BYTES=524288
```

This means a 15 KiB/s WebDAV link with a 50s budget should normally run 64 KiB and 512 KiB, skip/shrink the 2 MiB death-probe, and select 512 KiB only because it was actually measured and not because it was forced. If old `.env` still says `YD_MAX_PACK_BYTES=33554432`, v72 clamps WebDAV urgent/data packs to the chosen value by default:

```env
YD_AUTOTUNE_SAFETY_CLAMP=1
YD_AUTOTUNE_CLAMP_WEBDAV_ALWAYS=1
```

Disable only for experiments:

```env
YD_AUTOTUNE_CLAMP_WEBDAV_ALWAYS=0
# or
YD_AUTOTUNE_SAFETY_CLAMP=0
```

## REST / extra lane

`YD_DATA_LANE_WRITE_BACKEND=auto` benchmarks REST against WebDAV. REST is selected only if its measured PUT speed beats WebDAV by `YD_REST_PREFER_PUT_RATIO`.

Default winning-REST mode is `extra-rest`:

```text
urgent lane: WebDAV, OPEN/OPEN_OK/ERROR/bootstrap DATA
normal data lane: WebDAV, ordinary foreground DATA, default 512 KiB packs
extra lane: REST, extra-large/bulk DATA only
EOF/CLOSE: urgent with end_seq; receiver holds until the DATA tail is complete
```

Useful knobs:

```env
YD_DATA_LANE_WRITE_BACKEND=auto
YD_AUTO_REST_MODE=extra-rest
YD_REST_TOKEN=<OAuth token, or use YANDEX_DISK_TOKEN>
YD_REST_PREFER_PUT_RATIO=1.15
YD_REST_AUTOTUNE=1
YD_REST_AUTOTUNE_EXTRAPOLATE_PACK=1
YD_REST_AUTOTUNE_RUNTIME_PACK_FRACTION=0.90
# Optional cap for extrapolated REST runtime pack size.
# YD_REST_AUTOTUNE_MAX_PACK_BYTES=8388608
YD_EXTRA_LARGE_REST_LANE=1
YD_EXTRA_LARGE_FRAME_BYTES=98304
# Usually leave these unset; v72 applies them from measured REST autotune.
# Example only, not a fixed recommendation:
# YD_EXTRA_MAX_PACK_BYTES=2097152
# YD_EXTRA_BULK_FRAME_MAX_BYTES=2097152
# YD_EXTRA_BULK_READ_TARGET_BYTES=1572864
YD_AUTOTUNE_CLAMP_REST_LANES_ALWAYS=1
YD_AUTOTUNE_CLAMP_EXTRA_PACK=1
YD_AUTOTUNE_REST_PACK_CLAMP_RATIO=1.25
```

## Stream reassembly / close ordering

v72 keeps purge enabled, but moves correctness to ordered stream reassembly. DATA frames are sequenced per stream; EOF/CLOSE carry end_seq and are not exposed to the socket until all lower DATA sequences have arrived. It also treats plain HTTP client EOF as graceful request-body EOF, so queued request DATA is not scheduled for purge before its trailing FT_EOF drains. CONNECT client close is still treated as abrupt tunnel teardown.

Old bad order:

```text
DATA goes to data/extra lane
CLOSE goes urgent
peer closes stream
queued/in-flight DATA is tombstoned and purged
```

v72 order:

```text
DATA seq=0 may go urgent/data
DATA seq=1..N may go REST extra
EOF/CLOSE goes urgent with end_seq=N+1
receiver buffers out-of-order DATA and held EOF/CLOSE
socket sees seq=0, seq=1, ..., EOF/CLOSE only in order
cancel_stream schedules delayed purge only
stale heavy DATA is purged after linger if it is still stuck
```

Relevant knobs:

```env
YD_STREAM_REASSEMBLY=1
YD_DISABLE_LANE_LOCK_WITH_REASSEMBLY=1
YD_STREAM_REASSEMBLY_MAX_BYTES=134217728
YD_STREAM_REASSEMBLY_MAX_STREAM_BYTES=67108864
YD_PURGE_CLOSED_STREAM_DATA=1
YD_DELAYED_PURGE_CLOSED_STREAMS=1
YD_ORDER_CLOSE_AFTER_DATA=1
YD_PURGE_CLOSED_STREAM_MIN_BYTES=262144
YD_PURGE_CLOSED_STREAM_PRIORITY_MIN=3
YD_PURGE_CLOSED_STREAM_LINGER_S=75
YD_PURGE_EXTRA_STREAM_LINGER_S=90
YD_PURGE_URGENT_LANE_ON_CLOSE=0
YD_CANCELLED_STREAM_TTL_S=300
```

`FT_EOF`, `FT_CLOSE`, `FT_ERROR` are never removed by purge. Only DATA is purgeable, and only after the delayed purge window unless `YD_DELAYED_PURGE_CLOSED_STREAMS=0` is set.

## Relay downstream backlog throttle

v72 throttles upstream reads when the relay has already queued far more DATA than the local proxy has reported as delivered to the browser. This avoids downloading a huge media object into Yandex.Disk packs when the client side is slow or already gave up.

```env
YD_RELAY_DOWNSTREAM_BACKLOG_THROTTLE=1
YD_RELAY_DOWNSTREAM_BACKLOG_MIN_BYTES=31457280
YD_RELAY_DOWNSTREAM_BACKLOG_WINDOW_S=45
YD_RELAY_DOWNSTREAM_BACKLOG_MAX_BYTES=268435456
# Set a fixed byte limit instead of throughput-window mode:
# YD_RELAY_DOWNSTREAM_BACKLOG_LIMIT_BYTES=31457280
```

The status UI shows `Relay downstream backlog`, its current limit, and local delivery EWMA.

## What to watch in UI

- `Autotune`: WebDAV and REST PUT/GET speed, chosen pack, **applied data**, **applied extra**, skipped probes.
- `Stream reassembly`: buffered frames/bytes and held EOF/CLOSE should usually stay near zero; short spikes are normal when REST extra beats WebDAV data.
- `Writer lanes`: `pending`, `in-flight PUT`, `purged / cancels`, `max pack`, `wire pack bytes`, `DATA payload`.
- `delayed_purge_tasks`: should rise briefly after closes and then fall.
- `429`: should stay 0. If it grows, lower `YD_WEBDAV_RPS` or set `YD_WEBDAV_FULL_DUPLEX_RPS=0`.
- `pending`: DATA waiting for PUT. Some pending bytes are normal during video, but they should drain.

## Notes

- REST reads are still disabled by default. WebDAV polling is usually better because REST download requires URL indirection.
- Bulk detection is behavioral: large next frame, total bytes, recent bytes, downstream/client ratio and writer pending bytes. No hostname regex is required.
- Change `YD_RUN` for a clean run on both endpoints.
