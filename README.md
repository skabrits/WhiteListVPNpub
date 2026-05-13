# Yandex WebDAV Pack Proxy v74 integrated

HTTP CONNECT proxy that uses Yandex WebDAV only as a full-duplex packet transport. Both endpoints keep TCP state in memory; WebDAV carries ordered binary pack files with multiplexed frames from many TCP streams.

## v74 integrated changes

This is a full ready-to-run package, not a patch-only zip. It combines the v66 base with the later production fixes that were previously shipped as patches:

- v72-style per-stream ordered reassembly: DATA frames carry per-stream sequence numbers, and EOF/CLOSE carry end_seq. The receiver buffers out-of-order DATA from urgent/data/extra lanes and writes to the socket only in strict stream order.
- v73 relay upstream proxy support: relay_worker can reach actual websites through a remote HTTP/HTTPS proxy using CONNECT.
- v73 safe Yandex.Disk cleanup: pack files are deleted only after they were successfully GET-read and decoded by the receiving side.
- v74 directional extra autotune: PUT backend and GET backend are selected separately, so REST PUT can be used while REST GET is rejected/downgraded to WebDAV on the side where it is bad or zero.
- v74 mixed-backend extra pack sizing: if any selected extra operation uses WebDAV, extra pack size is capped to a moderate mixed-backend value instead of blindly using the REST PUT size.
- relay downstream backlog throttle: relay pauses upstream website reads when it has already queued much more DATA than local_proxy reports as delivered to the browser.

The model is:

```text
local/relay keep state, queues, windows, retransmit intent
WebDAV only moves big ordered pack files
one pack can contain frames from many TCP streams
bulk is inferred from flow behavior, not hostname regex
read and write directions must not starve each other during TLS bootstrap
```


## v74 hotfix2: autotune probe budget restored

The previous full integration accidentally lost the adaptive 50s probe budget and went back to the old unbounded probe loop. Hotfix2 restores it for both WebDAV and REST:

```env
YD_AUTOTUNE_MAX_PROBE_SECONDS=50
YD_WEBDAV_AUTOTUNE_MAX_PROBE_SECONDS=50
YD_REST_AUTOTUNE_MAX_PROBE_SECONDS=50
YD_AUTOTUNE_PROBE_HARD_TIMEOUT_S=60
YD_AUTOTUNE_ADAPTIVE_PROBES=1
YD_AUTOTUNE_MIN_PROBE_GROWTH=1.50
```

Meaning: the 512 KiB WebDAV probe can still finish on a slow link, but a predicted multi-minute 2 MiB probe is shrunk or skipped; if an actual PUT/GET hangs, it is cancelled at the hard timeout.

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

## What to watch in UI

- `429`: should stay 0. If it grows, lower `YD_WEBDAV_RPS` or set `YD_WEBDAV_FULL_DUPLEX_RPS=0`.
- bootstrap streams with `517 B / 0 B`: should not stay for several seconds.
- `writer q`: should not grow without bound.
- `pending`: DATA bytes waiting for WebDAV pack PUT. Tens of MB are acceptable during video.
- `total_merged_frames`: should grow under video/heavy load.
- `total_resplit`: should stay low; resplitting means only “too large for one pack”.
- `Autotune`: shows chosen pack size and measured PUT/GET speed. If it says 429 > 0, lower `YD_WEBDAV_RPS`.
- `Stream reassembly` in raw status: buffered frames/bytes should usually be near zero; short spikes are normal when REST extra beats WebDAV data.
- `downstream_backlog` in raw status: should stay around the configured delivery window, not grow to hundreds of MB or GB.

## Suggested starting values

```env
YD_RUN=prod-v74-001
YD_WEBDAV_RPS=8.0
YD_WEBDAV_FULL_DUPLEX_RPS=1
YD_STARTUP_AUTOTUNE=1
YD_AUTOTUNE_OVERRIDE=0
YD_MAX_STREAMS=96
YD_MAX_PACK_BYTES=33554432
YD_MAX_PACK_FRAMES=4096
YD_FLUSH_MS=60
YD_BOOTSTRAP_FLUSH_MS=20
YD_HOT_POLL=0.05
YD_WRITER_MAX_PENDING_BYTES=67108864
YD_STREAM_MAX_PENDING_BYTES=33554432
YD_BULK_STREAM_MAX_PENDING_BYTES=33554432
YD_READ_TARGET_BYTES=262144
YD_BULK_READ_TARGET_BYTES=4194304
YD_BULK_COALESCE_MS=80
YD_BULK_FRAME_MAX_BYTES=33554432
YD_DYNAMIC_RESPLIT=0
YD_MERGE_ADJACENT_DATA=1
YD_SUPPRESS_EXPECTED_DNS_ERRORS=1
YD_SUPPRESS_DNS_ERROR_RE=(^|\.)ipv6-internet\.yandex\.net$
YD_DNS_NEGATIVE_CACHE_S=300
```

If WebDAV PUT duration becomes visibly long, v65 can clamp WebDAV DATA packs automatically (`YD_AUTOTUNE_SAFETY_CLAMP=1`). If you enable REST DATA writes, large DATA packs can remain large via `YD_DATA_MAX_PACK_BYTES` while urgent/control WebDAV stays small.

## v59 priority lanes

`YD_PRIORITY_LANES=1` is enabled by default. Each direction now has two append logs:

- `urgent`: OPEN/OPEN_OK/ERROR/CLOSE/EOF and first bootstrap DATA frames;
- `data`: normal, bulk and status frames.

This removes the single-log head-of-line blocking case where one slow large DATA PUT
keeps new TLS bootstrap responses queued for tens of seconds.


## v62 autotune verbosity and bulk inference

`YD_STARTUP_AUTOTUNE=1` writes and reads several probe files under the current run and records measured PUT/GET throughput plus live progress in the status UI.

By default explicit `.env` values win. For full automatic size tuning either delete manual values such as `YD_MAX_PACK_BYTES`, `YD_BULK_READ_TARGET_BYTES`, `YD_BULK_INFER_*`, or set:

```env
YD_AUTOTUNE_OVERRIDE=1
```

Bulk is no longer based on host regex. It is inferred from the next payload size, total downstream bytes, recent downstream bytes, downstream/client ratio, average frame size and current pending writer backlog. A large early server payload is no longer treated as bootstrap just because it is among the first frames.


## v62 startup behaviour

The relay status UI is now opened before WebDAV directory creation and before autotune, so `http://127.0.0.1:8898/` should be available even while the process is still in the boot phase. Logs are emitted before the first WebDAV request. Startup autotune is **not** bounded by a synthetic global timeout. Instead it reports progress continuously: current phase, probe number, file size, elapsed phase time and PUT/GET speed. Use `YD_AUTOTUNE_VERBOSE=1` and `YD_AUTOTUNE_PROGRESS_INTERVAL=2.0` to tune how often it logs while a WebDAV operation is still in flight.

## v65 REST DATA lane and slow-PUT safety

If WebDAV PUT is much slower than expected, enable the REST backend only for the DATA lane. This keeps the low-latency urgent lane on WebDAV while large bulk/video packs are uploaded through Yandex.Disk REST:

```env
YD_DATA_LANE_WRITE_BACKEND=auto
YD_REST_TOKEN=<OAuth token, or use YANDEX_DISK_TOKEN>
YD_REST_DATA_WRITE_RPS=4.0
```

`auto` means: use REST for data writes when a token exists, otherwise use WebDAV. The read side stays WebDAV by default:

```env
YD_DATA_LANE_READ_BACKEND=webdav
```

You can force REST reads too, but that is usually not the first choice because every REST download performs `resources/download` first and then downloads from the returned href. Use it only if WebDAV GET is also slow or unstable:

```env
YD_DATA_LANE_READ_BACKEND=rest
YD_REST_DATA_READ_RPS=4.0
```

Path mapping is derived from `YD_BASE`: `YD_BASE=/test` maps to REST root `disk:/test`. Override with `YD_REST_ROOT` if your REST namespace differs.


## v65 pending-data / closed-stream purge fix

The status pattern below means the data writer is blocked, not that 429 is hidden:

```text
data lane pending grows to several MiB
last_put_at is old
429 = 0
local reader next_seq stays at the previous data pack
```

v65 addresses this in four ways:

1. DATA candidates are never removed from the queue unless at least a fitting piece is actually emitted into the current pack.
2. Merge uses the remaining capacity of the current pack, not the whole pack capacity.
3. If WebDAV PUT is measured as very slow and the config still asks for huge WebDAV DATA packs, autotune safety-clamps the WebDAV data pack size. REST DATA writes are exempt and use `YD_DATA_MAX_PACK_BYTES` instead.
4. When a stream closes, the writer purges queued DATA for that stream and marks the stream as cancelled for `YD_CANCELLED_STREAM_TTL_S`. If stale DATA is already inside an in-flight slow PUT, that PUT is cancelled, live frames are requeued, stale DATA is subtracted from pending counters, and the same pack sequence is reused for the next real pack.

Useful knobs:

```env
YD_AUTOTUNE_SAFETY_CLAMP=1
YD_AUTOTUNE_SLOW_PUT_MIB_S=0.25
YD_AUTOTUNE_CLAMP_RATIO=2.0
YD_PACK_PUT_PROGRESS_INTERVAL=15
YD_PACK_PUT_SLOW_LOG_S=30
YD_CANCELLED_STREAM_TTL_S=300
# for REST data lane only:
YD_DATA_MAX_PACK_BYTES=33554432
YD_DATA_BULK_FRAME_MAX_BYTES=33554432
YD_DATA_BULK_READ_TARGET_BYTES=4194304
```


## v66 REST autotune and 3-lane mode

`YD_DATA_LANE_WRITE_BACKEND=auto` no longer means “use REST if a token exists”. Both WebDAV and REST are probed at startup when a REST token is present. REST is selected only if its measured PUT speed is at least `YD_REST_PREFER_PUT_RATIO` times WebDAV PUT speed.

Default winning-REST mode is `extra-rest`:

```text
urgent lane: WebDAV, OPEN/OPEN_OK/CLOSE/ERROR/EOF/bootstrap DATA
data lane: WebDAV, ordinary foreground DATA
extra lane: REST, extra-large/bulk DATA only
```

Useful knobs:

```env
YD_DATA_LANE_WRITE_BACKEND=auto
YD_AUTO_REST_MODE=extra-rest
YD_REST_PREFER_PUT_RATIO=1.15
YD_REST_AUTOTUNE=1
YD_EXTRA_LARGE_REST_LANE=1
YD_EXTRA_LARGE_FRAME_BYTES=98304
```

To force old behaviour, use `YD_DATA_LANE_WRITE_BACKEND=webdav`. To force all DATA through REST, use `YD_DATA_LANE_WRITE_BACKEND=rest`.

## v66 conservative closed-stream purge

v65 could purge too aggressively and kill normal Google requests. v66 does not purge urgent/bootstrap lane by default and does not remove EOF/CLOSE/ERROR. It purges only heavy/bulk DATA, controlled by:

```env
YD_PURGE_CLOSED_STREAM_DATA=1
YD_PURGE_CLOSED_STREAM_MIN_BYTES=262144
YD_PURGE_CLOSED_STREAM_PRIORITY_MIN=3
YD_PURGE_URGENT_LANE_ON_CLOSE=0
```



## v72/v74 ordered reassembly and relay backlog throttle

```env
YD_STREAM_REASSEMBLY=1
YD_STREAM_REASSEMBLY_MAX_BYTES=134217728
YD_STREAM_REASSEMBLY_MAX_STREAM_BYTES=67108864

YD_RELAY_DOWNSTREAM_BACKLOG_THROTTLE=1
YD_RELAY_DOWNSTREAM_BACKLOG_MIN_BYTES=31457280
YD_RELAY_DOWNSTREAM_BACKLOG_WINDOW_S=45
YD_RELAY_DOWNSTREAM_BACKLOG_MAX_BYTES=268435456
# Optional fixed cap:
# YD_RELAY_DOWNSTREAM_BACKLOG_LIMIT_BYTES=31457280
```

## v73 remote upstream proxy

Relay can now connect to actual websites through a remote HTTP/HTTPS proxy:

```env
YD_RELAY_UPSTREAM_PROXY=http://user:pass@proxy.example.com:3128
# or TLS-to-proxy:
# YD_RELAY_UPSTREAM_PROXY=https://user:pass@proxy.example.com:443
```

The resulting path is:

```text
browser/client <-> local_proxy <-> Yandex.Disk packs <-> relay_worker <-> remote HTTP proxy <-> actual website
```

The relay uses HTTP `CONNECT host:port` for every upstream tunnel, which is correct for browser CONNECT traffic and HTTPS websites.

## v73 safe Yandex.Disk cleanup

Consumed transport packs are deleted after successful read+decode:

```env
YD_CLEANUP_PACK_AFTER_READ=1
YD_CLEANUP_PACK_AFTER_READ_DELAY_S=0.2
YD_CLEANUP_PACK_DELETE_RETRIES=3
```

This does not delete queued/unread packs, so it should not break active streams. It only removes pack files that the receiver has already decoded. Use a fresh `YD_RUN=prod-v74-001` on both sides for a clean run.


## v74 directional extra lane autotune

v74 chooses PUT and GET backends independently:

```text
extra write backend: selected from WebDAV PUT vs REST PUT
extra read backend:  selected from WebDAV GET vs REST GET
```

This fixes the case where local_proxy has good REST PUT but bad/zero REST GET:
local can still write extra via REST, but read relay->local extra packs through
WebDAV. Relay also watches local status and caps relay->local extra pack size if
local reports that it is not reading extra through REST.

Useful knobs:

```env
YD_DATA_LANE_READ_AUTOTUNE=1
YD_REST_PREFER_GET_RATIO=1.15
YD_AUTO_REST_READ_MODE=extra-rest
YD_EXTRA_CAP_WHEN_ANY_WEBDAV=1
YD_EXTRA_MIXED_WEBDAV_MAX_PACK_BYTES=2097152
YD_PEER_WEBDAV_EXTRA_MAX_PACK_BYTES=2097152
```

If both PUT and GET are REST, REST extra packs may stay large (for example ~5
MiB from measured throughput and the 50s budget). If any selected operation is
WebDAV, v74 caps extra packs to a moderate mixed-backend size by default.
