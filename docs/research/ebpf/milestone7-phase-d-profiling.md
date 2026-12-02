# Milestone 7 Phase D — End-to-End Performance Profiling & Bottleneck Analysis

- **Branch:** `dev/ebpf-experimental`
- **Start Commit:** `9a13ec9e9ed421fab1e76f44191c6c9ed7bc8ab7`

## 1. Stage-Isolation & `cProfile` Waterfall

Executed `benchmarks/profile_ebpf_m7_phase_d.py` (500 I/O-performing `tools/call` requests under `cProfile` in `mcp-behave-ebpf-dev`):

| Metric | `wrap --no-trace` (`none`) | `wrap --tracer ebpf` (`ebpf`) | Delta (`ebpf - none`) |
| :--- | :---: | :---: | :---: |
| Cold `initialize` (`init_ms`) | `15.38 ms` | `47.96 ms` | `+32.58 ms` |
| 500-call loop total (`total_loop_ms`) | `258.28 ms` | `274.22 ms` | `+15.94 ms` (`+6.2%`) |
| `io_p50_ms` | `0.340 ms` | `0.441 ms` | `+0.101 ms` |
| `io_p95_ms` | `1.417 ms` | `0.868 ms` | `-0.549 ms` |

### Top `cProfile` Hotspots (`wrap --tracer ebpf`)
1. `wrap.py:_close` -> `telemetry.py:close` (`380.74 ms` cumtime): one-time SQLite writer thread flush/join at shutdown.
2. `asyncio/base_events.py:_run_once` (`415.57 ms` cumtime, `3656` calls vs `3205` in `none`): event-loop scheduling overhead.
3. `protocol.py:_sync_process_line` (`88.70 ms` cumtime, `1004` calls) and `_handle_single_message_sync` (`70.34 ms` cumtime): JSON-RPC parsing, hashing, and attribution boundary dispatch.
4. `select.epoll.poll` (`78.80 ms` tottime): kernel I/O multiplexing.

## 2. 10-Repetition Paired Benchmark (`benchmarks/results/ebpf-experimental/linux_m7_phase_d_wrap_10rep.json`)

| Mode | TTFR Median | Seq P50 / P95 | Seq RPS Median | Conc P50 / P95 | Conc RPS Median | IO P50 / P95 | IO RPS Median | Proxy RSS (KiB) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `raw` | `9.55 ms` | `0.015 / 0.019 ms` | `64,908.9` | `0.109 / 0.144 ms` | `101,405.4` | `0.048 / 0.078 ms` | `19,805.5` | `10,716` |
| `wrap_none` | `244.54 ms` | `0.157 / 0.367 ms` | `5,114.2` | `1.196 / 2.886 ms` | `11,565.0` | `0.182 / 0.680 ms` | `3,714.1` | `65,006` |
| `wrap_preload` | `262.06 ms` | `0.243 / 0.407 ms` | `3,671.9` | `3.292 / 5.763 ms` | `4,663.6` | `0.399 / 1.618 ms` | `1,902.3` | `64,978` |
| `wrap_ebpf` | `251.74 ms` | `0.172 / 0.412 ms` | `4,962.2` | `1.188 / 5.496 ms` | `12,961.2` | `0.420 / 1.732 ms` | `1,882.2` | `58,020` |

## 3. Optimization Decision (NDJSON Batching Evaluated & Rejected)

- `collector.c` already drains all available ring-buffer events per `epoll_wait` wakeup via `ring_buffer__consume(rb)` and performs a single `fflush()` per non-empty batch.
- Adding an artificial `epoll_wait` timeout batching delay (e.g. 2 ms) in `collector.c` was **rejected** because:
  1. `wrap_ebpf` already achieves `4,962.2` seq RPS (within `3.0%` of `wrap_none`) and `12,961.2` concurrent RPS (**2.78×** faster than `wrap_preload`), with only `+7.20 ms` TTFR delta over `wrap_none`.
  2. The dominant bottleneck is the Python proxy (`~244 ms` Python/SQLite/MCP startup and `protocol.py` + `telemetry.py` per-call processing), not `collector.c` IPC.
  3. Delaying `fflush()` would regress kernel-to-userspace telemetry delivery latency from `36.04 µs` P50 (Phase C) to ~`2,000 µs` without meaningful proxy throughput gain.
