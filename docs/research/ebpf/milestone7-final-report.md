# Milestone 7 — Operational Hardening and Experimental Release Qualification Report

- **Branch:** `dev/ebpf-experimental`
- **Milestone 6 Starting Baseline:** `85cd9f0bc6edb469c67ac5cfa29888e08ff4d66d` (tree `b6b07cebbe2bbace512eeca96c69f8744545500c`)
- **Protected `main` Baseline:** `761289a3847fde9929049b3e6d556604eeaad151`
- **Final Pre-Report Commit:** `352bef7cf9f7d7de2683ef80dc5f509be6acb54b` (tree `2f364a0f6661cb9f3df7f86a1bc22795f7f69e45`)

---

## 1. Executive Verdict

**Verdict:** **`EXPERIMENTALLY VALIDATED`** (ready for independent `aarch64` release qualification; **NOT READY** for `x86_64` or general production release until native `x86_64` validation and a 2-hour soak are completed).

## 2. Scope & Hard-Constraint Compliance

- Stayed exclusively on `dev/ebpf-experimental`; `main` (`761289a`) untouched.
- No PyPI/npm/MCP registry publishing, no release tags, no default-backend changes (`--tracer auto` remains interposition).
- No persistent host privileged services, `setcap` binaries, or `sudoers` rules installed.
- No cgroup backend, BPF LSM enforcement, Rust migration, binary telemetry transport, shared-memory IPC, shared privileged daemon, or Windows/macOS kernel backends introduced.

## 3. Environment & Toolchain Inventory

- **Host:** macOS (`arm64`), Python `3.12.7` (`.venv/bin/python3`), `pytest 9.2.0`
- **Linux Test Container (`mcp-behave-ebpf-dev`):** `Linux 7.0.14-orbstack-00380-ga7e0a2dc9535 aarch64`, `Ubuntu clang 18.1.3`, `gcc 13.3.0`, Python `3.12.3`, `mcp==1.30.0`, `pytest==9.2.0`, `/sys/kernel/btf/vmlinux` (5.1 MB), `net.unix.max_dgram_qlen = 10`, `rmem_max = 7500000`.

## 4. Phase Commit Ledger

| Phase | Scope | Commit SHA | Tree SHA |
| :--- | :--- | :--- | :--- |
| Phase A | Sensitive path exposure race + Linux dgram burst fix | `90f37b8010cc193af30625a386e511551873fab0` | `4f8b5d7e95501007c9145fff2714a6fa4b344341` |
| Phase B | `ADR-F` privileged launcher model + `collector.c` hardening | `4a7f3467b9c861a3a41c3cfb0b55fe41200749cd` | `2efd124fb40dc8e3002ff3e22450aeda08bd4314` |
| Phase C | Thread lifecycle, latency, capacity study, evicted-overlap invariant | `9a13ec9e9ed421fab1e76f44191c6c9ed7bc8ab7` | `9b6a6b726eec774849253382e0ac91cea4e71510` |
| Phase D | `cProfile` waterfall + 10-rep paired benchmark | `3cb9f8f1c9dd3a1acf99a151e73a1af3e475cfaf` | `de6b758eb0d8d362ef2c17211cc74f7b20800ea0` |
| Phase E | 30-minute integrated soak + adversarial/fault-injection | `2d50c65846d337cb01d33833483fe651c25ef532` | `9b0e66b8efc69fd4e0bd5e9193ee4e7b1abd8b17` |
| Phase F | Native `x86_64` `NOT TESTED` + experimental packaging guide | `352bef7cf9f7d7de2683ef80dc5f509be6acb54b` | `2f364a0f6661cb9f3df7f86a1bc22795f7f69e45` |

## 5. Phase A — Transient Regression Root-Cause & Resolution

- **Baseline:** `tests/test_wrap_m4.py::test_wrap_m4_sensitive_path_exposure` failed 5/100 times on Linux (37/40 sequential, 58/60 8-way parallel) with `AssertionError: assert 'correlated' == 'observed'`.
- **Root Causes:**
  1. Test race in `tests/test_wrap_m4.py`: `feed_client()` used blind `asyncio.sleep(0.1)` instead of `writer.wait_for_response(2)` / `writer.wait_for_response(3)`, overlapping `tools/call` with pending `initialize`/`tools/list` boundaries (`protocol_boundary_pending: true`).
  2. Linux `net.unix.max_dgram_qlen = 10`: Python startup `.pyc` import bursts (>10 datagrams before parent event loop drained `tracer_socket`) caused `EAGAIN` -> `! DROPPED 1` -> `buffer_backpressure` (`attribution_gap`).
- **Fixes:** Synchronized `tests/test_wrap_m4.py` on `wait_for_response(2)` and `wait_for_response(3)`; added `send_dgram_bounded()` in `src/mcp_behave/linux_tracer.c` (bounded retry up to ~1.6 ms on `EAGAIN`, preserving `! DROPPED` accounting on real stalls).
- **Verification:** **100/100 passed** (40/40 sequential + 60/60 8-way parallel in 25.22s); `tests/test_wrap_m4.py` **7 passed** on macOS and Linux.

## 6. Phase B — Privileged-Launcher Architecture (`ADR-F`)

- Documented privilege mechanisms, same-UID threat model, and fail-closed authorization gate in `docs/adr/ADR-F-privileged-launcher.md`.
- Added `prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)`, strict `strtol` `endptr`/`INT_MAX` validation on `--pid`, and `stat()`/`S_ISREG()` validation on `--bpf-obj` in `src/mcp_behave/ebpf/collector.c`.
- Verified in `mcp-behave-ebpf-dev`: `bad_pid_rc=2`, `bad_obj_rc=2`, and post-attach `/proc/<pid>/status` showed `NoNewPrivs: 1`, `CapEff: 0000000000000000`, `CapPrm: 0000000000000000`.

## 7. Phase B — Same-UID Threat Model & Limitations

- `PR_SET_DUMPABLE=0` blocks unprivileged same-UID `ptrace`, **not** same-UID `SIGKILL`/`SIGTERM` or pre-launch tampering. Full isolation requires running the MCP server under a separate unprivileged UID while `collector` holds `CAP_BPF + CAP_PERFMON` and drops privileges post-attach.

## 8. Phase C — Real-Kernel Thread & Process Identity Validation

- Executed `tests/ebpf_m7_identity_validation.py` against `mcp_behave.bpf.o` + `collector`:
  - `pthread_exit` (4 worker exits + main `openat`): **observed** (`11` events, `1` exit).
  - `rapid_churn` (100 thread create/join + `openat`): **observed** (`105` events, `1` exit).
  - `nonleader_exec` (worker `execl` + `openat`): **observed** (`19` events, `2` exits).
  - `multithreaded_fork` (worker `fork` + child/parent `openat`): **observed** (`9` events, `2` exits).
- Confirmed `sched_process_exit` (`signal->nr_threads <= 1`) prevents premature `tracked_pids` eviction while cleaning up on final exit.

## 9. Phase C — TOCTOU & `pidfd` Assessment

- Kernel tracepoints (`sched_process_fork`, `sched_process_exec`, `sched_process_exit`) update `tracked_pids` synchronously in kernel context without `/proc` polling TOCTOU; pre-`exec` `mcp-behave-ebpf-barrier` prevents pre-registration execution. `pidfd_open(2)`/`pidfd_send_signal(2)` remains a future hardening option for userspace `launcher.py` termination.

## 10. Phase C — Telemetry Delivery Latency

- Measured across 400 `file_open` events (`benchmarks/results/ebpf-experimental/m7_phase_c_delivery_latency.json`):
  - **Min:** `14.21 µs` | **P50:** `36.04 µs` | **P95:** `198.29 µs` | **P99:** `439.80 µs` | **Max:** `752.59 µs` (`0` drops).

## 11. Phase C — `AttributionEngine` Capacity Study

- Simulated 12,000 completed calls + 1,000 lookups (`benchmarks/results/ebpf-experimental/m7_phase_c_identity_capacity.json`):
  - `256`: `14.17 µs` P50 lookup, `145.5 KiB` peak
  - `1024`: `28.00 µs` P50, `423.5 KiB` peak
  - `4096`: `82.90 µs` P50, `1598.2 KiB` peak
  - `10000`: `190.40 µs` P50, `3854.4 KiB` peak

## 12. Phase C — Overlapping-Evicted-Call Invariant

- Updated `src/mcp_behave/attribution.py`: when `self._evicted_before_mono is not None` and `obs_mono <= self._evicted_before_mono`, even `total_matches == 1` is downgraded to `EVIDENCE_TIER_CORRELATED` with `evicted_overlap_risk = True` and `attribution_incomplete = True`.
- Verified by `tests/test_ebpf_m7_attribution.py` (passed on macOS and Linux).

## 13. Phase D — End-to-End Profiling Waterfall

- `benchmarks/profile_ebpf_m7_phase_d.py` (500 I/O calls):
  - `wrap --no-trace`: `init_ms = 15.38 ms`, `total_loop_ms = 258.28 ms`, `io_p50_ms = 0.340 ms`.
  - `wrap --tracer ebpf`: `init_ms = 47.96 ms`, `total_loop_ms = 274.22 ms` (`+6.2%`), `io_p50_ms = 0.441 ms`.
- Hotspots: `telemetry.py:close` shutdown flush (`380.74 ms` one-time), `asyncio._run_once`, `protocol.py:_sync_process_line`.

## 14. Phase D — 10-Repetition Paired Benchmark (`linux_m7_phase_d_wrap_10rep.json`)

- `raw`: TTFR `9.55 ms`, Seq P50 `0.015 ms` (`64,908.9` RPS), Conc RPS `101,405.4`.
- `wrap_none`: TTFR `244.54 ms`, Seq P50 `0.157 ms` (`5,114.2` RPS), Conc RPS `11,565.0`.
- `wrap_preload`: TTFR `262.06 ms`, Seq P50 `0.243 ms` (`3,671.9` RPS), Conc RPS `4,663.6`.
- `wrap_ebpf`: TTFR `251.74 ms` (`+7.20 ms` vs `wrap_none`), Seq P50 `0.172 ms` (`4,962.2` RPS), Conc RPS `12,961.2` (**2.78×** `wrap_preload`), Proxy RSS `58,020 KiB`.
- **Optimization Decision:** Artificial `epoll_wait` NDJSON batching delay in `collector.c` was evaluated and **rejected** because `ring_buffer__consume` already batches per wakeup and delaying `fflush()` would regress `36 µs` delivery latency without addressing the Python proxy bottleneck.

## 15. Phase E — 30-Minute (1,800s) Integrated Soak

- Executed `benchmarks/soak_ebpf_m7_30m.py --duration 1800 --sample-interval 60` (`benchmarks/results/ebpf-experimental/linux_m7_wrap_soak_30m.json`):
  - `ok_calls`: `73,945`, `err_calls`: `0`, `total_telemetry_events`: `27,022`, `dropped_records`: `0`, `os_tracing_final`: `"active"`.
  - `proxy_rss_kib`: `54,516` -> `48,392` (no leak); `collector_rss_kib`: `3,576` -> `1,656` (flat steady-state).
  - `proxy_fds`: flat `17`; `collector_fds`: flat `37` (zero FD leak).
  - `collector_cpu_s`: `6.54 s` over 1,800s (~`0.36%` of 1 core).
  - `win_p50_ms`: `0.427`–`2.539 ms`; `win_p95_ms`: `0.427`–`4.777 ms`.

## 16. Phase E — 2-Hour Soak Status

- **Not executed** inside this interactive session due to single-session execution time limits; exact standalone command documented in `docs/research/ebpf/milestone7-phase-e-endurance.md`.

## 17. Phase E — Adversarial Overload & Fault-Injection

- `tests/ebpf_m7_adversarial.py`:
  - 10,000 `openat()` burst + 30 `fork`/`exec` subprocesses: `ringbuf_drops=0`, `map_insert_fails=0`, `inflight_drops=0`, `invalid_records=0`.
  - Mid-session `collector` `SIGKILL`: `os_tracing` recovered (`recovered_with_historical_gap`), `attribution_gap` preserved (`collector_exited_unexpectedly_rc_-9`), `telemetry_complete=false`, subsequent `normal_io` call succeeded.

## 18. Phase F — Native `x86_64` Validation Status

- **`NOT TESTED`** (Apple Silicon `arm64`/`aarch64` environment only). Standalone `x86_64` qualification procedure documented in `docs/research/ebpf/milestone7-phase-f-x86_64-packaging.md`.

## 19. Phase F — Experimental Packaging & Installation

- Documented opt-in `--tracer ebpf` architecture, `src/mcp_behave/ebpf/Makefile` build targets (`mcp_behave.bpf.o`, `mcp-behave-ebpf-collector`, `mcp-behave-ebpf-barrier`, `asan`), and `ADR-F` `CAP_BPF + CAP_PERFMON` deployment model.

## 20. Phase G — Stable `v0.7.0` Artifact Verification

- `docs/research/ebpf/v070-false-assurance-fix.patch`: present (`3,295` bytes, SHA-256 `dc2a62451c1bd8920d2603dd0f5eac564a0e1c9f69988f51c61f6864a2d8ac27`), verified via `patch --dry-run` to apply cleanly to `main` (`761289a`).
- PyPI `mcp-behave==0.7.0` JSON metadata verified:
  - `mcp_behave-0.7.0-py3-none-any.whl`: SHA-256 `f7e99e3bbca1f732cbbafb960effea53854e41958c145685e589e63238589920`
  - `mcp_behave-0.7.0.tar.gz`: SHA-256 `ca1daa8fcaa34b1409a0853174412845a9b4eae7e0c31276a55f6b91e3d336f0`

## 21. Phase G — Full Regression Test Results

- **macOS (`.venv/bin/pytest -q`):** **`630 passed`** in `53.50s` (`0` failed, `0` skipped).
- **Linux (`mcp-behave-ebpf-dev`, `/opt/venv/bin/pytest -q` with `/workspace/src` `.pth`):** **`622 passed, 8 skipped`** in `45.03s` (`0` failed; the 8 skips are macOS-specific tests).

## 22. Remaining Blockers for Production Release Qualification

1. **Native `x86_64` Linux validation** (`NOT TESTED` in this `aarch64` environment).
2. **2-hour (7,200s) endurance soak** on target Linux hardware.
3. **Packaged `CAP_BPF + CAP_PERFMON` + UID-separated deployment testing** outside privileged test containers.
