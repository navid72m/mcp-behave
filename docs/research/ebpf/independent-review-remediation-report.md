# Independent Review Remediation Report (`dev/ebpf-experimental`)

- **Rejected Candidate:** `9fd2eca1052b073b67c07e230b96d114c5d2ce89` (tree `2402ab315d205b6aa58f2201818f63c7c47c1b36`)
- **Protected `main`:** `761289a3847fde9929049b3e6d556604eeaad151`

---

## 1. Verdict
**`READY FOR INDEPENDENT REMEDIATION REVIEW`** *(scoped to Linux `aarch64` with administrator-managed `CAP_BPF + CAP_PERFMON` or authorized privileged test container; native `x86_64` and the 7,200-second 2-hour soak remain external gates).*

## 2. Finding-by-Finding Remediation Summary (H1–H6, M1–M5, L1)

### H1 & H6 — Privileged Collector Artifact Selection & Privilege Reduction
- **Source:** `src/mcp_behave/ebpf/collector.c`, `src/mcp_behave/ebpf/sha256_inline.h`, `src/mcp_behave/ebpf/Makefile`
- **Before:** Caller could pass arbitrary `--bpf-obj` / `--out` paths; `O_NOFOLLOW` only checked the final component (vulnerable to parent-dir symlinks); `(void)prctl` / `(void)syscall(SYS_capset)` ignored return values; inherited FDs > 2 and env vars were not scrubbed; setuid was not rejected; programs/maps were not allowlisted.
- **Correction:** Added `close_inherited_fds()`, `clearenv()`, setuid/setgid rejection (`geteuid() != getuid()`), non-root `--bpf-obj`/`--out` override rejection, component-wise `open_trusted_no_symlinks()` (verifying root ownership and no group/world write bits on every parent directory and file), SHA-256 verification of the in-memory ELF buffer (`MCP_TRUSTED_BPF_SHA256` / `/etc/mcp-behave/ebpf/mcp_behave.bpf.sha256`) before `bpf_object__open_mem()`, `validate_bpf_object_allowlist()`, and checked `drop_privileges_post_attach()`.
- **Verification (Real Linux Kernel):** Symlinked parent dir (`rc=1`), modified artifact (`rc=1`), non-root `--bpf-obj` override (`rc=2`), non-root `--out` override (`rc=2`), and `tests/test_ebpf_release_qual.py`.

### H2 — Stable Process Identity & Authoritative PID Namespace
- **Source:** `src/mcp_behave/ebpf/collector.c`, `src/mcp_behave/ebpf/bpf/mcp_behave.bpf.c`, `src/mcp_behave/ebpf/wrap_monitor.py`
- **Before:** `collector.c` seeded `target_pids` (init-ns key) with container-local PIDs; `handle_process_exit` did not delete `target_ns_pids`; `wrap_monitor.py` did not hold a `pidfd`.
- **Correction:** `collector.c` verifies every target PID shares `/proc/self/ns/pid` (rejecting nested/foreign PID namespaces), seeds `target_pids` ONLY when `self_ns.st_ino == 0xEFFFFFFC` (`PROC_PID_INIT_INO`), and seeds `pidns_cfg` + `target_ns_pids` otherwise. `mcp_behave.bpf.c:handle_process_exit` cleans up `target_ns_pids` via `bpf_get_ns_current_pid_tgid` on final thread exit. `wrap_monitor.py` holds `os.pidfd_open(target_pid, 0)` across the session and checks `poll(pidfd, POLLIN, 0) == 0` during recovery.
- **Verification:** `tests/ebpf_m7_identity_validation.py` + `tests/test_ebpf_release_qual.py`.

### H3 — End-to-End Telemetry Reconciliation
- **Source:** `src/mcp_behave/ebpf/collector.c`, `src/mcp_behave/ebpf/wrap_monitor.py`, `src/mcp_behave/ebpf/loader.py`
- **Before:** `read_percpu_stats` returned `void` (defaulting failed reads to 0); `ring_buffer__consume` / `fflush` / `fprintf` errors were ignored; `bpf_link__destroy` ran *after* final drain/stats; Python stderr parser lacked `generation_id` & strict schema/count validation.
- **Correction:** `collector.c` detaches `bpf_link`s *before* final `ring_buffer__consume` and `read_percpu_stats` (which returns `int`), tracks `g_events_delivered` and `g_write_errors`, and emits `generation_id`, `stats_ok`, `drain_ok`. `wrap_monitor.py` and `loader.py` validate schema/types/`generation_id`/`events_delivered` and separate `known_min_loss` from `total_loss_known`.
- **Verification:** `tests/test_ebpf_remediation_suite.py::test_h3_*` (both negative schema/count cases and positive zero-loss control).

### H4 — Startup Barrier & Verified Readiness
- **Source:** `src/mcp_behave/ebpf/wrap_monitor.py`, `src/mcp_behave/probe.py`
- **Before:** Both `wrap_monitor.py` and `probe.py` fell back to `python -m mcp_behave.ebpf.barrier` when `mcp-behave-ebpf-barrier` was absent; `start_and_release` did single `os.read(rd_fd, 64)` without newline/EOF framing; `_spawn_collector` did not verify `msg.get("pid") == pids[0]`.
- **Correction:** Removed Python fallback in both `wrap_monitor.py` and `probe.py` (missing native barrier fails closed before target spawn), buffered PID FIFO reads until `\n`/EOF, and verified `msg.get("pid") == pids[0]`.
- **Verification:** `tests/test_ebpf_remediation_suite.py::test_h4_missing_native_barrier_fails_closed_without_executing_target`.

### H5 — Strict Enforcement & Collector Lifecycle Ownership
- **Source:** `src/mcp_behave/wrap.py`, `src/mcp_behave/ebpf/wrap_monitor.py`
- **Before:** `_on_ebpf_degraded` did not call `_trigger_fail_closed` under `--enforce --fail-mode fail-closed`; `_handle_runtime_crash` and `stop()` lacked a lifecycle lock.
- **Correction:** Routed `_on_ebpf_degraded` to `_trigger_fail_closed` when `enforce and fail_mode == "fail-closed"`; added `asyncio.Lock` (`_lifecycle_lock`) and `_stopping` guards across `_spawn_collector`, `_handle_runtime_crash`, and `stop()`.
- **Verification:** `tests/test_ebpf_remediation_suite.py::test_h5_stop_blocks_concurrent_recovery`.

### M1 & M2 — Attribution Uncertainty & Operation Outcomes
- **Source:** `src/mcp_behave/attribution.py`, `src/mcp_behave/ebpf/wrap_monitor.py`
- **Correction (M1):** Added sticky `_unfinished_eviction_active` in `AttributionEngine` (never cleared by `on_protocol_resync`); removed `time.monotonic()` fallback in `parse_ebpf_json_record` when `timestamp_ns` is missing/invalid; rejected `bool` as `obs_mono`.
- **Correction (M2):** Preserved `return_code`, `pending` (`-EINPROGRESS`), `failed`, `attempt`, and `write_intent` in `parse_ebpf_json_record` and `AttributionEngine`; failed `openat` with write flags remains `EVENT_FILE_OPEN` with `failed=True, write_intent=True`.
- **Verification:** `tests/test_ebpf_remediation_suite.py::test_m1_*`, `test_m2_*`.

### M3, M4, M5 & L1
- **M3 (`loader.py`):** Raised kernel floor to `>= 5.11` (`bpf_get_current_task_btf`); parsed `vfs_cap_data` `security.capability` xattr for `CAP_BPF+CAP_PERFMON`/`CAP_SYS_ADMIN` with `effective=1`.
- **M4 (`linux_tracer.c`):** Single shared `500 µs` budget per `emit()`, atomic shared `g_dropped_records`, spinlock-protected `init_sink()`, and accounting for permanent send errors. Verified **100/100** on `test_wrap_m4_sensitive_path_exposure` (`40/40` seq + `60/60` par in `24.33s`).
- **M5 (`benchmarks/soak_ebpf_m7_2h_mixed.py`):** Verified `15s` mixed soak (`qualification_passed=True`, `2,170` ok calls, `0` err, `8,629` events).
- **L1 (`wrap.py`):** Initial `os_tracing` event now emits `"backend": "ebpf"` when `use_ebpf` is True.

## 3. Requalification Test & Benchmark Summary

- **macOS full suite (`.venv/bin/pytest -q`):** **`654 passed, 1 skipped`** in `66.81s`.
- **Linux `aarch64` full suite (`mcp-behave-ebpf-dev`, `/opt/venv/bin/pytest -q`):** **`646 passed, 9 skipped, 1 warning`** in `53.92s`.
- **10-rep benchmark (`benchmarks/results/ebpf-experimental/linux_remediation_10rep.json`):**
  - `wrap_ebpf`: TTFR `269.22 ms`, Seq P50 `0.146 ms` (`5,046.0` RPS), Conc P50 `1.110 ms` / P95 `3.723 ms` (`11,893.4` RPS, **2.56×** `wrap_preload` `4,648.0`), IO P50 `0.424 ms` (`1,851.7` RPS), Proxy RSS `57,964 KiB`.
- **Remaining External Gates:** Native `x86_64` validation (`NOT TESTED` / `BLOCKED`) and full 7,200-second 2-hour soak (`NOT TESTED` in-session).
