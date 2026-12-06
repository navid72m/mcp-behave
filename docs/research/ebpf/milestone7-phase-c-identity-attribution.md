# Milestone 7 Phase C — Process Identity, Thread Lifecycle & Attribution Capacity Study

- **Branch:** `dev/ebpf-experimental`
- **Start Commit:** `4a7f3467b9c861a3a41c3cfb0b55fe41200749cd`

## 1. Real-Kernel Thread & Process Lifecycle Validation

Executed `tests/ebpf_m7_identity_validation.py` against `mcp_behave.bpf.o` + `mcp-behave-ebpf-collector` on `Linux 7.0.14-orbstack-00380-ga7e0a2dc9535 aarch64`:

| Lifecycle Case | Mechanism Tested | Exit Code | Total Events | Exit Events | Marker Observed |
| :--- | :--- | :---: | :---: | :---: | :---: |
| `pthread_exit` | 4 worker threads call `pthread_exit`, then main thread opens `after_pthread_exit.txt` | `0` | `11` | `1` | **True** |
| `rapid_churn` | 100 sequential thread create/join cycles, then main thread opens `after_rapid_churn.txt` | `0` | `105` | `1` | **True** |
| `nonleader_exec` | Worker thread calls `execl("/bin/sh", ...)` to touch `after_nonleader_exec.txt` | `0` | `19` | `2` | **True** |
| `multithreaded_fork` | Worker thread calls `fork()`, child touches `fork_child_marker.txt`, parent touches `fork_parent_after.txt` | `0` | `9` | `2` | **True** |

**Key Kernel Behavior Confirmed:**
- `sched_process_exit` cleans up `tracked_pids[tgid]` only when `signal->nr_threads <= 1`, so `pthread_exit` and 100-thread churn do not evict the parent `tgid`, while final process exit cleans up the map without leaking entries.
- Non-leader `execve()` retains `tgid` tracking across `exec`, and multithreaded `fork()` propagates `tracked_pids` to the child `tgid`.

### TOCTOU & `pidfd` Assessment
- Inside the kernel, `sched_process_fork`, `sched_process_exec`, and `sched_process_exit` update `tracked_pids` atomically in tracepoint context (no `/proc/<pid>` userspace polling TOCTOU).
- Across the userspace boundary (`wrap` launching the target and registering `--pid`), `mcp-behave-ebpf-barrier` holds the child pre-`exec` until `collector` confirms `{"ready":true}` and `bpf_map_update_elem` completes, preventing pre-registration execution.
- `pidfd_open(2)` / `pidfd_send_signal(2)` remains a low-risk future hardening option for userspace `launcher.py` process termination to eliminate PID-reuse signal races if a target exits concurrently with `SIGKILL`.

## 2. Telemetry Delivery Latency (Kernel `bpf_ktime_get_ns` -> Python `time.monotonic_ns`)

Measured across 400 `file_open` events (`benchmarks/results/ebpf-experimental/m7_phase_c_delivery_latency.json`):
- **Samples:** `400` (`0` dropped)
- **Min:** `14.21 µs`
- **P50:** `36.04 µs`
- **P95:** `198.29 µs`
- **P99:** `439.80 µs`
- **Max:** `752.59 µs`

## 3. `AttributionEngine` Completed-Call Capacity Study

Simulated 12,000 completed calls + 1,000 `attribute_os_event` lookups across `max_completed_calls` capacities (`benchmarks/results/ebpf-experimental/m7_phase_c_identity_capacity.json`):

| `max_completed_calls` | Retained | Evicted | 12k Call Time (ms) | Lookup P50 (µs) | Lookup P95 (µs) | Lookup P99 (µs) | Peak Memory (KiB) |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `256` | `256` | `11,744` | `149.79` | `14.17` | `17.83` | `20.29` | `145.5` |
| `1024` | `1024` | `10,976` | `129.51` | `28.00` | `34.50` | `46.50` | `423.5` |
| `4096` | `4096` | `7,904` | `123.96` | `82.90` | `98.21` | `109.29` | `1598.2` |
| `10000` | `10000` | `2,000` | `118.33` | `190.40` | `217.59` | `242.59` | `3854.4` |

**Recommendation:** Keep default `max_completed_calls = 256` (145.5 KiB, 14.17 µs P50 lookup) for normal MCP sessions, and allow `1024`–`4096` for high-throughput sessions where late monotonic OS events may arrive >256 calls behind.

## 4. Overlapping-Evicted-Call Invariant

Fixed `AttributionEngine.attribute_os_event()` in `src/mcp_behave/attribution.py`:
- When `self._evicted_before_mono is not None` and `obs_mono <= self._evicted_before_mono`, even if `total_matches == 1` (e.g. a long-running active or retained call overlaps `obs_mono`), `evicted_overlap_risk` is set to `True`, downgrading the event to `EVIDENCE_TIER_CORRELATED` with `attribution_incomplete = True` and `evicted_overlap_risk = True`.
- Verified by `tests/test_ebpf_m7_attribution.py::test_overlapping_evicted_call_downgrades_to_correlated` (passed on both macOS and Linux).
