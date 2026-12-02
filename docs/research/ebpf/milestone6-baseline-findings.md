# Milestone 6 — Independent Baseline Correctness Review (`56dab0c`)

**Reviewed Candidate:** `56dab0c46cc8565b5b27c1ef39f2e70cdf094b2a` (tree `c00564db9687274a666564cbabb9dfdc59e96210`)  
**Date:** 2026-12-02

---

## Findings

| ID | Severity | Component & Location | Impact & Reproduction | Remediation |
|---|---|---|---|---|
| **F-01** | **HIGH** | `src/mcp_behave/ebpf/wrap_monitor.py:45`, `src/mcp_behave/attribution.py:454,542` | **Clock-domain mismatch:** `parse_ebpf_json_record` sets `BehavioralEvent.timestamp = ts_ns / 1e9` (`bpf_ktime_get_ns()` = `CLOCK_MONOTONIC`, ~215k s), while `AttributionEngine` uses `time.time()` (Unix epoch, ~1.796B s). Any timestamp comparison mixes incompatible domains. | Correlate in `CLOCK_MONOTONIC` (`extra["monotonic_ts"]`, `ToolCallContext.start_mono`/`end_mono`); compute wall-clock `timestamp` via session `mono_to_wall_offset`. |
| **F-02** | **HIGH** | `src/mcp_behave/attribution.py:472,585` | **Missing completed-call history / late-event misattribution:** `on_tool_call_end` immediately pops `ToolCallContext`. Delayed telemetry from Call A arriving after Call A finishes while Call B is active is attributed to Call B as `OBSERVED`. | Add bounded `completed_calls` `deque(maxlen=256)` matched by `obs_mono` window; preserve ambiguous overlaps as `correlated` (`ambiguous=True`); keep post-eviction late events at session level (`current_tool=None`). |
| **F-03** | **HIGH** | `src/mcp_behave/ebpf/wrap_monitor.py:138,368` | **PID reuse during recovery:** `_handle_runtime_crash` reattaches to `target_pid` and `/proc` children by numeric PID only, risking attachment to an unrelated reused PID after an observation gap. | Record `(pid, starttime_ticks, uid)` at initial registration; verify exact `(pid, starttime_ticks)` before recovery; set `recovered_scope_uncertain=True` and never claim complete descendant scope after a gap. |
| **F-04** | **HIGH** | `src/mcp_behave/ebpf/bpf/mcp_behave.bpf.c:194` | **Main-thread exit blinds worker threads:** `handle_process_exit` deletes `tgid` from `target_pids` when `tid == tgid`, even if other threads in the thread group remain alive (`nr_threads > 1`). | Check `BPF_CORE_READ(task, signal, nr_threads) <= 1` via `bpf_get_current_task_btf()` before removing `tgid` from `target_pids`. |
| **F-05** | **MEDIUM** | `src/mcp_behave/ebpf/collector.c:210` | **Post-attach privilege retention & dumpability:** `collector.c` keeps initial capabilities after `bpf_object__load` + `attach` and remains dumpable. Also, a generally executable setcap collector binary could be invoked with arbitrary `--pid` by an untrusted caller. | Set `PR_SET_DUMPABLE=0`, drop effective/permitted caps after BPF attach where supported (`SYS_capset`), and document `0750` group-restricted / launcher authorization requirement. |
| **F-06** | **MEDIUM** | `benchmarks/bench_ebpf_wrap_m5.py` | **Unexplained 33.6% concurrent throughput gap (`wrap_ebpf` 17,622 vs `wrap_none` 13,193 RPS):** Likely scheduling/order/CPU contention or `TracerServer` overhead in `wrap_none`? Wait: `wrap_none` has no `TracerServer`, so 3 reps × 200 calls (~11 ms burst) is sensitive to GC/asyncio scheduling jitter. | Increase repetitions (10 reps × 500 calls) with explicit warmup, `gc.collect()`, and separate CPU/RSS/PSS measurement to explain variance honestly. |
