# Milestone 4 — Lifecycle Timing Waterfall & Optimization Analysis

**Environment:** Docker/OrbStack `ubuntu:24.04` (`Linux 7.0.14-orbstack`, `aarch64`)  
**Workload:** `mcp_behave.probe.run()` end-to-end MCP audit (`1` tool call: `20× open("/etc/hosts")`, `1× connect(127.0.0.1:19991)`, `1× /bin/true`), 10 repetitions per variant.

---

## 1. What `linux_e2e_mcp_20rep.json` Measured

In Milestone 3, `audit_ms` measured `asyncio.run(probe_mod.run(...))`:
- **Included:** Target subprocess creation, barrier synchronization, collector startup/attach/PID registration, MCP `initialize`/`tools/list`/`resources/list`/`prompts/list`/`tools/call`, target exit, collector shutdown/drain/cleanup, JSONL decoding, `trace.log` append, and `manifest.json` write.
- **Excluded:** `report_mod.report_json()` (`analyze()` ~1.4 ms + `build_findings()`/`compute_audit_confidence()` ~1.8 ms).

---

## 2. Lifecycle Timing Waterfall (Medians across 10 Reps, ms)

| Stage | Variant A (`b19e901`) Baseline | Variant B (`fdc7c24`) `epoll` Shutdown | Variant C (`8195219`) C FIFO Barrier | Variant D/E (`596df95`) Telemetry Opt |
|---|---|---|---|---|
| **Untraced `probe.run()`** | **17.920** | **18.331** | **18.642** | **15.510** |
| 1. `barrier_spawn_to_pid` | 25.258 | 29.128 | **0.442** | **0.360** |
| 2. `collector_start` (total) | 13.835 | 14.184 | 12.946 | 12.410 |
|   ├─ `c_open` (`bpf_object__open_file`) | 0.109 | 0.129 | 0.112 | 0.100 |
|   ├─ `c_load` (BPF verifier + CO-RE + maps) | 12.017 | 12.012 | 11.838 | 10.992 |
|   ├─ `c_attach` (7× `bpf_program__attach`) | 0.575 | 0.576 | 0.519 | 0.518 |
|   └─ `c_reg_rb` (PID/ns reg + `ring_buffer__new`) | 0.051 | 0.060 | 0.073 | 0.055 |
| 3. `mcp_exercise` (go signal + target MCP) | 21.276 | 22.464 | **14.237** | **12.963** |
| 4. `collector_stop_and_decode` (total) | 25.906 | 24.389 | 25.078 | 24.230 |
|   ├─ `py_collector_stop` (`SIGTERM` → exit) | 25.430 | 23.938 | 24.635 | 23.807 |
|   ├─ `c_drain` (`ring_buffer__consume`) | 0.000 | 0.003 | 0.003 | 0.002 |
|   ├─ `c_stats` (per-CPU `stats` sum) | 0.024 | 0.023 | 0.023 | 0.015 |
|   ├─ `c_cleanup` (7× `bpf_link__destroy` + close) | **21.823** | **21.902** | **21.695** | **21.044** |
|   └─ `py_jsonl_decode` (`_parse_raw_jsonl`) | 0.379 | 0.375 | 0.372 | 0.365 |
| 5. `trace_log_write` | 0.035 | 0.038 | 0.036 | 0.029 |
| **Total eBPF `probe.run()`** | **91.039** | **96.624** | **57.790** | **54.076** |
| *(Excluded)* `analyze()` + `report_json()` | 1.487 + 2.079 | 1.501 + 2.030 | 1.493 + 1.915 | 1.421 + 1.796 |

### High-Volume Bottleneck (20,000-`openat` Burst)
- `events_to_profile()` dropped from **238.98 ms** → **4.05 ms** (**59× speedup**) via file-path normalization and symlink-check memoization.
- Batched `fflush()` per `ring_buffer__poll()` / `epoll_wait()` reduced ring-buffer drops on a 20k burst from **51.7%** to **1.87%**.

### Critical Path & Kernel Floor
The **< 35 ms** short-audit target is bounded by two irreducible Linux kernel operations per audit invocation:
- `c_load`: **~11.0 ms** (kernel BPF verifier + CO-RE relocations)
- `c_cleanup`: **~21.0 ms** (kernel RCU grace-period synchronization across 7 `bpf_link__destroy()` calls)

Together, **~32 ms** is fixed kernel BPF lifecycle time before counting target execution (`~13 ms`). Userspace overhead was reduced from **~46 ms** (`barrier.py` + `sleep` polling + `ring_buffer__poll` race) down to **~5 ms**!
