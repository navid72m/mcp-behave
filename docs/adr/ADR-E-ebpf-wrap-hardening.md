# ADR-E: eBPF Wrap Security Hardening, Process Identity & Attribution Integrity

- **Status:** Accepted (Experimental Scope Only — Milestone 6)
- **Date:** 2026-12-02
- **Branch:** `dev/ebpf-experimental`

---

## Decisions (Implemented / Proposed / Deferred)

### 1. Collector Architecture *(Implemented)*
- **Dedicated per-session collector:** One `mcp-behave-ebpf-collector` per monitored MCP session; no shared system-wide privileged daemon.
- **Minimal collector responsibility:** Collector only loads BPF, attaches tracepoints, manages PID scope, polls ringbuf, and writes NDJSON. All MCP parsing, attribution, and policy evaluation remain in Python.
- **Private FD-based IPC:** Prefer anonymous pipes (`stdin`/`stdout`/`stderr` with `close_fds=True` on target) over public sockets/files. Dedicated collectors reduce blast radius but are not sufficient isolation on their own against same-UID attacks.

### 2. Failure Handling *(Implemented; policy configurability Deferred)*
- **Startup:** Fail closed before target execution if collector readiness (`{"ready":true}`) or target PID registration fails.
- **Runtime:** Preserve MCP forwarding under default monitoring policy; emit `blind_spot` / `os_tracing` degradation immediately; attempt bounded recovery (`RECOVERING -> ACTIVE`) when target identity `(pid, starttime)` is verified; permanently preserve `historical_coverage_degraded = True` and `observation_gaps`.
- **Deferred:** User-configurable strict runtime failure policies (`--on-tracer-loss fail-closed`) and kernel-level enforcement.

### 3. Process Tracking *(Implemented; cgroup Deferred)*
- **PID-tree + PID-namespace + thread-group-aware exit:** Retain PID-tree tracking (`target_pids`, `target_ns_pids`) with bounded maps (`max_entries = 4096`), never silently evicting live PIDs, counting failed insertions (`map_insert_fails`), and checking `signal->nr_threads <= 1` before deleting `tgid` on thread exit.
- **Recovery identity check:** Verify `(pid, starttime)` from `/proc/<pid>/stat` before reattaching; mark `recovered_scope_uncertain = True` after any observation gap.
- **Deferred:** Optional cgroup v2 (`bpf_get_current_cgroup_id()`) tracking.

### 4. Attribution *(Implemented)*
- **Monotonic observation timestamps:** Correlate in `CLOCK_MONOTONIC` using kernel `bpf_ktime_get_ns()` (`extra["monotonic_ts"]`) and `ToolCallContext.start_mono`/`end_mono`, never telemetry arrival time.
- **Ambiguity preservation:** When multiple active or completed calls overlap `obs_mono`, preserve one canonical event, record `candidate_tools`, set `evidence_tier = "correlated"`, `ambiguous = True`, and suppress definitive per-tool findings.
- **Bounded completed-call history:** Retain a capacity-bounded `deque(maxlen=max_completed_calls)` (default `256`); never evict active calls; track `evicted_completed_calls` and `history_evicted_late_events`; leave post-eviction late events at session level (`current_tool = None`) rather than misattributing to active calls.

### 5. Telemetry Transport *(Implemented; binary/batching Deferred)*
- Retain NDJSON over private pipe with batched `fflush` per `epoll_wait` wakeup. No binary transport or shared-memory IPC in this milestone.
