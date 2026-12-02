# ADR-D: Experimental eBPF Continuous Monitoring (`wrap.py`)

- **Status:** Accepted (Experimental Scope Only — Milestone 5)
- **Date:** 2026-12-02
- **Branch:** `dev/ebpf-experimental`

---

## Context

Milestone 4 demonstrated that the experimental C `libbpf` eBPF collector adds ~40–50 ms of fixed lifecycle cost in one-shot audits and `0.0%` idle CPU with `~3.4 MiB` RSS when kept persistent. Milestone 5 extends experimental eBPF observation to continuous monitoring (`mcp-behave wrap --tracer ebpf`).

---

## Maintainer-Approved Decisions (Experimental Scope)

1. **Monitoring before kernel-level enforcement:** Observe and attribute OS behavior continuously first; do not implement kernel-level blocking/enforcement in eBPF during this milestone.
2. **Startup failure — fail closed:** Never execute the target MCP server before collector readiness (`{"ready":true}`) and target PID/namespace registration are confirmed (enforced via `mcp-behave-ebpf-barrier` + FIFOs).
3. **Runtime collector failure — preserve availability with degraded coverage:** If the eBPF collector crashes or stops mid-session, continue MCP stdio forwarding under the default monitoring policy, immediately notify the operator, emit a `blind_spot` / `telemetry_drop` event, mark missing final counters as `loss_status="unknown"`, and degrade attribution/observation confidence.
4. **Bounded recovery:** Attempt bounded collector restart (`RECOVERING` → `ACTIVE`) re-registering the target PID and live descendants. Preserve `historical_coverage_degraded = True` and all recorded `observation_gaps` permanently (never retroactively restore confidence for operations during a gap).
5. **Configurable failure policy (future):** Failure handling (fail-open vs. fail-closed on runtime collector loss) will be exposed through user security policies in a future milestone.
6. **Process identity & bounded tracking:** Retain PID-tree + PID-namespace tracking (`target_pids`, `target_ns_pids`, `sched_process_fork`, `sched_process_exit`) with bounded maps (`max_entries = 4096`). Reject new entries on capacity exhaustion and increment `map_insert_fails` rather than silently evicting live PIDs.
7. **Reuse existing Python engine & C collector:** Stream normalized `BehavioralEvent`s into `AttributionEngine`, `EventBus`, and `TelemetryStore` without rewriting the Python engine or migrating to Rust.

---

## Deferred Functionality

- Optional cgroup v2 (`bpf_get_current_cgroup_id()`) isolation scope.
- User-configurable runtime collector failure policies (`--on-tracer-loss`).
- Kernel-level eBPF LSM / seccomp-notify enforcement.
- macOS Endpoint Security and Windows ETW backends.
- Shared system-wide privileged collector daemon.
