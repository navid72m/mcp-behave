# Experimental eBPF Privilege Separation, Process Isolation & Threat Model

**Branch:** `dev/ebpf-experimental` · **Date:** 2026-12-02

---

## 1. Trust Boundary & Privilege Separation

```
┌─────────────────────────────────────────────────────────────────────────┐
│ UNPRIVILEGED (Normal User UID/GID, CapEff = 0)                          │
│                                                                         │
│  ┌──────────────────────┐         stdio (JSON-RPC)  ┌────────────────┐  │
│  │ Python Engine        │◀─────────────────────────▶│ Target MCP     │  │
│  │ (probe.py/report.py) │                           │ Server         │  │
│  └──────────┬───────────┘                           └────────────────┘  │
│             │ 1. fork/pause or pre-exec barrier, pass --pid             │
│             │ 2. read readiness & shutdown stats (stderr JSON)          │
│             │ 3. read NDJSON events (--out file)                        │
└─────────────┼───────────────────────────────────────────────────────────┘
              ▼
┌─────────────────────────────────────────────────────────────────────────┐
│ PRIVILEGED COLLECTOR (CAP_BPF + CAP_PERFMON only; no target exec)       │
│  ┌───────────────────────────────────────────────────────────────────┐  │
│  │ mcp-behave-ebpf-collector (C / libbpf)                            │  │
│  │  - Loads mcp_behave.bpf.o                                         │  │
│  │  - Attaches 7 tracepoints                                         │  │
│  │  - Registers target PID + PID namespace (dev, ino)                │  │
│  │  - Polls ringbuf -> writes sanitized NDJSON                       │  │
│  └───────────────────────────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────────────────────┘
```

### Minimum Capabilities Verified on Test Kernel (`7.0.14-orbstack` aarch64)
- `bpf_object__load()` succeeded under `--cap-drop=ALL --cap-add=BPF --cap-add=PERFMON` (`CapEff: 000000c000000000`), without `CAP_SYS_ADMIN`.
- Tracepoint attachment (`bpf_program__attach`) additionally requires read/open access to `/sys/kernel/tracing/events/.../id` (`tracefs`).
- **Target isolation:** Verified that a target process with `Uid: 65534`, `Gid: 65534`, `CapEff: 0000000000000000` retains its unprivileged UID/GID/capabilities throughout collection while all its syscalls are observed.

---

## 2. Process Scope: Cgroup-Based vs. Process-Tree Tracking

| Dimension | Cgroup v2 (`bpf_get_current_cgroup_id`) | Process-Tree + PID Namespace (`target_pids` + `target_ns_pids`) |
|---|---|---|
| **PID Reuse Resistance** | Immune (cgroup ID is tied to kernel cgroup object) | Bounded: `sched_process_exit` deletes `tgid` on group-leader exit; reuse is only possible if exit is missed or map overflows |
| **Fork/Thread Races** | Immune (kernel inherits cgroup atomically on `fork`/`clone`) | Mitigated via `sched_process_fork` parent TGID lookup + pre-exec readiness barrier |
| **Container / Unprivileged Feasibility** | Requires cgroup v2 delegation (`+cgroup` subtree_control) to create per-session leaf cgroups; often unavailable in Docker/CI runners | Works inside standard containers without cgroup delegation |
| **Concurrent Session Isolation** | Requires separate sub-cgroups per session | Isolated per `target_pids` tree; concurrent collectors maintain independent BPF maps |

**Selection for Experimental Milestone:** Process-tree + PID-namespace tracking (`target_pids` + `target_ns_pids` via `bpf_get_ns_current_pid_tgid`) is used because it operates inside standard Docker/OrbStack containers and supports concurrent sessions without cgroup v2 delegation.

**Where Guarantees End:**
1. If `target_pids` (4,096 entries) overflows, new child PIDs are not tracked and `MCP_STAT_MAP_INSERT_FAILS` is incremented.
2. If a process exits abnormally without `sched_process_exit` firing for the group leader (or if a sub-thread survives group-leader exit), `target_pids` cleanup can lag or miss an entry.
3. Unrelated host processes are excluded by `is_target_process()` unless PID reuse occurs after an untracked exit.

---

## 3. Collector Failure, Cleanup & Executable Integrity

- **Pre-target readiness gate:** Target execution is held (via pre-exec pipe or `--pid` registration before `tools/call`) until `collector` emits `{"ready":true,"pid":...,"programs":7}` after `bpf_object__load()`, all 7 `bpf_program__attach()` calls, and `target_pids` insertion succeed.
- **Collector failure before target:** Aborts audit immediately with explicit error; target is never executed untraced.
- **Collector failure during target:** `probe.py` detects non-zero collector exit or missing shutdown stats, marks telemetry incomplete, and **never** emits a `HIGH`-fidelity clean verdict.
- **Cleanup:** On `SIGTERM`/`SIGINT`, `collector.c` drains the ring buffer, reads per-CPU `stats` map, emits final JSON accounting, destroys all `bpf_link`s (`bpf_link__destroy`), and closes `bpf_object`.
