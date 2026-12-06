# Experimental eBPF Wrap Threat Model & Privilege Separation

**Branch:** `dev/ebpf-experimental` · **Date:** 2026-12-02

---

## 1. Trust Principals

1. **Untrusted Target Process (MCP Server & Descendants):** Potentially malicious; may spawn arbitrary processes, exhaust ring buffers/maps, mutate userspace pointers (TOCTOU), attempt FD/env/signal interference, or attempt to invoke privileged binaries.
2. **Trusted Python Orchestrator (`mcp-behave wrap`):** Unprivileged user process managing stdio JSON-RPC forwarding, `AttributionEngine`, `TelemetryStore`, and `EbpfWrapMonitor`.
3. **Privileged Native Collector (`mcp-behave-ebpf-collector`):** Minimal C binary requiring `CAP_BPF` + `CAP_PERFMON` + `tracefs` read access to load `mcp_behave.bpf.o` and attach tracepoints.
4. **Linux Kernel & BPF Subsystem:** Enforces BPF verifier safety, map bounds, and capability checks.
5. **OS Administrator:** Controls host capability/sudoers/file permissions.

---

## 2. Threat Matrix & Mitigations

| Threat | Mitigation in Experimental Design | Residual Limitation / Blocker |
|---|---|---|
| **Target inherits collector FDs or caps** | Python spawns `barrier` with `close_fds=True`; collector is a sibling child of Python, never an ancestor of target; target retains `Uid`/`Gid`/`CapEff=0`. | Same-UID `ptrace`/signals if Python and target share UID (depends on Yama `ptrace_scope`). |
| **Target invokes setcap collector with arbitrary `--pid`** | **Documented Blocker:** A world-executable (`0755`) binary with `setcap cap_bpf,cap_perfmon=ep` allows *any* local user (including the target) to pass `--pid <other_pid>`. | Must be installed `0750` owned by `root:<authorized-group>` or invoked via an authenticated privileged launcher; not installed persistently in this milestone. |
| **Target spawns before tracing active** | C FIFO barrier (`mcp-behave-ebpf-barrier`) blocks `execvp` until `collector` reports `{"ready":true}` on private stderr pipe. | Target runs `barrier` binary briefly (~0.4 ms) before `execvp`. |
| **PID reuse during runtime crash gap** | `(pid, starttime_ticks)` from `/proc/<pid>/stat` verified before recovery; `recovered_scope_uncertain=True` always set after a gap. | Cannot guarantee discovery of descendants spawned & exited during gap. |
| **Map / ring-buffer exhaustion** | Bounded `4096`-entry maps + `512 KiB` ringbuf; no live PID eviction; explicit `ringbuf_drops`, `map_insert_fails`, `inflight_drops` counters. | High-rate bursts drop events (explicitly reported as `known_nonzero` loss). |
| **Malformed telemetry / env tampering** | Collector outputs bounded NDJSON; Python `json.loads` catches malformed lines (`invalid_records`); collector does not execute target commands or load user-supplied BPF paths in trusted deployments. | If `--bpf-obj` is caller-controlled, must be restricted to trusted root-owned path in production. |

---

## 3. Post-Startup Capability Relinquishment

In `collector.c`, after `bpf_object__load()` and all `bpf_program__attach()` calls succeed and initial `target_pids` are registered:
- `prctl(PR_SET_DUMPABLE, 0)` prevents non-root `ptrace` / `/proc/<pid>/mem` inspection of the collector.
- Dropping `CAP_BPF` and `CAP_PERFMON` from `effective` and `permitted` sets via `SYS_capset` (when `geteuid() != 0` or after setup) ensures the collector's ring-buffer polling loop runs with zero active BPF/perf capabilities!
