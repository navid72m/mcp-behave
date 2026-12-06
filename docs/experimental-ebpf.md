# Experimental Linux eBPF Backend (`--tracer ebpf`)

> **Experimental Status:** The eBPF backend is **opt-in and experimental**. An administrator-prepared Linux `x86_64` deployment (Ubuntu 24.04, kernel `6.8.0-151-generic`) completed native qualification including a 7,200.024-second endurance workload (`570,956` RPCs, `0` errors, `known_zero` measured native pipeline loss). This is not a universal production certification. The default backend (`--tracer auto`) remains libc interposition (`LD_PRELOAD` / `DYLD_INSERT_LIBRARIES`).

## 1. What eBPF Monitoring Provides & Scope Boundary

- **Scope:** Experimental eBPF is **wrap-only monitoring** (`mcp-behave wrap --tracer ebpf`) for newly spawned trusted Linux workloads. `audit --tracer ebpf`, `wrap --enforce --tracer ebpf`, arbitrary running-process attachment, foreign PID/time/user namespaces, and automatic collector recovery (`max_recoveries = 0`) are **explicitly unsupported and fail closed**.
- **Monitoring boundary (not 100% syscall coverage):** Observes only the allowlisted tracepoints `tp_btf/sched_process_fork`, `sched_process_exit`, `sched_process_exec`, `sys_enter_openat`/`sys_exit_openat`, and `sys_enter_connect`/`sys_exit_connect`. Other syscalls (e.g., `openat2`, `sendto`, `io_uring`, `clone3` without `sched_process_fork`) are outside the experimental monitoring boundary.
- **Static & stripped binaries:** Unlike `LD_PRELOAD`, eBPF observes Go, Rust, static C, and non-libc binaries without symbol interposition.
- **Two-stage authenticated barrier (`Design A`):** Uses `mcp-behave-ebpf-collector` (`libbpf` ring buffer -> NDJSON pipe) with `mcp-behave-ebpf-barrier` (`pid.fifo` → `go.fifo` → nonce `openat` → kernel enrollment control → `ack.fifo` → barrier receipt) before application execution. Note: the barrier's `openat(AT_FDCWD, "/mcpb_enroll_<nonce>", O_RDONLY | O_CLOEXEC)` performs a real VFS path lookup in `/` (expected to fail with `ENOENT` in normal deployments; if a file exists at that path, it is opened and immediately closed).

## 2. Supported Environments & Kernel Prerequisites

| Platform / Arch | Status |
| :--- | :--- |
| Linux `x86_64` | **Qualified experimental platform** (Ubuntu 24.04, kernel `6.8.0-151-generic`, administrator-prepared deployment) |
| Linux `aarch64` | Development, build, and regression validated (no two-hour native endurance) |
| macOS / Windows | **Not Supported** (use default `--tracer auto`) |

**Required Linux kernel features:**
- Kernel `>= 5.11` with ring-buffer and BTF tracepoint support. This is the feature floor.
- `CONFIG_DEBUG_INFO_BTF=y` (`/sys/kernel/btf/vmlinux` present)
- `tracefs` mounted at `/sys/kernel/tracing`

## 3. Installation & Build Prerequisites

Standard `mcp-behave` wheel/sdist installations and the npm launcher carry no mandatory eBPF dependencies or prebuilt collector binaries. To enable `--tracer ebpf` on Linux, build the experimental native artifacts from source and follow the administrator-prepared protected deployment procedure:

```bash
# Debian/Ubuntu build dependencies:
# sudo apt-get install clang gcc libbpf-dev libelf-dev zlib1g-dev make
make -C src/mcp_behave/ebpf clean all
```

## 4. Privilege & Protected Deployment Requirements (`ADR-F`)

See [protected deployment](research/ebpf/protected-deployment.md) for the qualified administrator installation, private tracefs metadata view, capability window, and cleanup checks. In the qualified deployment, the administrator installs verified collector, barrier, and BPF object artifacts; exposes only the required tracefs event IDs via a per-run read-only `tmpfs` mount namespace; grants temporary `CAP_BPF` and `CAP_PERFMON` to `mcp-behave-ebpf-collector` only for the session window; and runs the proxy, barrier, and trusted workload unprivileged (`uid=1000`), followed by capability removal (`setcap -r`). Same-UID adversarial isolation is outside scope. Explicitly requesting eBPF on an unavailable configuration fails closed.

## 5. Usage (`wrap` monitoring only)

```bash
# Continuous runtime proxy monitoring with eBPF (experimental)
mcp-behave wrap --tracer ebpf -- /path/to/mcp-server

# Return to the default backend at any time
mcp-behave wrap --tracer auto -- /path/to/mcp-server
```

> **Note:** `mcp-behave audit --tracer ebpf` and `mcp-behave wrap --enforce --tracer ebpf` exit with code `2` before target execution. Use `--tracer auto` for `audit` and `--enforce`.

## 6. Troubleshooting Common Startup Failures

- **`Requested tracer 'ebpf' is unavailable: eBPF tracing requires root or CAP_BPF / CAP_PERFMON capability`:** Use the administrator-prepared [protected deployment](research/ebpf/protected-deployment.md) with a transient collector capability window and private tracefs metadata mount. **Do not** run the MCP server or proxy as `root` merely to make eBPF initialization succeed, and do not treat arbitrary permanent `setcap` on checkout binaries as equivalent to the qualified deployment.
- **`experimental eBPF collector artifacts are not built`:** Build the native artifacts (`make -C src/mcp_behave/ebpf clean all`) and have an administrator install and verify them under `/usr/local/libexec/mcp-behave/` and `/etc/mcp-behave/ebpf/` per [protected deployment](research/ebpf/protected-deployment.md).
- **`Kernel BTF type information not found`:** Enable `CONFIG_DEBUG_INFO_BTF=y` in the Linux kernel.
- **Interpreting `session_end.telemetry_complete`:** `session_end.telemetry_complete` is a legacy placeholder emitted as `false` before final storage drain completes. Qualification confirms storage completeness via `storage-completion.json` (`complete: true`, `final_drain_finished: true`) and `os_tracing_final` (`reconciled_collector_closure`).

## 7. Coverage, Attribution, Enforcement & Disclaimers

- **eBPF is opt-in and experimental; do not deploy as a general production sandbox.**
- It observes **selected kernel operations** (`openat`, `connect`, `exec`, `fork`, `exit`); it does **not** guarantee complete syscall coverage (e.g. `io_uring`, `openat2`, `sendto` without `connect`, or remote server internals).
- **Temporal attribution** (`CLOCK_MONOTONIC` overlap with MCP tool calls) does not always prove causality; concurrent or ambiguous calls are conservatively marked `correlated`.
- **Zero findings or zero reported drops** do not prove an MCP server is safe or that coverage was 100% complete.
- **Experimental scope:** Use the stable tracer for enforcement. A reconciled `known_zero` applies to measured pipeline loss for the allowlisted operations. Unknown coverage stays unknown after a collector failure.
