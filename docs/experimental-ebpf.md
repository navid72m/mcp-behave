# Experimental Linux eBPF Backend (`--tracer ebpf`)

> **Experimental Status:** The eBPF backend is **opt-in and experimental**. It has been qualified on Linux `aarch64` (kernel 7.0.14 with BTF). Native `x86_64` Linux is **NOT YET TESTED**. The default backend (`--tracer auto`) remains libc interposition (`LD_PRELOAD` / `DYLD_INSERT_LIBRARIES`).

## 1. What eBPF Monitoring Provides & Scope Boundary

- **Scope:** Experimental eBPF is **wrap-only monitoring** (`mcp-behave wrap --tracer ebpf`) for newly spawned trusted Linux workloads. `audit --tracer ebpf`, `wrap --enforce --tracer ebpf`, arbitrary running-process attachment, foreign PID/time/user namespaces, and automatic collector recovery (`max_recoveries = 0`) are **explicitly unsupported and fail closed**.
- **Monitoring boundary (not 100% syscall coverage):** Observes only the allowlisted tracepoints `tp_btf/sched_process_fork`, `sched_process_exit`, `sched_process_exec`, `sys_enter_openat`/`sys_exit_openat`, and `sys_enter_connect`/`sys_exit_connect`. Other syscalls (e.g., `openat2`, `sendto`, `io_uring`, `clone3` without `sched_process_fork`) are outside the experimental monitoring boundary.
- **Static & stripped binaries:** Unlike `LD_PRELOAD`, eBPF observes Go, Rust, static C, and non-libc binaries without symbol interposition.
- **Two-stage authenticated barrier (`Design A`):** Uses `mcp-behave-ebpf-collector` (`libbpf` ring buffer -> NDJSON pipe) with `mcp-behave-ebpf-barrier` (`pid.fifo` -> `go.fifo` -> `openat("/mcpb_enroll_<128bit_nonce>")` -> kernel `MCP_EVENT_ENROLLED` -> `ack.fifo`) so targets cannot execute before kernel enrollment is confirmed. Note: the barrier's `openat(AT_FDCWD, "/mcpb_enroll_<nonce>", O_RDONLY | O_CLOEXEC)` performs a real VFS path lookup in `/` (expected to fail with `ENOENT` in normal deployments; if a file exists at that path, it is opened and immediately closed).

## 2. Supported Environments & Kernel Prerequisites

| Platform / Arch | Status |
| :--- | :--- |
| Linux `aarch64` (kernel >= 5.8, BTF enabled) | **Experimentally Qualified** |
| Linux `x86_64` | **NOT TESTED** (standalone qualification required) |
| macOS / Windows | **Not Supported** (use default `--tracer auto`) |

**Required Linux kernel features:**
- Kernel `>= 5.8` (for `BPF_MAP_TYPE_RINGBUF`)
- `CONFIG_DEBUG_INFO_BTF=y` (`/sys/kernel/btf/vmlinux` present)
- `tracefs` mounted at `/sys/kernel/tracing`

## 3. Installation & Build Prerequisites

Standard `mcp-behave` wheel/sdist installations carry no mandatory eBPF dependencies. To enable `--tracer ebpf` on Linux, build the experimental native artifacts from source:

```bash
# Debian/Ubuntu build dependencies:
# sudo apt-get install clang gcc libbpf-dev libelf-dev zlib1g-dev make
make -C src/mcp_behave/ebpf clean all
```

## 4. Privilege & Authorization Requirements (`ADR-F`)

- Loading eBPF programs requires `CAP_BPF + CAP_PERFMON` (Linux >= 5.8) or `CAP_SYS_ADMIN`, plus read access to `/sys/kernel/tracing`.
- **Recommended administrator-managed setup:**
  - Install `mcp_behave.bpf.o` owned by `root:root`, mode `0644` (never group/world-writable).
  - Grant `cap_bpf,cap_perfmon+ep` to `mcp-behave-ebpf-collector` (and `tracefs` read access).
  - Keep the Python `mcp-behave` proxy and MCP server **unprivileged**, ideally under a separate UID from untrusted MCP servers.
- `collector` drops `PR_SET_DUMPABLE=0`, sets `PR_SET_NO_NEW_PRIVS=1`, and zeros all capabilities (`capset`) immediately after attaching tracepoints.
- Unprivileged hosts without BPF capabilities **fail closed** and never silently fall back to `LD_PRELOAD`.

## 5. Usage (`wrap` monitoring only)

```bash
# Continuous runtime proxy monitoring with eBPF (experimental)
mcp-behave wrap --tracer ebpf -- /path/to/mcp-server

# Return to the default backend at any time
mcp-behave wrap --tracer auto -- /path/to/mcp-server
```

> **Note:** `mcp-behave audit --tracer ebpf` and `mcp-behave wrap --enforce --tracer ebpf` exit with code `2` before target execution. Use `--tracer auto` for `audit` and `--enforce`.

## 6. Troubleshooting Common Startup Failures

- **`Requested tracer 'ebpf' is unavailable: eBPF tracing requires root or CAP_BPF / CAP_PERFMON capability`:** Grant `cap_bpf,cap_perfmon+ep` to `mcp-behave-ebpf-collector` or run in an authorized privileged environment.
- **`experimental eBPF collector artifacts are not built`:** Run `make -C src/mcp_behave/ebpf clean all`.
- **`Kernel BTF type information not found`:** Enable `CONFIG_DEBUG_INFO_BTF=y` in the Linux kernel.

## 7. Coverage, Attribution, Enforcement & Disclaimers

- **eBPF is opt-in and experimental; do not deploy as a general production sandbox.**
- It observes **selected kernel operations** (`openat`, `connect`, `exec`, `fork`, `exit`); it does **not** guarantee complete syscall coverage (e.g. `io_uring`, `openat2`, `sendto` without `connect`, or remote server internals).
- **Temporal attribution** (`CLOCK_MONOTONIC` overlap with MCP tool calls) does not always prove causality; concurrent or ambiguous calls are conservatively marked `correlated`.
- **Zero findings or zero reported drops** do not prove an MCP server is safe or that coverage was 100% complete.
- **Enforcement (`--enforce`)**: `mcp-behave wrap --enforce --tracer ebpf` enforces protocol-level rules and fails closed if eBPF tracing degrades under `--fail-mode fail-closed`; it is **not** kernel-level eBPF LSM blocking.
