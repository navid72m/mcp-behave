# Experimental Linux eBPF Backend (`--tracer ebpf`)

> **Experimental Status:** The eBPF backend is **opt-in and experimental**. It has been qualified on Linux `aarch64` (kernel 7.0.14 with BTF). Native `x86_64` Linux is **NOT YET TESTED**. The default backend (`--tracer auto`) remains libc interposition (`LD_PRELOAD` / `DYLD_INSERT_LIBRARIES`).

## 1. What eBPF Monitoring Provides & How It Differs from `LD_PRELOAD`

- **Kernel-level tracepoints:** Observes `sched_process_fork`, `sched_process_exit`, `sched_process_exec`, `sys_enter_openat`/`sys_exit_openat`, and `sys_enter_connect`/`sys_exit_connect` from Linux kernel space.
- **Static & stripped binaries:** Unlike `LD_PRELOAD`, eBPF observes Go, Rust, static C, and non-libc binaries without symbol interposition.
- **Per-session native collector:** Uses a dedicated `mcp-behave-ebpf-collector` (`libbpf` ring buffer -> NDJSON pipe) with a pre-`exec` barrier (`mcp-behave-ebpf-barrier`) so targets cannot execute before PID registration.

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

## 5. Usage (`audit` and `wrap`)

```bash
# One-shot audit with eBPF
mcp-behave audit --tracer ebpf -- /path/to/mcp-server

# Continuous runtime proxy with eBPF
mcp-behave wrap --tracer ebpf -- /path/to/mcp-server

# Return to the default backend at any time
mcp-behave wrap --tracer auto -- /path/to/mcp-server
```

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
