# ADR-A: Linux Kernel Tracing Strategy

- **Status:** Accepted (Experimental Scope Only — Milestone 3)
- **Date:** 2026-12-02
- **Branch:** `dev/ebpf-experimental`

---

## Context

`mcp-behave` currently observes Linux target MCP servers via `LD_PRELOAD` (`src/mcp_behave/linux_tracer.c`), with `strace` as a fallback. While `LD_PRELOAD` requires zero special privileges and works well for dynamically linked glibc binaries (Python, Node.js), it cannot observe:
1. Statically linked binaries (Go, musl Rust, static C).
2. Direct `syscall()` / inline assembly syscalls that bypass libc wrappers.
3. `AT_SECURE` transitions (setuid/setgid binaries or binaries with file capabilities) where the dynamic linker ignores `LD_PRELOAD`.
4. Processes whose environment strips `LD_PRELOAD` before spawning descendants.

`strace` (`ptrace`) observes syscalls regardless of linkage, but imposes high per-syscall context-switch overhead (2 `ptrace` stops per syscall) and complicates continuous monitoring. Under Linux Yama LSM (`kernel.yama.ptrace_scope`):
- **Mode 0 (classic):** Any process with matching UID can `ptrace` any other process with matching UID.
- **Mode 1 (restricted, typical distro default):** A process can `ptrace` only its direct descendants (e.g., `strace <cmd>`), while attaching to arbitrary sibling/parent processes requires `CAP_SYS_PTRACE`.
- **Mode 2 (admin-only):** Only processes with `CAP_SYS_PTRACE` can attach via `ptrace`.
- **Mode 3 (no attach):** `ptrace` is completely disabled for all processes, including `CAP_SYS_PTRACE`.

---

## Alternatives Evaluated

| Criterion | `LD_PRELOAD` (`linux_tracer.c`) | `strace` (`ptrace`) | eBPF Tracepoints (`sys_enter_*` / `sys_exit_*` / `sched_*`) | eBPF `fentry`/`fexit` | eBPF LSM (`lsm/*`) | Hybrid (`LD_PRELOAD` + eBPF) |
|---|---|---|---|---|---|---|
| **Observation Coverage** | Selected libc wrappers only (misses static binaries, raw syscalls, `AT_SECURE`) | Hooked syscalls across dynamic/static binaries | **Only the specifically hooked syscalls & tracepoints** (e.g., `openat2`, `sendto`, `io_uring` are missed unless explicitly hooked) | Kernel functions (requires BTF trampoline support; arch/kernel dependent) | Kernel security hooks (`lsm/file_open`, `lsm/socket_connect`) with kernel-resolved `struct path` | High when combined, complex correlation |
| **Performance** | Very low overhead (in-process) | High overhead (2 context switches per syscall) | Low overhead (in-kernel PID filter + async ring buffer) | Low overhead (trampoline, avoids kprobe overhead) | Low–moderate (fires on kernel security objects) | Moderate (dual paths) |
| **Deployment Privileges** | Unprivileged user | Yama mode 0: same UID; mode 1: direct descendants (sibling attach needs `CAP_SYS_PTRACE`); mode 2: `CAP_SYS_PTRACE`; mode 3: disabled | Environment-dependent: `CAP_BPF` + `CAP_PERFMON` (or `CAP_SYS_ADMIN` on kernels < 5.8) + `tracefs` access | `CAP_BPF` + `CAP_PERFMON` + BTF trampoline support | `CAP_BPF` + `CAP_PERFMON` (or `CAP_SYS_ADMIN`) + `CONFIG_BPF_LSM=y` + `lsm=...,bpf` boot arg | `CAP_BPF` + `CAP_PERFMON` |
| **Kernel Compatibility** | Any Linux + glibc | Any Linux (unless `ptrace_scope=3` or container seccomp blocks `ptrace`) | Environment-dependent: Linux ≥ 5.8 (for `BPF_MAP_TYPE_RINGBUF`) + BTF (`/sys/kernel/btf/vmlinux`) + `tracefs` | Linux ≥ 5.5 (x86_64) / ≥ 5.10+ (arm64) with BTF | Linux ≥ 5.7+ with `CONFIG_BPF_LSM=y` and `bpf` enabled in `/sys/kernel/security/lsm` | Linux ≥ 5.8 |
| **Event-Loss Behavior** | Non-blocking socket `EAGAIN` drops (`! DROPPED N`) | Synchronous (blocks tracee) | Ring-buffer reserve failure (explicit per-CPU drop counter) | Ring-buffer reserve failure | Ring-buffer reserve failure | Dual loss accounting |
| **Scoped Guarantees & Limitations** | Bypassable by static linkage, direct `syscall()`, `unsetenv`, or `AT_SECURE` | Operates at syscall boundary; still subject to user-pointer TOCTOU if reading user memory at entry | Operates at kernel tracepoint boundary (cannot be bypassed by static linkage or `LD_PRELOAD` stripping), **but** `sys_enter_*` user-pointer reads (`bpf_probe_read_user_str`) are subject to TOCTOU if a multi-threaded target mutates the buffer concurrently, and relative paths (both `dirfd != AT_FDCWD` and `AT_FDCWD`, which requires working-directory context) are not resolved | Operates on kernel parameters; subject to arch trampoline availability | Operates on kernel-resolved `struct file` / `struct path`, avoiding user-pointer TOCTOU | Combines interposer + kernel hooks |
| **Maintenance Complexity** | Low | Low | Moderate (CO-RE C + native `libbpf` collector) | Moderate–High | High (kernel/LSM config variance) | High |

---

## Decision (Experimental Scope Only)

1. **Adopt eBPF Tracepoints (`sched_*` + `syscalls/sys_enter_*` + `syscalls/sys_exit_*`) with BPF CO-RE and `BPF_MAP_TYPE_RINGBUF`** for the experimental Linux kernel tracing backend on environments providing Linux ≥ 5.8, BTF, `tracefs`, and `CAP_BPF` + `CAP_PERFMON` (or equivalent).
2. **Retain `LD_PRELOAD` as the default (`--tracer auto`)** so standard unprivileged `uvx mcp-behave` installations remain unaffected.
3. **Defer BPF LSM and `fentry`/`fexit`** as future alternatives, as `CONFIG_BPF_LSM=y` + `lsm=...,bpf` is not universally enabled in standard VMs and containers.
4. **Fail fast on explicit `--tracer ebpf`:** Never silently fall back to `LD_PRELOAD`, `strace`, mocks, or untraced execution when eBPF is unavailable or collector initialization fails.
5. **Audit-first integration:** Complete `probe.py` audit validation before considering `wrap.py`.
