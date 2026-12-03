# ADR-F: Secure Privileged-Launcher Architecture and Same-UID Threat Model

- **Status:** Accepted for Experimental Release Qualification (`dev/ebpf-experimental`)
- **Date:** 2026-12-03
- **Related ADRs:** ADR-A, ADR-D, ADR-E

## 1. Context

Loading and attaching eBPF tracepoint programs (`mcp_behave.bpf.o`) on Linux requires kernel privileges (`CAP_BPF` + `CAP_PERFMON` on Linux >= 5.8, or `CAP_SYS_ADMIN` on older kernels, plus read access to `/sys/kernel/tracing/events/...`). At the same time, `mcp-behave wrap --tracer ebpf` supervises untrusted MCP server processes.

This ADR defines the privilege boundary, implemented authorization controls, deployment assumptions, and unresolved limitations.

## 2. Privilege Boundary & Component Responsibilities

| Responsibility | Component | Mechanism |
| :--- | :--- | :--- |
| **Authenticate requesting user** | OS kernel (`getuid()`) | Kernel-enforced process UID of caller invoking `mcp-behave-ebpf-collector`. |
| **Authorize monitoring target** | `collector.c` | When `getuid() != 0`, rejects `pid <= 1` and verifies `/proc/<pid>` is a directory owned by `getuid()` (`pst.st_uid == caller_uid`). |
| **Establish target identity** | `wrap_monitor.py` + `barrier.c` + `mcp_behave.bpf.c` | Two-stage barrier (`pid.fifo`, `go.fifo`, `ack.fifo`): `barrier.c` publishes PID, receives `/mcpb_enroll_<128bit_nonce>` on `go.fifo`, issues `openat` (VFS lookup in `/`), and waits on `ack.fifo`. Kernel `sys_enter_openat` verifies `uid`, `pidns`/`tgid`, and `nonce_path`, atomically flips `enroll_cfg->enrolled` via `BPF_CMPXCHG`, records exact `group_leader->start_boottime`, and emits `MCP_EVENT_ENROLLED` before `ack.fifo` releases `execvp`. |
| **Select & validate BPF object** | `collector.c` | Opens `--bpf-obj` with `O_RDONLY \| O_NOFOLLOW \| O_CLOEXEC`, verifies `fstat` `S_ISREG`, rejects group/world-writable (`S_IWGRP \| S_IWOTH`), requires `st_uid == 0` when non-root/setuid, reads bounded bytes (<=16 MiB) into memory, and loads via `bpf_object__open_mem()` (no path-reopen TOCTOU). |
| **Attach BPF & manage FDs** | `collector.c` | Loads & attaches allowlisted tracepoints (`tp_btf/sched_process_fork`, `sched_process_exit`, `sched_process_exec`, `openat`, `connect`); `libbpf` FDs, `epoll_create1(EPOLL_CLOEXEC)`, and `eventfd(EFD_CLOEXEC)` are close-on-exec and never inherited by target. |
| **Drop privileges** | `collector.c` | Immediately after ringbuf setup and before `{"ready":true}`, calls `PR_SET_DUMPABLE=0`, `PR_SET_NO_NEW_PRIVS=1`, and `capset` with zeroed effective/permitted/inheritable masks. |
| **Runtime collector failure** | `wrap_monitor.py` | Automatic collector recovery is disabled (`max_recoveries = 0`). Unexpected collector exit records permanent coverage degradation (`loss_status = "unknown"`) without re-attaching. |

## 3. Privilege Mechanism Evaluation

| Mechanism | Security / Least Privilege | Operational Fit | Decision |
| :--- | :--- | :--- | :--- |
| **Admin-managed `CAP_BPF + CAP_PERFMON` on `collector`** (with `tracefs` group ACL) | **High:** Python proxy and MCP server stay unprivileged; collector drops caps post-attach. | Per-session spawn; no background daemon. Requires explicit admin `setcap` + root-owned `mcp_behave.bpf.o`. | **Target experimental deployment model** (admin-configured; never auto-installed). |
| **Dedicated `setuid` root wrapper** | **Medium-Low:** Broad `euid=0` attack surface unless strictly scrubbed. | Fallback only; not primary. | **Fallback / Not primary**. |
| **Dedicated `systemd` service** | **High** | Persistent daemon; violates no-shared-daemon constraint. | **Rejected**. |
| **Rootless user namespace** | **High** | Blocked by `kernel.unprivileged_bpf_disabled=2`. | **Not viable**. |

## 4. Implemented Controls vs. Assumptions vs. Unresolved Limitations

### Implemented Controls
- `O_NOFOLLOW` + `fstat` + `S_ISREG` + `!(S_IWGRP | S_IWOTH)` + `st_uid == 0` (non-root/setuid) + `bpf_object__open_mem` in `collector.c`.
- Non-root `--pid` ownership check (`pst.st_uid == getuid()`, `pid > 1`) in `collector.c`.
- `O_NOFOLLOW | O_CLOEXEC` on `--out` output file.
- `PR_SET_DUMPABLE=0`, `PR_SET_NO_NEW_PRIVS=1`, and `capset` zeroing in `drop_privileges_post_attach()`.
- Strict `strtol` (`endptr`, `errno`, `INT_MAX`) validation on `--pid`.
- Strict `self._target_identity is not None and cur_id == self._target_identity` recovery check in `wrap_monitor.py`.
- `is_ebpf_supported()` recognizes `CapEff` (`CAP_BPF + CAP_PERFMON` / `CAP_SYS_ADMIN`) and `security.capability` xattr on `collector` without requiring root Python proxy.

### Deployment Assumptions
- Administrator installs `mcp_behave.bpf.o` owned by `root:root` with mode `0644` (never group/world-writable).
- Administrator grants `cap_bpf,cap_perfmon+ep` to `mcp-behave-ebpf-collector` and configures `/sys/kernel/tracing` read permissions (or runs inside an authorized privileged test/CI container).

### Unresolved Limitations
- **Same-UID threat model:** If the untrusted MCP server runs under the **same OS UID** as `mcp-behave`, `PR_SET_DUMPABLE=0` blocks unprivileged `ptrace` of the collector, **but does NOT prevent** same-UID `SIGKILL`/`SIGTERM` or pre-launch tampering. Strong isolation requires running the MCP server under a separate unprivileged UID or container/namespace.
- **No automated privilege installer:** `mcp-behave` does not install `setcap` binaries or `sudoers` rules automatically; unprivileged hosts without BPF capabilities fail closed (`startup_failed`).
