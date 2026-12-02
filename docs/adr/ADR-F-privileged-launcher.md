# ADR-F: Secure Privileged-Launcher Architecture and Same-UID Threat Model

- **Status:** Accepted for Experimental Milestone 7 (`dev/ebpf-experimental`)
- **Date:** 2026-12-02
- **Related ADRs:** ADR-A, ADR-D, ADR-E

## 1. Context

Loading and attaching eBPF tracepoint programs (`mcp_behave.bpf.o`) on Linux requires kernel privileges (`CAP_BPF` + `CAP_PERFMON` on Linux >= 5.8, or `CAP_SYS_ADMIN` on older kernels, plus read access to `/sys/kernel/tracing/events/...`). At the same time, `mcp-behave wrap --tracer ebpf` supervises untrusted MCP server processes.

We must define:
1. The least-privilege execution model for `mcp-behave-ebpf-collector`.
2. Post-attachment privilege dropping and hardening inside `collector.c`.
3. The explicit **same-UID threat model** and authorization gate when running on unprivileged hosts.

## 2. Privilege Mechanism Evaluation

| Mechanism | Security / Least Privilege | Operational Fit | Decision |
| :--- | :--- | :--- | :--- |
| **`CAP_BPF + CAP_PERFMON` file capabilities on `collector`** (with `tracefs` group ACL) | **High:** No full `root` UID; only BPF + perfmon caps granted, and immediately dropped after `bpf_object__load` + tracepoint attach + ringbuf creation. | Clean per-session spawn; no persistent background daemon. Requires one-time admin capability assignment on packaged binary. | **Preferred target deployment model** (deferred host installation; not installed automatically). |
| **Dedicated `setuid` root wrapper** | **Medium-Low:** Broad `euid=0` attack surface (`LD_*`, `PATH`, `GCONV_PATH`, env scrubbing required) unless written as a tiny static C helper with strict path allowlist. | Works where file caps + tracefs ACLs are awkward, but higher audit burden. | **Fallback only** with strict env/arg scrubbing; not primary. |
| **Dedicated `systemd` socket/unit service** | **High** (isolated UID, `CapabilityBoundingSet`, `NoNewPrivileges`). | Persistent host daemon; out of scope for ephemeral CLI `wrap` and violates no-shared-daemon constraint. | **Deferred / Rejected** for Milestone 7. |
| **Rootless / unprivileged user namespace** | **High** | **Blocked** on standard Linux kernels (`kernel.unprivileged_bpf_disabled=2`); `CAP_BPF` in a child user_ns cannot load tracepoints in init_net/global tracefs. | **Not viable** on standard Linux. |
| **Privileged container / `sudo` for validation** | **Low** (broad `CAP_SYS_ADMIN` / root). | Acceptable **only** in isolated dev/CI containers (`mcp-behave-ebpf-dev`). | **Test/CI only**. |

## 3. Collector Post-Attach Hardening (`collector.c`)

Immediately after `bpf_object__load`, tracepoint `bpf_link` attachment, target PID registration, and `ring_buffer__new` (and before emitting `{"ready":true}`), `drop_privileges_post_attach()` executes:

1. `prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)` — blocks non-`CAP_SYS_PTRACE` inspection of `/proc/<collector_pid>/mem` and `ptrace`.
2. `prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)` — prevents any future `execve` from re-acquiring capabilities or setuid privileges.
3. `syscall(SYS_capset, ...)` with zeroed effective/permitted/inheritable capability masks — permanently drops all Linux capabilities once BPF file descriptors are open.

Additionally, `collector.c` enforces:
- Strict integer parsing (`strtol` with `endptr` + `errno` + `INT_MAX` bounds) on `--pid` arguments.
- `stat()` + `S_ISREG()` validation on `--bpf-obj` before opening with `libbpf`.

## 4. Same-UID Threat Model & Authorization Gate

### Same-UID Limitation
If the untrusted MCP server runs under the **same OS UID** as `mcp-behave` / `collector`:
- `PR_SET_DUMPABLE=0` blocks unprivileged same-UID `ptrace`, **but does NOT stop** same-UID `SIGKILL`/`SIGTERM`/`SIGSTOP`, tampering with same-UID files/sockets, or environment/binary manipulation prior to `wrap` launch.
- **Architectural boundary:** Strong behavioral isolation against a malicious MCP server requires **UID separation** (e.g., running the MCP server as an unprivileged dedicated UID or inside a user/PID namespace while `collector` runs with `CAP_BPF + CAP_PERFMON` and drops privileges post-attach).

### Fail-Closed Authorization Gate
When `mcp-behave wrap --tracer ebpf` is invoked on an unprivileged host (where `CAP_BPF`/`CAP_PERFMON` or `CAP_SYS_ADMIN` are absent, or `/sys/kernel/tracing` is inaccessible):
- Startup **MUST fail closed** (`startup_failed`), refusing to launch the MCP server without kernel tracing.
- It **MUST NOT** silently fall back to `LD_PRELOAD` or untraced execution.
- No persistent host privileged services, `setcap` binaries, or `sudoers` entries are installed by this milestone.
