# Experimental eBPF Observation Coverage Matrix

**Branch:** `dev/ebpf-experimental` · **Collector:** `src/mcp_behave/ebpf/bpf/mcp_behave.bpf.c` + `collector.c`

| Event Type | Kernel Hook(s) | Captured Arguments | Outcome / Return Code | Kernel Requirement | Known Limitations & False Negatives |
|---|---|---|---|---|---|
| `process_fork` | `tracepoint/sched/sched_process_fork` | `pid` (child), `ppid` (parent TGID), `comm` | `attempt=0` (kernel fork completed) | Linux ≥ 5.8, BTF | `target_pids` hash map bounded at 4,096 entries; overflow increments `MCP_STAT_MAP_INSERT_FAILS`. |
| `process_exec` | `tracepoint/sched/sched_process_exec` | `pid`, `tid`, `comm`, `path` (kernel `__data_loc_filename`) | `attempt=0` (exec completed) | Linux ≥ 5.8, BTF | `path` truncated at `MAX_PATH_LEN` (256 B), flagged via `truncated=1`. |
| `process_exit` | `tracepoint/sched/sched_process_exit` | `pid`, `tid`, `comm` | `attempt=0` | Linux ≥ 5.8, BTF | Removes `tgid` from `target_pids` on group leader exit (`tid == tgid`); cleans inflight maps. |
| `file_open` / `file_write` | `syscalls/sys_enter_openat` + `syscalls/sys_exit_openat` | `path` (user ptr), `flags` | `return_code` (fd ≥ 0 or `-errno`), `attempt=0` | Linux ≥ 5.8, BTF | Does not yet hook `open`, `openat2`, `creat`, `unlinkat`, `renameat2`. Relative paths are not resolved against `dirfd`/cwd. User-pointer TOCTOU between entry and kernel copy. |
| `network_connect` (IPv4/IPv6) | `syscalls/sys_enter_connect` + `syscalls/sys_exit_connect` | `af_family`, `ip` (v4/v6), `port` | `return_code` (0, `-EINPROGRESS`, `-ECONNREFUSED`, etc.), `attempt=0` | Linux ≥ 5.8, BTF | Does not yet hook `sendto`/`sendmsg` (connectionless UDP) or `accept`. |
| `unix_socket_connect` | `syscalls/sys_enter_connect` + `syscalls/sys_exit_connect` | `af_family=1`, `path` (`sun_path`, abstract `@...`) | `return_code`, `attempt=0` | Linux ≥ 5.8, BTF | `sun_path` max 108 B. |

## Accounting & Loss Detection

- **Ring-buffer exhaustion (`MCP_STAT_RINGBUF_DROPS`):** Per-CPU counter incremented whenever `bpf_ringbuf_reserve` returns `NULL` (512 KiB ring buffer).
- **PID-map insertion failure (`MCP_STAT_MAP_INSERT_FAILS`):** Incremented if `target_pids` (4,096 entries) rejects a child PID.
- **Inflight correlation failure (`MCP_STAT_INFLIGHT_DROPS`):** Incremented if `inflight_openat` or `inflight_connect` (4,096 entries) rejects an entry.
- **Invalid/version-mismatched records (`invalid_records`):** Counted in userspace `collector.c`.
