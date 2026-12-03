# Design A Implementation & Two-Layer Closure Report (`dev/ebpf-experimental`)

## 1. Approved Scope

- **Platform & Mode:** Linux-only experimental eBPF **wrap-only monitoring** (`mcp-behave wrap --tracer ebpf`) for newly spawned trusted workloads.
- **Explicitly Unsupported (Fail Closed):**
  - `mcp-behave audit --tracer ebpf` (rejected before target execution, exit code `2`).
  - `mcp-behave wrap --enforce --tracer ebpf` (rejected before target execution, exit code `2`).
  - Arbitrary running-process attachment, foreign PID/time/user namespaces, automatic collector recovery (`max_recoveries = 0`), mandatory cgroup v2, and adversarial same-UID isolation.
- **Monitoring Boundary:** Covers only the 7 allowlisted eBPF programs (`tp_btf/sched_process_fork`, `sched_process_exit`, `sched_process_exec`, `sys_enter_openat`, `sys_exit_openat`, `sys_enter_connect`, `sys_exit_connect`). It does not claim 100% syscall coverage.

## 2. Two-Stage Authenticated Barrier & Kernel Enrollment (`Design A`)

1. `EbpfWrapMonitor.prepare_barrier_command()` creates a `0700` temporary directory holding `pid.fifo`, `go.fifo`, and `ack.fifo` (`0600`) and wraps the target with `mcp-behave-ebpf-barrier`.
2. `barrier.c` writes its PID to `pid.fifo` and waits on `go.fifo`.
3. `EbpfWrapMonitor.start_and_release()` spawns `mcp-behave-ebpf-collector`, delivering `/mcpb_enroll_<128bit_nonce>` over `collector.stdin` (zero CLI/environment exposure).
4. `collector.c` verifies matching `pid`, `time`, and `user` namespaces, populates `enroll_cfg`, attaches the 7 allowlisted BPF programs, drops capabilities, and signals `{"ready":true}`.
5. `EbpfWrapMonitor` writes the nonce path to `go.fifo`. `barrier.c` executes `openat(AT_FDCWD, enroll_path, O_RDONLY | O_CLOEXEC)`.
   - **VFS Lookup Semantics:** This `openat` performs a real VFS path lookup in `/` for `/mcpb_enroll_<nonce>`. In normal deployments no such file exists so `openat` returns `ENOENT`; if a file exists at that path, `barrier.c` opens and immediately closes it.
6. In `sys_enter_openat`, `mcp_behave.bpf.c` checks `uid == expected_uid`, namespace-consistent `tgid == expected_tgid`, exact `nonce_path` match, and performs a one-shot 64-bit `BPF_CMPXCHG` (`__sync_bool_compare_and_swap(&cfg->enrolled, 0ULL, 1ULL)`). On success, it records exact 64-bit `group_leader->start_boottime` in `target_pids[tgid]` and emits `MCP_EVENT_ENROLLED`.
7. `EbpfWrapMonitor` waits for `MCP_EVENT_ENROLLED` before writing `"1\n"` to `ack.fifo`, releasing `barrier.c` into `execvp()`.
8. Descendant processes are enrolled directly inside `tp_btf/sched_process_fork` with `child->group_leader->start_boottime` (skipping `CLONE_THREAD` workers), and `sched_process_exit` retires `target_pids[tgid]` only when `signal->live.counter == 0`.

## 3. Two-Layer Collector Closure Protocol

- `collector.c` separates control events (`MCP_EVENT_ENROLLED`) from behavioral events in `native_control_events_delivered` vs `native_events_delivered`, and emits `record_type: "collector_closure"` on `stderr` with `session_id`, `generation_id`, `enrolled`, `producer_quiesced`, `drain_ok`, `stats_ok`, and `native_*` counters.
- `EbpfWrapMonitor._reconcile_generation_shutdown()` requires `stdout_eof`, `stderr_eof`, valid non-`bool` integer fields, matching `session_id`/`generation_id`, `enrolled == True`, `producer_quiesced == True`, `drain_ok == True`, `stats_ok == True`, and exact line conservation (`native_events_delivered == py_events_accepted + py_json_parse_errors + py_unknown_records`).
- `get_health()` emits `record_type: "reconciled_collector_closure"` with explicit `verdict` (`known_zero`, `known_nonzero`, or `unknown`).
