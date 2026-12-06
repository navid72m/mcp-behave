# Independent Review Handoff — Remediated Candidate (`dev/ebpf-experimental`)

- **Development Branch:** `dev/ebpf-experimental`
- **Previous Rejected Candidate:** `92a036115ed06bab9cc88b80a489e42b0fc99d3f`
- **Protected `main` Baseline:** `761289a3847fde9929049b3e6d556604eeaad151`

## 1. Design A & Two-Layer Closure Changes

- [`src/mcp_behave/ebpf/bpf/mcp_behave.h`](file:///Users/seyednavidmirnourilangeroudi/mcp-behave/src/mcp_behave/ebpf/bpf/mcp_behave.h) & [`mcp_behave.bpf.c`](file:///Users/seyednavidmirnourilangeroudi/mcp-behave/src/mcp_behave/ebpf/bpf/mcp_behave.bpf.c): Design A one-shot authenticated `openat` enrollment (`enroll_cfg`, `expected_uid`, `pidns`/`tgid`, `nonce_path`, 64-bit `BPF_CMPXCHG` on `enroll_cfg->enrolled`, exact 64-bit `group_leader->start_boottime` in `target_pids`, `MCP_EVENT_ENROLLED`), `tp_btf/sched_process_fork` direct child lifetime enrollment (skipping `CLONE_THREAD`), and `signal->live.counter > 0` idempotent exit retirement.
- [`src/mcp_behave/ebpf/barrier.c`](file:///Users/seyednavidmirnourilangeroudi/mcp-behave/src/mcp_behave/ebpf/barrier.c): Two-stage pre-exec barrier (`pid.fifo` -> `go.fifo` -> `openat(enroll_path)` -> `ack.fifo` `'1'` -> `execvp`).
- [`src/mcp_behave/ebpf/collector.c`](file:///Users/seyednavidmirnourilangeroudi/mcp-behave/src/mcp_behave/ebpf/collector.c): Reads 128-bit enrollment nonce path from `stdin` (zero CLI/env exposure), enforces matching `pid`/`time`/`user` namespaces, allowlists 7 BPF programs + 8 maps, separates `MCP_EVENT_ENROLLED` control events from behavioral events, and emits `record_type: "collector_closure"` with `session_id`, `generation_id`, `enrolled`, `producer_quiesced`, `drain_ok`, `stats_ok`, and `native_*` counters.
- [`src/mcp_behave/ebpf/wrap_monitor.py`](file:///Users/seyednavidmirnourilangeroudi/mcp-behave/src/mcp_behave/ebpf/wrap_monitor.py): Orchestrates two-stage barrier + `MCP_EVENT_ENROLLED` acknowledgment before `ack.fifo` release, forces `max_recoveries = 0`, enforces strict `collector_closure` + non-`bool` int validation + `stdout_eof` & `stderr_eof` conservation, and emits `record_type: "reconciled_collector_closure"`.
- [`src/mcp_behave/probe.py`](file:///Users/seyednavidmirnourilangeroudi/mcp-behave/src/mcp_behave/probe.py) & [`src/mcp_behave/wrap.py`](file:///Users/seyednavidmirnourilangeroudi/mcp-behave/src/mcp_behave/wrap.py): Fail closed (`return 2` / `RuntimeError`) before target execution for `audit --tracer ebpf` and `wrap --enforce --tracer ebpf`.
- [`tests/test_ebpf_design_a_invariants.py`](file:///Users/seyednavidmirnourilangeroudi/mcp-behave/tests/test_ebpf_design_a_invariants.py) & [`tests/ebpf_m7_identity_validation.py`](file:///Users/seyednavidmirnourilangeroudi/mcp-behave/tests/ebpf_m7_identity_validation.py): Executable Design A behavioral & real-kernel invariant tests.

## 2. Reproduction & External Gate Commands

```bash
# 1. Build CO-RE eBPF artifacts on Linux (>= 5.11, BTF, clang, gcc, libbpf-dev)
make -C src/mcp_behave/ebpf clean all

# 2. Run full regression suite
PYTHONPATH=src pytest -q

# 3. Run 10-rep paired benchmark
PYTHONPATH=src python3 benchmarks/bench_ebpf_m6.py

# 4. Run 2-hour (7,200s) mixed-workload operational soak (external gate)
PYTHONPATH=src python3 benchmarks/soak_ebpf_m7_2h_mixed.py --duration 7200 --sample-interval 60
```

## 3. External Gates Remaining
1. **Native `x86_64` Linux validation** (`BLOCKED` / `NOT TESTED` on Apple Silicon).
2. **Full 7,200-second (2-hour) mixed-workload soak** (`NOT TESTED` in-session due to 2-hour wall-clock limit).
3. **Separate `v0.7.0` maintenance handoff:** See [`v070-maintenance-handoff.md`](file:///Users/seyednavidmirnourilangeroudi/mcp-behave/docs/research/ebpf/v070-maintenance-handoff.md).
