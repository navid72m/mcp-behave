# Independent Review Handoff — Remediated Candidate (`dev/ebpf-experimental`)

- **Development Branch:** `dev/ebpf-experimental`
- **Previous Rejected Candidate:** `9fd2eca1052b073b67c07e230b96d114c5d2ce89`
- **Protected `main` Baseline:** `761289a3847fde9929049b3e6d556604eeaad151`

## 1. Security-Sensitive & Correctness Changes in Remediation

- [`src/mcp_behave/ebpf/collector.c`](file:///Users/seyednavidmirnourilangeroudi/mcp-behave/src/mcp_behave/ebpf/collector.c) & [`sha256_inline.h`](file:///Users/seyednavidmirnourilangeroudi/mcp-behave/src/mcp_behave/ebpf/sha256_inline.h) & [`Makefile`](file:///Users/seyednavidmirnourilangeroudi/mcp-behave/src/mcp_behave/ebpf/Makefile): Trusted-artifact boundary (`O_NOFOLLOW` dir walk, SHA-256 verification, `bpf_object__open_mem`, prog/map allowlist), non-root `--bpf-obj`/`--out` rejection, `close_inherited_fds()`, `clearenv()`, setuid rejection, checked `drop_privileges_post_attach()`, authoritative `init_pid_ns` vs `pidns_cfg` registration, and quiesce-before-drain/stats shutdown ordering.
- [`src/mcp_behave/ebpf/bpf/mcp_behave.bpf.c`](file:///Users/seyednavidmirnourilangeroudi/mcp-behave/src/mcp_behave/ebpf/bpf/mcp_behave.bpf.c): Cleanup `target_ns_pids` on final thread exit.
- [`src/mcp_behave/ebpf/wrap_monitor.py`](file:///Users/seyednavidmirnourilangeroudi/mcp-behave/src/mcp_behave/ebpf/wrap_monitor.py) & [`src/mcp_behave/probe.py`](file:///Users/seyednavidmirnourilangeroudi/mcp-behave/src/mcp_behave/probe.py): Remove Python `barrier.py` fallback, hold `pidfd`, enforce `generation_id`/schema/count reconciliation, separate `known_min_loss` from `total_loss_known`, add `_lifecycle_lock`, and preserve `pending`/`failed`/`write_intent` without fabricating `monotonic_ts`.
- [`src/mcp_behave/wrap.py`](file:///Users/seyednavidmirnourilangeroudi/mcp-behave/src/mcp_behave/wrap.py): Wire `_on_ebpf_degraded` to `_trigger_fail_closed` under `--enforce --fail-mode fail-closed`; fix initial `os_tracing` `"backend": "ebpf"`.
- [`src/mcp_behave/attribution.py`](file:///Users/seyednavidmirnourilangeroudi/mcp-behave/src/mcp_behave/attribution.py): Keep `_unfinished_eviction_active` sticky across `on_protocol_resync`.
- [`src/mcp_behave/ebpf/loader.py`](file:///Users/seyednavidmirnourilangeroudi/mcp-behave/src/mcp_behave/ebpf/loader.py): Kernel floor `>= 5.11` and `vfs_cap_data` `security.capability` parsing.
- [`src/mcp_behave/linux_tracer.c`](file:///Users/seyednavidmirnourilangeroudi/mcp-behave/src/mcp_behave/linux_tracer.c): Single `500 µs` budget per `emit()`, atomic `g_dropped_records`, spinlock-protected `init_sink()`, permanent-error accounting.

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
