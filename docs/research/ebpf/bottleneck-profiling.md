# Milestone 3 Pipeline Bottleneck Profiling Report

**Environment:** Docker/OrbStack `ubuntu:24.04` (`Linux 7.0.14-orbstack`, `aarch64`)  
**Workload:** 20,000 `openat` syscalls in a tight C loop (~10 ms burst)  
**Raw Data:** [linux_bottleneck_profile.json](file:///Users/seyednavidmirnourilangeroudi/mcp-behave/benchmarks/results/ebpf-experimental/linux_bottleneck_profile.json)

---

## 1. Stage-by-Stage Measurements

| Pipeline Stage | Before Optimization (per-event `fflush`) | After Optimization (batched `fflush` per poll) |
|---|---|---|
| Raw target execution (20,000 `openat`) | 4.48 ms | — |
| eBPF + ringbuf + collector (`--out /dev/null`) | 10.96 ms (`19,327` rx, `677` ringbuf drops) | — |
| eBPF + ringbuf + collector (`--out file.jsonl`) | 10.48 ms (`9,666` rx, `10,338` ringbuf drops = **51.7% loss**) | 10.66 ms (`18,422` rx, `1,582` ringbuf drops = **7.9% loss**) |
| Python JSONL decode (`_parse_raw_jsonl`) | 35.52 ms (`9,666` events) | 68.94 ms (`18,422` events) |
| Python `events_to_profile()` | 116.05 ms (`9,666` events) | 238.98 ms (`18,422` events) |

---

## 2. Bottleneck Identification

1. **Primary Ring-Buffer Drain Bottleneck (Solved 6.5×):** Calling `fflush(out)` inside `handle_event()` forced one `write()` syscall per event in the ring-buffer consumer loop, cutting drain capacity in half (`9,666` vs `19,327` events in a 10 ms burst). Moving `fflush()` to once per `ring_buffer__poll()` batch reduced ring-buffer drops from `10,338` to `1,582` (**6.5× drop reduction**), bringing `--out file.jsonl` within 5% of `--out /dev/null`.
2. **Post-Collection Python Processing:** `events_to_profile()` (`238.98 ms` for `18,422` events) and JSONL decoding (`68.94 ms`) dominate offline Python analysis time, not kernel BPF execution.
3. **End-to-End Short-Audit Fixed Overhead:** In the 20-rep E2E MCP comparison (`18.35 ms` untraced vs `100.13 ms` eBPF), ~`70–80 ms` is fixed per-audit startup/shutdown latency (`barrier.py` Python launch + `pid_file` 10 ms polling + `ring_buffer__poll(rb, 50)` shutdown wakeup), not per-syscall runtime overhead.
