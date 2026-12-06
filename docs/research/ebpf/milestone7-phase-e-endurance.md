# Milestone 7 Phase E — 30-Minute Integrated Soak & Adversarial Validation

- **Branch:** `dev/ebpf-experimental`
- **Start Commit:** `3cb9f8f1c9dd3a1acf99a151e73a1af3e475cfaf`

## 1. 30-Minute (1,800s) Integrated `wrap --tracer ebpf` Soak

Executed `benchmarks/soak_ebpf_m7_30m.py --duration 1800 --sample-interval 60` in `mcp-behave-ebpf-dev` (`Linux 7.0.14-orbstack-00380-ga7e0a2dc9535 aarch64`):

- **Total Successful Calls:** `73,945` (`err_calls = 0`)
- **Total Telemetry Events:** `27,022`
- **Dropped Records:** `0`
- **Final OS Tracing Status:** `"active"` (`exit_code = 0`)
- **Samples Collected:** `30` (60s interval)

| Metric | Initial (`0.0s`) | Midpoint (`900.2s`) | Final (`1740.4s`) | Min / Max Across Run |
| :--- | :---: | :---: | :---: | :---: |
| `proxy_rss_kib` | `54,516` | `45,868` | `48,392` | max `54,516` |
| `proxy_pss_kib` | `48,657` | `44,827` | `47,335` | — |
| `proxy_fds` | `17` | `17` | `17` | `17` / `17` (zero FD leak) |
| `collector_rss_kib` | `3,576` | `1,656` | `1,656` | max `3,576` (flat `1,656` steady-state) |
| `collector_fds` | `37` | `37` | `37` | `37` / `37` (zero FD leak) |
| `collector_cpu_s` | `0.01s` | `3.34s` | `6.54s` | ~`0.36%` of 1 core |
| `win_p50_ms` | `0.427` | `2.230` | `2.186` | `0.427` / `2.539` |
| `win_p95_ms` | `0.427` | `4.777` | `3.192` | `0.427` / `4.777` |
| `storage_bytes` | `69,632` | `250,869,937` | `306,556,215` | — |

### 2-Hour (7,200s) Soak Note
- A 2-hour (`7,200s`) soak was **not** executed inside this interactive session due to single-session tool execution time limits.
- **Exact standalone command for release qualification:**
  ```bash
  PYTHONPATH=src /opt/venv/bin/python benchmarks/soak_ebpf_m7_30m.py \
    --duration 7200 --sample-interval 60 \
    --json-out benchmarks/results/ebpf-experimental/linux_m7_wrap_soak_2h.json
  ```

## 2. Adversarial Overload & Collector Fault-Injection (`tests/ebpf_m7_adversarial.py`)

Executed against `wrap --tracer ebpf`:
1. **10,000 `openat()` tight-loop burst** + **30 `fork`/`exec` subprocesses**:
   - Observed: `process_fork: 30`, `process_exec: 31`, `process_exit: 31`, `file_open: 2,591`, `ringbuf_drops: 0`, `map_insert_fails: 0`, `inflight_drops: 0`, `invalid_records: 0`.
2. **Mid-session `collector` `SIGKILL` fault injection + recovery:**
   - Observed: `os_tracing` transitioned `active` -> `recovered_with_historical_gap` (`recovery_attempt: 1`, `historical_coverage_degraded: true`), `attribution_gap` preserved (`collector_exited_unexpectedly_rc_-9` recorded in `observation_gaps`), `session_end.os_tracing_final == "partial"`, `telemetry_complete == false`.
   - Subsequent `normal_io` tool call succeeded (`exit_code = 0`).
