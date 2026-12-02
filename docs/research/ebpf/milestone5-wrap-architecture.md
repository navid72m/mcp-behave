# Milestone 5 — Experimental eBPF Continuous Monitoring Architecture & Lifecycle

**Branch:** `dev/ebpf-experimental` · **ADR:** [ADR-D](file:///Users/seyednavidmirnourilangeroudi/mcp-behave/docs/adr/ADR-D-ebpf-continuous-monitoring.md)

---

## 1. Architecture Diagram (`mcp-behave wrap --tracer ebpf`)

```mermaid
flowchart TB
    CLIENT["MCP Client (stdio JSON-RPC)"] <-->|"stdio forwarding"| PROXY["mcp-behave wrap (unprivileged)"]
    PROXY <-->|"stdio JSON-RPC"| TARGET["Target MCP Server (started via C FIFO barrier)"]

    subgraph eBPF["Experimental eBPF Continuous Monitor (EbpfWrapMonitor)"]
        BARRIER["mcp-behave-ebpf-barrier (pid.fifo + go.fifo)"]
        COLLECTOR["mcp-behave-ebpf-collector (CAP_BPF + CAP_PERFMON)"]
        BPF["mcp_behave.bpf.o (7 tracepoints + target_pids + ringbuf)"]
    end

    BARRIER -->|"1. publish PID"| COLLECTOR
    COLLECTOR -->|"2. load, attach, register PID -> ready"| BARRIER
    BARRIER -->|"3. execvp(target)"| TARGET
    TARGET -->|"kernel syscalls & forks"| BPF
    BPF -->|"512 KiB ringbuf"| COLLECTOR
    COLLECTOR -->|"NDJSON stdout stream"| MONITOR["EbpfWrapMonitor._consume_stdout()"]
    MONITOR -->|"BehavioralEvent(source='ebpf')"| ATTR["AttributionEngine -> EventBus -> TelemetryStore"]
```

---

## 2. Explicit Collector Lifecycle State Machine

```mermaid
stateDiagram-v2
    [*] --> INITIALIZING
    INITIALIZING --> ACTIVE: "Collector READY + PID registered + go.fifo released"
    INITIALIZING --> FAILED: "Startup / barrier / capability failure (fail-closed; target aborted)"
    ACTIVE --> DEGRADED: "Unexpected collector EOF / crash (historical_coverage_degraded=True, loss_status=unknown)"
    DEGRADED --> RECOVERING: "Target alive & recovery_attempts < max_recoveries"
    DEGRADED --> FAILED: "Target dead or recovery budget exhausted"
    RECOVERING --> ACTIVE: "New collector READY + descendants registered (historical gap preserved!)"
    RECOVERING --> FAILED: "Recovery spawn/attach failed"
    ACTIVE --> STOPPING: "Session shutdown (SIGTERM collector + drain)"
    DEGRADED --> STOPPING: "Session shutdown"
    STOPPING --> STOPPED: "Final stats reconciled (known_zero / known_nonzero / unknown)"
```

---

## 3. Steady-State Benchmark Summary (`linux_m5_wrap_comparison.json`)

600 sequential + 600 concurrent (`c=16`) + 300 IO-active calls across 3 randomized repetitions (`aarch64` container):

| Mode | TTFR (ms) | Seq P50 / P95 / P99 (ms) | Seq RPS | Conc P50 / P95 / P99 (ms) | Conc RPS | Proxy RSS (KiB) |
|---|---|---|---|---|---|---|
| `raw` | 9.67 | 0.015 / 0.031 / 0.040 | 64,209 | 0.112 / 0.222 / 0.265 | 99,663 | 10,728 |
| `wrap_none` | 232.34 | 0.128 / 0.301 / 1.438 | 5,546 | 1.051 / 2.895 / 4.734 | 13,193 | 63,420 |
| `wrap_preload` | 328.27 | 0.228 / 0.354 / 1.777 | 3,703 | 3.402 / 5.214 / 6.046 | 4,509 | 63,432 |
| `wrap_ebpf` | **272.19** | **0.146 / 0.273 / 1.652** | **5,434** | **0.885 / 1.716 / 2.045** | **17,622** | **56,176** |
