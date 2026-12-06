# ADR-C: Cross-Platform Tracing Architecture & Event Model

- **Status:** Accepted (Experimental Scope Only — Milestone 3)
- **Date:** 2026-12-02
- **Branch:** `dev/ebpf-experimental`

---

## Context

`mcp-behave` targets multiple operating systems with distinct observation mechanisms (`LD_PRELOAD`, `strace`, experimental `eBPF` on Linux; `DYLD_INSERT_LIBRARIES` on macOS; potential future Endpoint Security / ETW).

The event model must preserve compatibility with existing `AttributionEngine` semantics (`events.py`, `attribution.py`) and strictly separate:
1. **Observation Coverage & Telemetry Loss:** Explicitly distinguish:
   - **Known zero loss** (collector exited cleanly with reconciled counters = 0).
   - **Known nonzero loss** (ring-buffer drops, map insertion failures, inflight drops, or invalid records > 0).
   - **Unknown loss** (collector crashed, was killed, or final shutdown counters are missing — **never** interpreted as zero loss).
2. **Event Outcome Certainty vs. Argument Completeness:**
   - **Event outcome certainty:** Distinguish entry attempts (`attempt=True`) from exit outcomes (`attempt=False` with `return_code`). Interpret `return_code` using **operation-specific semantics**: e.g., for `openat`, `ret >= 0` is a valid fd (success) and `ret < 0` is `-errno`; for `connect`, `ret == 0` is immediate success, `-EINPROGRESS` (`-115`) is an asynchronous non-blocking connect in progress, and other `ret < 0` values are connection errors.
   - **Argument completeness:** Flag truncated paths (`truncated=True` when hitting `MAX_PATH_LEN`) and note unresolved relative paths (`dirfd != AT_FDCWD` and `AT_FDCWD` without tracked cwd).
3. **Tool-Call Attribution Confidence:** Preserve `AttributionEngine`'s existing `ToolCallContext` correlation and `attribution_incomplete` degradation behavior.

---

## Decision (Experimental Scope Only)

1. **Retain `BehavioralEvent` (`src/mcp_behave/events.py`) as the common cross-platform event contract**, preserving `source` and `evidence_tier`.
2. **Enforce explicit loss classification** (`known_zero`, `known_nonzero`, `unknown`) in `ebpf_health` and `report.py` confidence degradation.
3. **Defer a generalized backend abstraction** until `probe.py` audit integration and endurance characteristics are validated.
4. **Do not implement macOS Endpoint Security or Windows ETW** in this experimental milestone.
