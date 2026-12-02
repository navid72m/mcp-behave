# Milestone 7 Phase A — Baseline Verification & Transient Regression Root-Cause Analysis

- **Branch:** `dev/ebpf-experimental`
- **Start Commit:** `85cd9f0bc6edb469c67ac5cfa29888e08ff4d66d` (tree `b6b07cebbe2bbace512eeca96c69f8744545500c`)
- **Protected Main Baseline:** `761289a3847fde9929049b3e6d556604eeaad151`
- **Target Test:** `tests/test_wrap_m4.py::test_wrap_m4_sensitive_path_exposure`

## 1. Environment Baseline

- **Linux Test Container (`mcp-behave-ebpf-dev`):**
  - Kernel: `Linux 7.0.14-orbstack-00380-ga7e0a2dc9535 aarch64`
  - Compilers: `Ubuntu clang 18.1.3`, `gcc 13.3.0`
  - Python: `3.12.3` (`/opt/venv/bin/python`, `mcp==1.30.0`, `pytest==9.2.0`)
  - BTF: `/sys/kernel/btf/vmlinux` (5.1 MB)
  - Kernel Unix dgram queue limit (`net.unix.max_dgram_qlen`): `10`
  - Kernel `rmem_max`: `7500000`

## 2. Reproduction & Diagnostic Findings

### Baseline Failure Rate (Before Fixes)
- **Sequential (40 runs):** 37/40 passed, 3 failed.
- **8-way parallel (60 runs):** 58/60 passed, 2 failed.
- **Total:** 95/100 passed, 5 failed (5% failure rate).

### Root Causes Identified from SQLite Telemetry & Kernel State

Diagnostic runs dumping the `events` table on failure revealed **two independent race conditions**, both of which legitimately caused `AttributionEngine` to mark `degraded = True` (`EVIDENCE_TIER_CORRELATED` instead of `EVIDENCE_TIER_OBSERVED`):

1. **Test-harness synchronization race (`tests/test_wrap_m4.py`):**
   - `feed_client()` sent `initialize` and `tools/list`, slept a blind `0.1s`, and immediately sent `tools/call` (`backup_keys`) followed by another blind `0.1s` and `feed_eof()`.
   - When Python server startup took >100 ms (observed `initialize` `duration_ms = 139.707 ms`), `tools/call` and its `.ssh/id_rsa` file access executed while `initialize`/`tools/list` protocol boundaries were still pending, setting `protocol_boundary_pending: true` and `ordering_uncertain = True`.
   - `MockWriter.wait_for_response(req_id)` already existed in `tests/test_wrap_m4.py` but was unused by `test_wrap_m4_sensitive_path_exposure`.

2. **Linux `AF_UNIX` `SOCK_DGRAM` `net.unix.max_dgram_qlen = 10` backpressure (`src/mcp_behave/linux_tracer.c`):**
   - Even after fixing test synchronization with `wait_for_response(2)` and `wait_for_response(3)`, 7/100 runs still failed (39/40 seq, 54/60 par).
   - SQLite `events` showed:
     `('attribution_gap', 'observed', '{"category": "attribution_incomplete", "reason": "buffer_backpressure", ... "dropped_records": 1}')`
   - On Linux, `net.unix.max_dgram_qlen` defaults to `10` datagrams regardless of `SO_RCVBUF`. During Python interpreter startup, `linux_tracer.c` emits 30+ `file_open` datagrams in a tight synchronous burst for `.pyc` module imports. Any slight scheduling delay in the parent `asyncio` event loop caused the 11th `send(..., MSG_DONTWAIT | MSG_NOSIGNAL)` to fail with `EAGAIN`, incrementing `g_dropped_records` and emitting `! DROPPED 1`.

## 3. Minimal Fixes Applied

1. **`tests/test_wrap_m4.py` (`test_wrap_m4_sensitive_path_exposure`):**
   - Replaced blind `await asyncio.sleep(0.1)` barriers with `await writer.wait_for_response(2)` before `tools/call` and `await writer.wait_for_response(3)` before `client_reader.feed_eof()`.
   - Preserved all assertions (`assert tier == EVIDENCE_TIER_OBSERVED`).

2. **`src/mcp_behave/linux_tracer.c` (`send_dgram_bounded`):**
   - Added a bounded non-blocking yield/backoff helper (`send_dgram_bounded`) for `AF_UNIX` `SOCK_DGRAM` sends: on `EAGAIN`/`EWOULDBLOCK`, retries up to 20 times (4 `sched_yield()` + 16 `nanosleep(100 us)`, ~1.6 ms max).
   - Preserves fail-honest drop accounting: if the parent stalls beyond ~1.6 ms, `g_dropped_records++` and `! DROPPED <N>` are still emitted.

## 4. Verification Results

- **100-repetition Linux stress run (`mcp-behave-ebpf-dev`):**
  - Sequential: **40/40 passed**
  - 8-way parallel: **60/60 passed**
  - Total: **100/100 passed** in 25.22s (`0` failures).
- **`tests/test_wrap_m4.py`:**
  - macOS: **7 passed** in 1.25s.
  - Linux (`mcp-behave-ebpf-dev`): **7 passed** in 3.35s.
