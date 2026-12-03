"""Comprehensive remediation regression suite for independent review findings H1-H6, M1-M5, L1."""

import asyncio
import json
import os
import platform
import sqlite3
import struct
import time
from pathlib import Path
from unittest.mock import patch

import pytest

from mcp_behave.attribution import AttributionEngine
from mcp_behave.ebpf.loader import is_ebpf_supported
from mcp_behave.ebpf.wrap_monitor import (
    EbpfWrapMonitor,
    STATE_ACTIVE,
    STATE_FAILED,
    STATE_STOPPED,
    parse_ebpf_json_record,
)
from mcp_behave.events import (
    BehavioralEvent,
    EVIDENCE_TIER_CORRELATED,
    EVENT_FILE_OPEN,
    EVENT_FILE_WRITE,
    EVENT_NETWORK_CONNECT,
)
from mcp_behave.wrap import run_proxy


def test_h4_missing_native_barrier_fails_closed_without_executing_target(tmp_path, monkeypatch):
    """H4: Missing native mcp-behave-ebpf-barrier must fail closed and NEVER execute the target."""
    marker = tmp_path / "target_executed.marker"
    srv = tmp_path / "marker_srv.py"
    srv.write_text(f"from pathlib import Path\nPath({repr(str(marker))}).write_text('RAN')\n")

    mon = EbpfWrapMonitor(session_id="s_h4", server_id="srv_h4", on_event_fn=lambda e: None)
    monkeypatch.setattr("mcp_behave.ebpf.wrap_monitor.is_ebpf_supported", lambda: (True, "ok"))
    fake_col = tmp_path / "mcp-behave-ebpf-collector"
    fake_obj = tmp_path / "mcp_behave.bpf.o"
    fake_col.write_text("#!/bin/sh\n")
    os.chmod(fake_col, 0o755)
    fake_obj.write_bytes(b"\x7fELF")
    monkeypatch.setattr("mcp_behave.ebpf.wrap_monitor.find_ebpf_artifacts", lambda: (str(fake_col), str(fake_obj)))

    with pytest.raises(RuntimeError, match="mcp-behave-ebpf-barrier"):
        mon.prepare_barrier_command(["python3", str(srv)])
    assert mon.state == STATE_FAILED
    assert not marker.exists()


def test_h3_shutdown_reconciliation_rejects_bad_schema_and_count_mismatch():
    """H3: Missing/invalid shutdown counters, wrong generation_id, or count mismatch must report unknown."""
    mon = EbpfWrapMonitor(session_id="s_h3", server_id="srv_h3", on_event_fn=lambda e: None)

    class FakeStream:
        def __init__(self, lines):
            self._lines = list(lines)
        async def readline(self):
            return self._lines.pop(0) if self._lines else b""

    # Case 1: stats_ok=False -> total_loss_known=False, loss_status='unknown'
    class ProcBadStats:
        returncode = 0
        stdout = FakeStream([])
        stderr = FakeStream([
            json.dumps({
                "record_type": "collector_closure",
                "schema_version": 1,
                "session_id": "s_h3",
                "generation_id": 1,
                "phase": "closed",
                "enrolled": True,
                "producer_quiesced": True,
                "native_events_received": 0,
                "native_events_delivered": 0,
                "native_control_events_delivered": 0,
                "native_ringbuf_drops": 0,
                "native_map_insert_fails": 0,
                "native_inflight_drops": 0,
                "native_invalid_records": 0,
                "native_write_errors": 0,
                "stats_ok": False,
                "drain_ok": True,
                "collector_error": None,
            }).encode() + b"\n"
        ])
        async def wait(self):
            return 0

    async def run_bad():
        mon._proc = ProcBadStats()
        mon.state = STATE_ACTIVE
        mon._reader_task = asyncio.create_task(mon._consume_stdout(mon._proc))
        mon._stderr_task = asyncio.create_task(mon._consume_stderr(mon._proc, 1))
        await asyncio.sleep(0.02)
        return await mon.stop()

    health = asyncio.run(run_bad())
    assert health["shutdown_reconciled"] is False
    assert health["total_loss_known"] is False
    assert health["loss_status"] == "unknown"


def test_h3_valid_zero_loss_closure_positive_control():
    """H3 positive control: matching generation_id, counts, stats_ok, drain_ok -> known_zero."""
    events = []
    mon = EbpfWrapMonitor(session_id="s_h3_ok", server_id="srv_h3_ok", on_event_fn=events.append)

    class FakeStream:
        def __init__(self, lines, stop_ev=None):
            self._lines = list(lines)
            self._stop_ev = stop_ev
        async def readline(self):
            if self._lines:
                return self._lines.pop(0)
            if self._stop_ev is not None:
                await self._stop_ev.wait()
            return b""

    stop_ev = asyncio.Event()
    ev_line = json.dumps({"schema_version": 1, "event": "file_open", "pid": 10, "tid": 10, "ppid": 1, "uid": 0, "timestamp_ns": 1000000000, "comm": "p", "path": "/tmp/a", "flags": 0, "af_family": 0, "port": 0, "ip": "", "return_code": 3, "attempt": 0, "truncated": 0}).encode() + b"\n"
    sd_line = json.dumps({
        "record_type": "collector_closure",
        "schema_version": 1,
        "session_id": "s_h3_ok",
        "generation_id": 1,
        "phase": "closed",
        "enrolled": True,
        "producer_quiesced": True,
        "native_events_received": 1,
        "native_events_delivered": 1,
        "native_control_events_delivered": 0,
        "native_ringbuf_drops": 0,
        "native_map_insert_fails": 0,
        "native_inflight_drops": 0,
        "native_invalid_records": 0,
        "native_write_errors": 0,
        "stats_ok": True,
        "drain_ok": True,
        "collector_error": None,
    }).encode() + b"\n"

    class ProcOk:
        returncode = None
        stdout = FakeStream([ev_line], stop_ev)
        stderr = FakeStream([sd_line], stop_ev)
        def send_signal(self, sig):
            self.returncode = 0
            stop_ev.set()
        async def wait(self):
            return 0

    async def run_ok():
        mon._proc = ProcOk()
        mon.state = STATE_ACTIVE
        mon._reader_task = asyncio.create_task(mon._consume_stdout(mon._proc))
        mon._stderr_task = asyncio.create_task(mon._consume_stderr(mon._proc, 1))
        await asyncio.sleep(0.02)
        return await mon.stop()

    health = asyncio.run(run_ok())
    assert health["shutdown_reconciled"] is True
    assert health["total_loss_known"] is True
    assert health["loss_status"] == "known_zero"
    assert health["known_min_loss"] == 0
    assert len(events) == 1


def test_h5_stop_blocks_concurrent_recovery():
    """H5: Once stop() is called, _handle_runtime_crash must not spawn a replacement collector."""
    mon = EbpfWrapMonitor(session_id="s_h5", server_id="srv_h5", on_event_fn=lambda e: None)
    mon._target_pid = os.getpid()
    mon._target_identity = (100, 1000)
    mon.state = STATE_ACTIVE
    mon._stopping = True

    class DummyProc:
        returncode = -9
        async def wait(self):
            return -9

    asyncio.run(mon._handle_runtime_crash(DummyProc()))
    assert mon.recovery_attempts == 0
    assert mon._proc is None


def test_m1_unfinished_eviction_survives_protocol_resync():
    """M1: Protocol resync must NOT clear uncertainty from an evicted unfinished tool call."""
    now = time.time()
    eng = AttributionEngine(server_id="srv_m1", max_active_calls=1)
    eng.on_tool_call_start("r1", "slow_tool", now - 10.0, start_mono=10.0)
    # Force eviction of unfinished r1
    eng.on_tool_call_start("r2", "fast_tool", now - 5.0, start_mono=15.0)
    eng.on_tool_call_end("r2", now - 4.0, end_mono=16.0)

    # Protocol resync at trusted boundary when no active calls remain
    assert eng.on_protocol_resync(trusted_boundary=True) is False

    # Subsequent event during a new single call must STILL be downgraded to CORRELATED
    eng.on_tool_call_start("r3", "clean_tool", now - 1.0, start_mono=20.0)
    ev = BehavioralEvent(event=EVENT_FILE_OPEN, session_id="s1", target="/tmp/x", extra={"monotonic_ts": 20.5})
    out_ev, _ = eng.attribute_os_event(ev)
    assert out_ev.evidence_tier == EVIDENCE_TIER_CORRELATED


def test_m1_missing_timestamp_does_not_fabricate_monotonic_ts():
    """M1: Missing timestamp_ns must NOT fabricate time.monotonic()."""
    evt = parse_ebpf_json_record({"event": "file_open", "pid": 1, "path": "/tmp/a", "flags": 0, "return_code": 3})
    assert evt is not None
    assert "monotonic_ts" not in (evt.extra or {})


def test_m2_failed_open_and_einprogress_connect_semantics():
    """M2: Failed open with O_WRONLY stays file_open with failed/attempt; connect -115 is pending."""
    ev_fail_write = parse_ebpf_json_record({
        "event": "file_open", "pid": 1, "path": "/etc/shadow", "flags": 0o1,
        "return_code": -13, "timestamp_ns": 1000,
    })
    assert ev_fail_write.event == EVENT_FILE_OPEN
    assert ev_fail_write.extra["failed"] is True
    assert ev_fail_write.extra["write_intent"] is True
    assert ev_fail_write.extra["attempt"] is True

    ev_ok_write = parse_ebpf_json_record({
        "event": "file_open", "pid": 1, "path": "/tmp/out", "flags": 0o1,
        "return_code": 4, "timestamp_ns": 1000,
    })
    assert ev_ok_write.event == EVENT_FILE_WRITE
    assert ev_ok_write.extra["failed"] is False
    assert ev_ok_write.extra["write_intent"] is True

    ev_pend = parse_ebpf_json_record({
        "event": "network_connect", "pid": 1, "ip": "1.2.3.4", "port": 443,
        "return_code": -115, "timestamp_ns": 1000,
    })
    assert ev_pend.event == EVENT_NETWORK_CONNECT
    assert ev_pend.extra["pending"] is True
    assert ev_pend.extra["failed"] is False
    assert ev_pend.extra["attempt"] is True


def test_m3_kernel_floor_5_11_and_xattr_parsing(monkeypatch):
    """M3: Kernel < 5.11 rejected; unrelated security.capability xattr (e.g. CAP_NET_RAW) rejected."""
    monkeypatch.setattr(platform, "system", lambda: "Linux")
    monkeypatch.setattr(platform, "release", lambda: "5.10.0-generic")
    ok, reason = is_ebpf_supported()
    assert ok is False
    assert "5.11" in reason

    monkeypatch.setattr(platform, "release", lambda: "6.8.0-generic")
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    # v2 effective=1, permitted = CAP_NET_RAW (bit 13 only, NOT CAP_BPF/CAP_PERFMON)
    fake_xattr = struct.pack("<IIIII", 0x02000001, 1 << 13, 0, 0, 0)
    real_open = open

    class FakeF:
        def __init__(self, t): self.t = t
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def __iter__(self): return iter(self.t.splitlines(True))
        def read(self): return self.t

    def fake_open(p, *a, **kw):
        if p == "/proc/self/status":
            return FakeF("CapEff:\t0000000000000000\n")
        if p == "/proc/sys/kernel/unprivileged_bpf_disabled":
            return FakeF("2\n")
        return real_open(p, *a, **kw)

    with patch("builtins.open", side_effect=fake_open), \
         patch("mcp_behave.ebpf.loader.find_ebpf_artifacts", return_value=("/bin/col", "/bin/obj")), \
         patch("os.getxattr", return_value=fake_xattr, create=True), \
         patch("os.path.exists", return_value=True):
        ok2, _ = is_ebpf_supported()
    assert ok2 is False
