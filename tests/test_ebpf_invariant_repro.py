"""Phase A: Reproduction tests for the 4 high-severity security invariant defects."""

import asyncio
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from mcp_behave.ebpf.loader import EbpfCollector
from mcp_behave.ebpf.wrap_monitor import EbpfWrapMonitor, STATE_ACTIVE


def test_repro_c_spawn_collector_cancellation_orphans_subprocess(tmp_path, monkeypatch):
    """Phase C repro: cancelling _spawn_collector during readiness must reap the subprocess."""
    pid_file = tmp_path / "col.pid"
    fake_col = tmp_path / "fake_col.py"
    fake_col.write_text(
        "import os, sys, time\n"
        f"open({repr(str(pid_file))}, 'w').write(str(os.getpid()))\n"
        "time.sleep(30)\n"
    )
    wrapper = tmp_path / "mcp-behave-ebpf-collector"
    wrapper.write_text(f"#!/bin/sh\nexec {sys.executable} {fake_col} \"$@\"\n")
    os.chmod(wrapper, 0o755)
    fake_obj = tmp_path / "mcp_behave.bpf.o"
    fake_obj.write_bytes(b"\x7fELF")

    mon = EbpfWrapMonitor(session_id="s_c", server_id="srv_c", on_event_fn=lambda e: None)
    mon._collector_bin = str(wrapper)
    mon._bpf_obj = str(fake_obj)

    async def run():
        task = asyncio.create_task(mon._spawn_collector([os.getpid()]))
        for _ in range(150):
            if pid_file.exists() and pid_file.read_text().strip().isdigit():
                break
            await asyncio.sleep(0.02)
        assert pid_file.exists() and pid_file.read_text().strip().isdigit(), "fake collector did not start"
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(run())
    col_pid = int(pid_file.read_text().strip())
    # Give OS a moment; if orphaned, process will still exist
    alive = True
    try:
        os.kill(col_pid, 0)
    except OSError:
        alive = False
    if alive:
        try:
            os.kill(col_pid, 9)
        except OSError:
            pass
    assert not alive, f"Collector PID {col_pid} was orphaned on _spawn_collector cancellation!"


def test_repro_d_stderr_before_stdout_misclassified_as_unknown():
    """Phase D repro: valid stderr shutdown arriving before final stdout event must yield known_zero."""
    events = []
    mon = EbpfWrapMonitor(session_id="s_d1", server_id="srv_d1", on_event_fn=events.append)

    ev_line = json.dumps({
        "schema_version": 1, "event": "file_open", "pid": 10, "tid": 10,
        "ppid": 1, "uid": 0, "timestamp_ns": 1000000000, "comm": "p",
        "path": "/tmp/a", "flags": 0, "af_family": 0, "port": 0, "ip": "",
        "return_code": 3, "attempt": 0, "truncated": 0,
    }).encode() + b"\n"
    sd_line = json.dumps({
        "record_type": "collector_closure",
        "schema_version": 1,
        "session_id": "s_d1",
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

    class DelayedStdout:
        def __init__(self):
            self._sent = False
            self._stop = asyncio.Event()
        async def readline(self):
            if not self._sent:
                await asyncio.sleep(0.08)  # Arrives AFTER stderr shutdown line!
                self._sent = True
                return ev_line
            await self._stop.wait()
            return b""

    class FastStderr:
        def __init__(self):
            self._sent = False
            self._stop = asyncio.Event()
        async def readline(self):
            if not self._sent:
                self._sent = True
                return sd_line
            await self._stop.wait()
            return b""

    class FakeProc:
        returncode = None
        stdout = DelayedStdout()
        stderr = FastStderr()
        def send_signal(self, sig):
            self.returncode = 0
            self.stdout._stop.set()
            self.stderr._stop.set()
        async def wait(self):
            return 0

    async def run():
        mon._proc = FakeProc()
        mon.state = STATE_ACTIVE
        mon._reader_task = asyncio.create_task(mon._consume_stdout(mon._proc))
        mon._stderr_task = asyncio.create_task(mon._consume_stderr(mon._proc, 1))
        await asyncio.sleep(0.02)  # stderr already processed before stdout delivers ev_line!
        return await mon.stop()

    health = asyncio.run(run())
    assert health["shutdown_reconciled"] is True
    assert health["total_loss_known"] is True
    assert health["loss_status"] == "known_zero"


def test_repro_e_audit_collector_passes_out_file_as_nonroot(tmp_path, monkeypatch):
    """Phase E repro: EbpfCollector.start() must use '--out -' so non-root collector does not reject '--out <file>'."""
    captured_cmds = []

    class FakeProc:
        returncode = None
        def __init__(self, cmd):
            captured_cmds.append(cmd)
            self.stderr = self
            self.stdout = self
        def readline(self):
            return '{"ready":true,"pid":123,"programs":7}\n'
        def poll(self):
            return None

    monkeypatch.setattr("mcp_behave.ebpf.loader.is_ebpf_supported", lambda: (True, "ok"))
    monkeypatch.setattr("mcp_behave.ebpf.loader.find_ebpf_artifacts", lambda: ("/usr/local/bin/col", "/etc/mcp-behave/ebpf/mcp_behave.bpf.o"))
    monkeypatch.setattr(os, "geteuid", lambda: 1000, raising=False)
    monkeypatch.setattr(subprocess, "Popen", lambda cmd, **kw: FakeProc(cmd))

    col = EbpfCollector(raw_jsonl_path=str(tmp_path / "out.jsonl"))
    col.start(target_pid=123)
    assert captured_cmds, "Popen not called"
    cmd = captured_cmds[0]
    out_idx = cmd.index("--out")
    assert cmd[out_idx + 1] == "-", f"Non-root audit passed forbidden --out {cmd[out_idx + 1]}"


def test_repro_d_soak_harness_rejects_session_end_without_final_collector_health():
    """Phase D: soak harness must NOT pass when os_tracing lacks final shutdown_reconciled/loss_status/events_received."""
    soak_src = Path(__file__).resolve().parent.parent / "benchmarks" / "soak_ebpf_m7_2h_mixed.py"
    text = soak_src.read_text(encoding="utf-8")
    # Ensure the old optional `if "shutdown_reconciled" in final_tr` pattern is gone
    assert 'if "shutdown_reconciled" in final_tr' not in text
    assert 'final_tr.get("shutdown_reconciled") is not True' in text
    assert 'final_tr.get("loss_status") != "known_zero"' in text

