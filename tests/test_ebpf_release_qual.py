"""Phase B & C release-qualification regression tests."""

import asyncio
import os
import platform
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

from mcp_behave.ebpf.loader import find_ebpf_artifacts, is_ebpf_supported
from mcp_behave.ebpf.wrap_monitor import EbpfWrapMonitor, STATE_FAILED


def test_recovery_rejects_missing_initial_identity():
    """Recovery must never reattach when _target_identity could not be captured at startup."""
    events = []
    mon = EbpfWrapMonitor(session_id="s1", server_id="srv1", on_event_fn=events.append)
    mon._target_pid = os.getpid()
    mon._target_identity = None
    mon.state = "ACTIVE"

    class DummyProc:
        returncode = -9
        async def wait(self):
            return -9

    asyncio.run(mon._handle_runtime_crash(DummyProc()))
    assert mon.state == STATE_FAILED
    assert mon.recovery_attempts == 0
    assert mon.historical_coverage_degraded is True
    assert mon.recovered_scope_uncertain is True


def test_is_ebpf_supported_recognizes_cap_eff(monkeypatch):
    """Non-root Python process with CAP_BPF+CAP_PERFMON in CapEff is recognized."""
    monkeypatch.setattr(platform, "system", lambda: "Linux")
    monkeypatch.setattr(platform, "release", lambda: "6.8.0-generic")
    monkeypatch.setattr(os, "geteuid", lambda: 1000)

    # CAP_BPF (39) | CAP_PERFMON (38) = 0xc000000000
    status_content = "Name:\tpython3\nCapEff:\t000000c000000000\n"
    real_open = open

    class FakeFile:
        def __init__(self, text):
            self._text = text
        def __enter__(self):
            return self
        def __exit__(self, *a):
            return False
        def __iter__(self):
            return iter(self._text.splitlines(True))
        def read(self):
            return self._text

    def fake_open(path, *args, **kwargs):
        if path == "/proc/self/status":
            return FakeFile(status_content)
        return real_open(path, *args, **kwargs)

    with patch("builtins.open", side_effect=fake_open), patch("os.path.exists", return_value=True):
        ok, _ = is_ebpf_supported()
    assert ok is True


@pytest.mark.skipif(platform.system() != "Linux", reason="Linux eBPF collector binary test")
def test_collector_rejects_symlink_and_world_writable_bpf_obj(tmp_path):
    """collector.c must reject symlinked and group/world-writable --bpf-obj files."""
    col_bin, bpf_obj = find_ebpf_artifacts()
    if not col_bin or not bpf_obj:
        pytest.skip("Built eBPF artifacts not present")

    sym = tmp_path / "sym.bpf.o"
    sym.symlink_to(bpf_obj)
    r_sym = subprocess.run([col_bin, "--bpf-obj", str(sym), "--pid", str(os.getpid())], capture_output=True, text=True)
    assert r_sym.returncode != 0

    ww = tmp_path / "ww.bpf.o"
    ww.write_bytes(Path(bpf_obj).read_bytes())
    os.chmod(ww, 0o666)
    r_ww = subprocess.run([col_bin, "--bpf-obj", str(ww), "--pid", str(os.getpid())], capture_output=True, text=True)
    assert r_ww.returncode != 0
    assert "untrusted" in r_ww.stderr.lower() or "permission denied" in r_ww.stderr.lower()


def test_malformed_telemetry_marks_nonzero_loss():
    """Malformed NDJSON lines from collector must increment invalid_records and never report known_zero."""
    events = []
    mon = EbpfWrapMonitor(session_id="s2", server_id="srv2", on_event_fn=events.append)

    class FakeStdout:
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

    class FakeProc:
        returncode = None
        stdout = FakeStdout([b"not-valid-json\n", b"{truncated\n"], stop_ev)
        stderr = FakeStdout([b'{"shutdown":true,"generation_id":1,"events_received":0,"events_delivered":0,"ringbuf_drops":0,"map_insert_fails":0,"inflight_drops":0,"invalid_records":0,"write_errors":0,"stats_ok":true,"drain_ok":true}\n'], stop_ev)
        def send_signal(self, sig):
            self.returncode = 0
            stop_ev.set()
        async def wait(self):
            return 0

    async def run():
        mon._proc = FakeProc()
        mon.state = "ACTIVE"
        mon._reader_task = asyncio.create_task(mon._consume_stdout(mon._proc))
        mon._stderr_task = asyncio.create_task(mon._consume_stderr(mon._proc, 1))
        await asyncio.sleep(0.05)
        return await mon.stop()

    health = asyncio.run(run())
    assert health["invalid_records"] == 2
    assert health["loss_status"] == "known_nonzero"


def test_recovery_budget_exhaustion_stops_retrying():
    """Exceeding max_recoveries must transition to STATE_FAILED without infinite loops."""
    events = []
    mon = EbpfWrapMonitor(session_id="s3", server_id="srv3", on_event_fn=events.append, max_recoveries=1)
    mon._target_pid = os.getpid()
    mon._target_identity = (12345, 1000)
    mon.recovery_attempts = 1  # Already exhausted
    mon.state = "ACTIVE"

    class DummyProc:
        returncode = -15
        async def wait(self):
            return -15

    asyncio.run(mon._handle_runtime_crash(DummyProc()))
    assert mon.state == STATE_FAILED
    assert mon.recovery_attempts == 1
    assert mon.historical_coverage_degraded is True
    assert len(mon.observation_gaps) == 1

