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
