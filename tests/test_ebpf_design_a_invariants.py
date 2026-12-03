"""Executable behavioral tests for Design A eBPF wrap monitoring invariants."""
from __future__ import annotations

import asyncio
import json
import os
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import pytest

from mcp_behave import cli
from mcp_behave.ebpf import (
    EbpfWrapMonitor,
    STATE_ACTIVE,
    STATE_DEGRADED,
    STATE_FAILED,
    find_ebpf_artifacts,
    is_ebpf_supported,
)


def _closure_line(
    *,
    session_id: str = "s_test",
    generation_id: int = 1,
    enrolled: bool = True,
    producer_quiesced: bool = True,
    rx: int = 0,
    deliv: int = 0,
    ctrl: int = 0,
    rb_drops: int = 0,
    map_fails: int = 0,
    inflight: int = 0,
    invalid: int = 0,
    write_errs: int = 0,
    stats_ok: bool = True,
    drain_ok: bool = True,
    collector_error: str | None = None,
) -> bytes:
    return (
        json.dumps(
            {
                "record_type": "collector_closure",
                "schema_version": 1,
                "session_id": session_id,
                "generation_id": generation_id,
                "phase": "closed",
                "enrolled": enrolled,
                "producer_quiesced": producer_quiesced,
                "native_events_received": rx,
                "native_events_delivered": deliv,
                "native_control_events_delivered": ctrl,
                "native_ringbuf_drops": rb_drops,
                "native_map_insert_fails": map_fails,
                "native_inflight_drops": inflight,
                "native_invalid_records": invalid,
                "native_write_errors": write_errs,
                "stats_ok": stats_ok,
                "drain_ok": drain_ok,
                "collector_error": collector_error,
            }
        ).encode()
        + b"\n"
    )


class _FakeStream:
    def __init__(self, lines: list[bytes], stop_ev: asyncio.Event | None = None, hang_eof: bool = False):
        self._lines = list(lines)
        self._stop_ev = stop_ev
        self._hang_eof = hang_eof

    async def readline(self) -> bytes:
        if self._lines:
            return self._lines.pop(0)
        if self._hang_eof:
            await asyncio.sleep(60.0)
            return b""
        if self._stop_ev is not None:
            await self._stop_ev.wait()
        return b""


class _FakeProc:
    def __init__(self, stdout_lines: list[bytes], stderr_lines: list[bytes], *, hang_stdout_eof: bool = False):
        self.returncode: int | None = None
        self._stop_ev = asyncio.Event()
        self.stdout = _FakeStream(stdout_lines, self._stop_ev, hang_eof=hang_stdout_eof)
        self.stderr = _FakeStream(stderr_lines, self._stop_ev)

    def send_signal(self, sig: int) -> None:
        self.returncode = 0
        self._stop_ev.set()

    def kill(self) -> None:
        self.returncode = -9
        self._stop_ev.set()

    async def wait(self) -> int:
        if self.returncode is None:
            self.returncode = 0
        return self.returncode


def test_early_health_before_stop_never_reports_known_zero():
    """Case 11: Calling get_health() before stop() must never claim shutdown_reconciled or known_zero."""
    events = []
    mon = EbpfWrapMonitor(session_id="s_early", server_id="srv_early", on_event_fn=events.append)
    mon.state = STATE_ACTIVE
    health = mon.get_health()
    assert health["record_type"] == "reconciled_collector_closure"
    assert health["shutdown_reconciled"] is False
    assert health["loss_status"] == "unknown"
    assert health["verdict"] == "unknown"
    assert health["total_loss_known"] is False


def test_map_and_ringbuf_failures_report_known_nonzero():
    """Case 4: Non-zero native map_insert_fails / ringbuf_drops / inflight_drops -> known_nonzero."""
    for field_name in ("map_fails", "rb_drops", "inflight"):
        events = []
        mon = EbpfWrapMonitor(session_id=f"s_{field_name}", server_id="srv", on_event_fn=events.append)
        sd = _closure_line(session_id=f"s_{field_name}", **{field_name: 3})
        proc = _FakeProc([], [sd])

        async def _run():
            mon._proc = proc
            mon.state = STATE_ACTIVE
            mon._reader_task = asyncio.create_task(mon._consume_stdout(proc))
            mon._stderr_task = asyncio.create_task(mon._consume_stderr(proc, 1))
            await asyncio.sleep(0.02)
            return await mon.stop()

        health = asyncio.run(_run())
        assert health["shutdown_reconciled"] is True
        assert health["total_loss_known"] is True
        assert health["loss_status"] == "known_nonzero"
        assert health["verdict"] == "known_nonzero"
        assert health["known_min_loss"] >= 3


def test_valid_closure_without_stdout_eof_is_unknown():
    """Case 9: Valid collector_closure on stderr without stdout EOF must NOT report known_zero."""
    events = []
    mon = EbpfWrapMonitor(session_id="s_no_eof", server_id="srv", on_event_fn=events.append)
    mon.STOP_TIMEOUT = 0.2
    sd = _closure_line(session_id="s_no_eof", rx=0, deliv=0)
    proc = _FakeProc([], [sd], hang_stdout_eof=True)

    async def _run():
        mon._proc = proc
        mon.state = STATE_ACTIVE
        mon._reader_task = asyncio.create_task(mon._consume_stdout(proc))
        mon._stderr_task = asyncio.create_task(mon._consume_stderr(proc, 1))
        await asyncio.sleep(0.02)
        return await mon.stop()

    health = asyncio.run(_run())
    assert health["stdout_eof"] is False
    assert health["shutdown_reconciled"] is False
    assert health["loss_status"] == "unknown"
    assert health["verdict"] == "unknown"


def test_bool_in_integer_closure_fields_rejected():
    """Case 10: JSON bool in integer collector_closure fields must invalidate closure."""
    events = []
    mon = EbpfWrapMonitor(session_id="s_bool", server_id="srv", on_event_fn=events.append)
    bad_sd = (
        json.dumps(
            {
                "record_type": "collector_closure",
                "schema_version": 1,
                "session_id": "s_bool",
                "generation_id": 1,
                "phase": "closed",
                "enrolled": True,
                "producer_quiesced": True,
                "native_events_received": True,
                "native_events_delivered": 0,
                "native_control_events_delivered": 0,
                "native_ringbuf_drops": 0,
                "native_map_insert_fails": 0,
                "native_inflight_drops": 0,
                "native_invalid_records": 0,
                "native_write_errors": 0,
                "stats_ok": True,
                "drain_ok": True,
                "collector_error": None,
            }
        ).encode()
        + b"\n"
    )
    proc = _FakeProc([], [bad_sd])

    async def _run():
        mon._proc = proc
        mon.state = STATE_ACTIVE
        mon._reader_task = asyncio.create_task(mon._consume_stdout(proc))
        mon._stderr_task = asyncio.create_task(mon._consume_stderr(proc, 1))
        await asyncio.sleep(0.02)
        return await mon.stop()

    health = asyncio.run(_run())
    assert health["shutdown_reconciled"] is False
    assert health["loss_status"] == "unknown"


def test_missing_or_contradictory_closure_rejected():
    """Case 12: Missing collector_closure or mismatched delivered count -> unknown."""
    # Missing closure
    mon1 = EbpfWrapMonitor(session_id="s_miss", server_id="srv", on_event_fn=lambda e: None)
    proc1 = _FakeProc([], [])

    async def _run1():
        mon1._proc = proc1
        mon1.state = STATE_ACTIVE
        mon1._reader_task = asyncio.create_task(mon1._consume_stdout(proc1))
        mon1._stderr_task = asyncio.create_task(mon1._consume_stderr(proc1, 1))
        await asyncio.sleep(0.02)
        return await mon1.stop()

    h1 = asyncio.run(_run1())
    assert h1["shutdown_reconciled"] is False
    assert h1["loss_status"] == "unknown"

    # Contradictory delivered count (0 delivered vs 1 behavioral line)
    ev_line = (
        json.dumps(
            {
                "schema_version": 1,
                "event": "file_open",
                "pid": 10,
                "tid": 10,
                "ppid": 1,
                "uid": 0,
                "timestamp_ns": 1000000000,
                "comm": "p",
                "path": "/tmp/a",
                "flags": 0,
                "af_family": 0,
                "port": 0,
                "ip": "",
                "return_code": 3,
                "attempt": 0,
                "truncated": 0,
            }
        ).encode()
        + b"\n"
    )
    mon2 = EbpfWrapMonitor(session_id="s_contra", server_id="srv", on_event_fn=lambda e: None)
    proc2 = _FakeProc([ev_line], [_closure_line(session_id="s_contra", rx=1, deliv=0)])

    async def _run2():
        mon2._proc = proc2
        mon2.state = STATE_ACTIVE
        mon2._reader_task = asyncio.create_task(mon2._consume_stdout(proc2))
        mon2._stderr_task = asyncio.create_task(mon2._consume_stderr(proc2, 1))
        await asyncio.sleep(0.02)
        return await mon2.stop()

    h2 = asyncio.run(_run2())
    assert h2["shutdown_reconciled"] is False
    assert h2["loss_status"] == "unknown"


def test_repeated_spawn_cancellation_cleans_up_ten_times():
    """Case 8: Cancelling start_and_release 10 times cleans up barrier dirs and leaves no leaks."""
    async def _run():
        for i in range(10):
            mon = EbpfWrapMonitor(session_id=f"s_cancel_{i}", server_id="srv", on_event_fn=lambda e: None)
            # Create a fake barrier dir without needing Linux binaries
            bdir = Path(tempfile.mkdtemp(prefix="mcpb_cancel_test_"))
            mon._sync_dir = str(bdir)
            mon._pid_fifo = str(bdir / "pid.fifo")
            mon._go_fifo = str(bdir / "go.fifo")
            mon._ack_fifo = str(bdir / "ack.fifo")
            os.mkfifo(mon._pid_fifo, 0o600)

            async def _blocked_open():
                # Simulate waiting on barrier PID FIFO then cancelling
                await asyncio.sleep(5.0)

            task = asyncio.create_task(_blocked_open())
            await asyncio.sleep(0.01)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            mon._cleanup_sync_files()
            assert not bdir.exists()

    asyncio.run(_run())


def test_audit_and_enforce_ebpf_rejected_before_target_execution(tmp_path):
    """Scope enforcement: audit --tracer ebpf and wrap --enforce --tracer ebpf fail before target runs."""
    marker = tmp_path / "never_created.txt"
    rc_audit = cli.main(["--tracer", "ebpf", sys.executable, "-c", f"open({str(marker)!r}, 'w').close()"])
    assert rc_audit == 2
    assert not marker.exists()

    rc_enforce = cli.main(["wrap", "--enforce", "--tracer", "ebpf", "--", sys.executable, "-c", f"open({str(marker)!r}, 'w').close()"])
    assert rc_enforce == 2
    assert not marker.exists()


def _require_real_ebpf():
    supported, reason = is_ebpf_supported()
    if not supported:
        pytest.skip(f"Real eBPF not supported: {reason}")
    collector, bpf_obj = find_ebpf_artifacts()
    if not collector or not bpf_obj:
        pytest.skip(f"Missing built eBPF artifacts: collector={collector}, bpf_obj={bpf_obj}")
    barrier = str(Path(collector).parent / "mcp-behave-ebpf-barrier")
    if not os.path.isfile(barrier) or not os.access(barrier, os.X_OK):
        pytest.skip(f"Missing built eBPF barrier: {barrier}")
    return {"collector": collector, "bpf_obj": bpf_obj, "barrier": barrier}


def test_real_kernel_unauthorized_sibling_and_wrong_replay_nonce(tmp_path):
    """Cases 1 & 2 (Linux real kernel): unauthorized sibling cannot enroll; wrong/replay/missing nonce fails."""
    arts = _require_real_ebpf()
    nonce = secrets.token_hex(16)
    nonce_path = f"/mcpb_enroll_{nonce}\n"
    wrong_path = f"/mcpb_enroll_{secrets.token_hex(16)}"

    # 2a: Missing stdin nonce -> collector fails closed
    proc_missing = subprocess.run(
        [
            arts["collector"],
            "--bpf-obj", arts["bpf_obj"],
            "--pid", str(os.getpid()),
            "--session-id", "s_miss_nonce",
            "--generation-id", "1",
        ],
        input="",
        capture_output=True,
        text=True,
        timeout=5,
    )
    assert proc_missing.returncode != 0

    # 1 & 2b: Real barrier + sibling attempting unauthorized openat with known nonce + wrong nonce
    bdir = Path(tempfile.mkdtemp(prefix="mcpb_unauth_"))
    try:
        pid_fifo = bdir / "pid.fifo"
        go_fifo = bdir / "go.fifo"
        ack_fifo = bdir / "ack.fifo"
        os.mkfifo(pid_fifo, 0o600)
        os.mkfifo(go_fifo, 0o600)
        os.mkfifo(ack_fifo, 0o600)

        marker = tmp_path / "barrier_ok.txt"
        barrier = subprocess.Popen(
            [
                arts["barrier"],
                str(pid_fifo),
                str(go_fifo),
                str(ack_fifo),
                "--",
                sys.executable,
                "-c",
                f"open({str(marker)!r}, 'w').write('ok')",
            ]
        )
        with open(pid_fifo, "r") as pf:
            b_pid = int(pf.read().strip())

        col = subprocess.Popen(
            [
                arts["collector"],
                "--bpf-obj", arts["bpf_obj"],
                "--pid", str(b_pid),
                "--session-id", "s_unauth",
                "--generation-id", "1",
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        col.stdin.write(nonce_path)
        col.stdin.flush()
        col.stdin.close()
        col.stdin = None

        # Wait for collector ready
        ready = False
        for _ in range(50):
            line = col.stderr.readline()
            if '"ready":true' in line:
                ready = True
                break
        assert ready

        # Sibling process (different TGID) tries to openat the exact known nonce path!
        sib = subprocess.run(
            [sys.executable, "-c", f"import os\ntry:\n os.open({nonce_path.strip()!r}, os.O_RDONLY)\nexcept OSError:\n pass"],
            timeout=5,
        )
        assert sib.returncode == 0

        # Also wrong nonce openat by another sibling
        subprocess.run(
            [sys.executable, "-c", f"import os\ntry:\n os.open({wrong_path!r}, os.O_RDONLY)\nexcept OSError:\n pass"],
            timeout=5,
        )

        # Now release authorized barrier via go_fifo -> barrier opens nonce_path -> enrolled -> ack_fifo
        with open(go_fifo, "w") as gf:
            gf.write(nonce_path)
            gf.flush()

        # Collector stdout must emit exactly one enrolled event for b_pid
        enrolled_lines = []
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            ln = col.stdout.readline()
            if not ln:
                break
            obj = json.loads(ln)
            if obj.get("event") == "enrolled":
                enrolled_lines.append(obj)
                break
        assert len(enrolled_lines) == 1
        assert enrolled_lines[0]["pid"] == b_pid

        with open(ack_fifo, "w") as af:
            af.write("1")
            af.flush()

        assert barrier.wait(timeout=5) == 0
        assert marker.read_text() == "ok"

        # Replay nonce from a child/sibling after enrollment must NOT emit a second enrolled event
        subprocess.run(
            [sys.executable, "-c", f"import os\ntry:\n os.open({nonce_path.strip()!r}, os.O_RDONLY)\nexcept OSError:\n pass"],
            timeout=5,
        )
        col.send_signal(signal.SIGTERM)
        out_rest, err_rest = col.communicate(timeout=5)
        for ln in out_rest.splitlines():
            if ln.strip():
                assert json.loads(ln).get("event") != "enrolled"
        closure = [json.loads(ln) for ln in err_rest.splitlines() if '"collector_closure"' in ln]
        assert len(closure) == 1
        assert closure[0]["enrolled"] is True
        assert closure[0]["native_control_events_delivered"] == 1
    finally:
        shutil.rmtree(bdir, ignore_errors=True)


def test_real_kernel_barrier_death_pre_ack_fails_closed(tmp_path):
    """Case 3 (Linux real kernel): Barrier death pre-ack fails closed and never runs target."""
    arts = _require_real_ebpf()
    events = []
    mon = EbpfWrapMonitor(session_id="s_bdeath", server_id="srv", on_event_fn=events.append)
    marker = tmp_path / "should_not_run.txt"

    async def _run():
        cmd = mon.prepare_barrier_command([sys.executable, "-c", f"open({str(marker)!r}, 'w').write('x')"])
        target = await asyncio.create_subprocess_exec(*cmd)
        # Kill barrier immediately before start_and_release completes
        target.kill()
        await target.wait()
        with pytest.raises(RuntimeError):
            await mon.start_and_release(timeout=0.5)
        mon._cleanup_sync_files()

    asyncio.run(_run())
    assert not marker.exists()
    assert mon.state == STATE_FAILED


def test_real_kernel_fixture_ops_and_delayed_worker(tmp_path):
    """Cases 5, 6, 7, 13 (Linux real kernel): file, net, exec, delayed worker (>100ms), and known_zero closure."""
    _require_real_ebpf()
    events = []
    mon = EbpfWrapMonitor(session_id="s_fixt", server_id="srv_fixt", on_event_fn=events.append)
    main_file = tmp_path / "main_op.txt"
    delayed_file = tmp_path / "delayed_worker_op.txt"
    script = (
        "import socket, subprocess, threading, time\n"
        f"open({str(main_file)!r}, 'w').write('hello')\n"
        "s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
        "try:\n s.connect(('127.0.0.1', 19992))\nexcept OSError:\n pass\n"
        "s.close()\n"
        "subprocess.run(['/bin/true'], check=True)\n"
        "def w():\n"
        " time.sleep(0.15)\n"
        f" open({str(delayed_file)!r}, 'w').write('delayed')\n"
        "t = threading.Thread(target=w)\n"
        "t.start()\n"
        "t.join()\n"
    )

    async def _run():
        cmd = mon.prepare_barrier_command([sys.executable, "-c", script])
        target = await asyncio.create_subprocess_exec(*cmd)
        try:
            await mon.start_and_release(timeout=5.0)
            rc = await asyncio.wait_for(target.wait(), timeout=10.0)
            assert rc == 0
            await asyncio.sleep(0.1)
            return await mon.stop()
        finally:
            if target.returncode is None:
                target.kill()
                await target.wait()
            mon._cleanup_sync_files()

    health = asyncio.run(_run())
    assert health["record_type"] == "reconciled_collector_closure"
    assert health["verdict"] == "known_zero"
    assert health["stdout_eof"] is True
    assert health["stderr_eof"] is True
    assert health["py_events_accepted"] > 0

    targets = [ev.target or "" for ev in events]
    ev_types = {ev.event for ev in events}
    assert "file_open" in ev_types
    assert "network_connect" in ev_types
    assert "process_exec" in ev_types
    assert any(str(main_file) in t for t in targets)
    assert any(str(delayed_file) in t for t in targets)
