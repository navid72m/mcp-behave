"""Executable behavioral tests for Design A eBPF wrap monitoring invariants."""
from __future__ import annotations

import asyncio
import json
import os
import secrets
import select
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
    barrier = col = None
    pid_rd = None
    try:
        pid_fifo = bdir / "pid.fifo"
        go_fifo = bdir / "go.fifo"
        ack_fifo = bdir / "ack.fifo"
        os.mkfifo(pid_fifo, 0o600)
        os.mkfifo(go_fifo, 0o600)
        os.mkfifo(ack_fifo, 0o600)

        pid_rd = os.open(pid_fifo, os.O_RDONLY | os.O_NONBLOCK)

        def read_pid_frame():
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                if select.select([pid_rd], [], [], .05)[0]:
                    frame = os.read(pid_rd, 64)
                    if frame:
                        return frame.strip()
                    # A writer can close after announcing the PID. The barrier
                    # opens a new writer when it actually consumes the ACK.
                    time.sleep(.005)
            pytest.fail("native barrier did not send its PID frame or release receipt")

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
        b_pid = int(read_pid_frame())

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
            af.write("1\n")
            af.flush()

        assert read_pid_frame() == f"released {b_pid}".encode()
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
        if pid_rd is not None:
            os.close(pid_rd)
        for proc in (barrier, col):
            if proc is not None:
                if proc.poll() is None:
                    proc.kill()
                proc.communicate(timeout=5)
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
        with pytest.raises((RuntimeError, ProcessLookupError)):
            await mon.start_and_release(timeout=0.5, barrier_proc=target)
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
            await mon.start_and_release(timeout=5.0, barrier_proc=target)
            rc = await asyncio.wait_for(target.wait(), timeout=10.0)
            assert rc == 0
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


@pytest.mark.parametrize("mode", ["concurrent_exit", "nonleader_exec", "multithreaded_fork"])
def test_real_kernel_native_lifetimes(tmp_path, mode):
    _require_real_ebpf()
    from tests.ebpf_m7_identity_validation import C_LIFECYCLE_PROG, run_ebpf_case

    source = tmp_path / "lifetime.c"
    source.write_text(C_LIFECYCLE_PROG)
    program = tmp_path / "lifetime"
    subprocess.run(["cc", "-pthread", str(source), "-o", str(program)], check=True)
    map_probe = None
    if mode == "concurrent_exit" and os.geteuid() == 0:
        probe_source = Path(__file__).parent / "fixtures/ebpf_membership_probe.c"
        map_probe = tmp_path / "membership"
        subprocess.run(["cc", str(probe_source), "-lbpf", "-o", str(map_probe)], check=True)
    evidence = run_ebpf_case(program, mode, tmp_path, map_probe=map_probe)
    assert evidence["rc"] == 0
    assert evidence["health"]["verdict"] == "known_zero"
    observed = {(row["event"], row["path"]) for row in evidence["events"]}
    if mode == "concurrent_exit":
        for i in range(8):
            assert ("file_write", str(tmp_path / f"worker_{i}")) in observed
        exits = [row for row in evidence["events"] if row["event"] == "process_exit"]
        exec_pids = [row["pid"] for row in evidence["events"]
                     if (row["event"], row["path"]) == ("process_exec", str(program))]
        # Native behavioral records use kernel TGIDs, including in a PID namespace.
        assert len(exec_pids) == 1
        assert [row["pid"] for row in exits] == exec_pids
        if map_probe is not None:
            assert evidence["membership_retired"] is True
    elif mode == "nonleader_exec":
        assert ("file_write", str(tmp_path / "after_nonleader_exec.txt")) in observed
        assert ("process_exec", "/bin/sh") in observed
    else:
        assert ("file_write", str(tmp_path / "fork_child_marker.txt")) in observed
        assert ("file_write", str(tmp_path / "fork_parent_after.txt")) in observed


def test_real_kernel_collector_rejects_nonbarrier_before_attachment(tmp_path):
    arts = _require_real_ebpf()
    with subprocess.Popen([sys.executable, "-c", "import time; time.sleep(10)"]) as unrelated:
        try:
            result = subprocess.run(
                [arts["collector"], "--bpf-obj", arts["bpf_obj"], "--pid", str(unrelated.pid)],
                input="/mcpb_enroll_" + "1" * 32 + "\n",
                capture_output=True,
                text=True,
                timeout=5,
            )
            assert result.returncode != 0
            assert "expected live same-parent native barrier" in result.stderr
            assert not result.stdout
        finally:
            unrelated.terminate()
            unrelated.wait(timeout=5)
