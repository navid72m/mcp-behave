"""M5 remediation regression tests for benchmarks/soak_ebpf_m7_2h_mixed.py."""
from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

import pytest

from benchmarks.soak_ebpf_m7_2h_mixed import SoakConfig, run_mixed_soak


def _write_fake_proxy(tmp_path: Path, code: str, name: str = "fake_proxy.py") -> Path:
    p = tmp_path / name
    p.write_text(code, encoding="utf-8")
    return p


def _make_cmd_builder(proxy_script: Path):
    def _builder(state_dir: str, srv_path: str) -> list[str]:
        return [sys.executable, str(proxy_script), state_dir, srv_path]
    return _builder


BASE_FAKE_PROXY = """
import json, os, sys, time

state_dir = sys.argv[1]
sess_dir = os.path.join(state_dir, "sessions")
os.makedirs(sess_dir, exist_ok=True)
sess_file = os.path.join(sess_dir, "test_session.jsonl")

def emit_event(kind, payload):
    with open(sess_file, "a", encoding="utf-8") as f:
        f.write(json.dumps({"kind": kind, "payload": payload, "session_id": "s1", "timestamp": time.time(), **payload}) + "\\n")
        f.flush()

emit_event("session_start", {"session_id": "s1"})
emit_event("os_tracing", {"status": "active", "reason": "ebpf_ready", "backend": "ebpf"})

MODE = os.environ.get("FAKE_PROXY_MODE", "ok")
if MODE == "exit_before_init":
    sys.stderr.write("fatal: simulated startup failure\\n")
    sys.stderr.flush()
    sys.exit(3)

if MODE == "large_stderr":
    # Write >4 MiB across many lines AND a 2 MiB single line without newlines
    chunk_line = "E" * 200 + "\\n"
    for _ in range(11000):
        sys.stderr.write(chunk_line)
    sys.stderr.write("X" * (2 * 1024 * 1024) + "\\n")
    sys.stderr.flush()

if MODE == "ignore_shutdown":
    import signal
    signal.signal(signal.SIGTERM, lambda *a: None)

def emit_closure():
    emit_event("os_tracing", {
        "record_type": "reconciled_collector_closure",
        "status": "active",
        "session_id": "s1",
        "phase": "closed",
        "schema_version": 1,
        "generation_id": 1,
        "collector_rc": 0,
        "target_pid": 123,
        "target_start_ns": 10,
        "release_confirmed": True,
        "cleanup_complete": True,
        "producer_quiesced": True,
        "collector_error": None,
        "control_reconciled": True,
        "native_control_events_delivered": 1,
        "py_control_events_accepted": 1,
        "historical_coverage_degraded": False,
        "observation_gaps": [],
        "ringbuf_drops": 0,
        "map_insert_fails": 0,
        "inflight_drops": 0,
        "invalid_records": 0,
        "write_errors": 0,
        "py_json_parse_errors": 0,
        "py_unknown_records": 0,
        "transport_gap_events": 0,
        "backend": "ebpf",
        "verdict": "known_zero",
        "shutdown_reconciled": True,
        "stdout_eof": True,
        "stderr_eof": True,
        "stats_ok": True,
        "drain_ok": True,
        "loss_status": "known_zero",
        "total_loss_known": True,
        "known_min_loss": 0,
        "py_events_accepted": max(1, calls_seen),
        "events_received": max(1, calls_seen),
        "events_delivered": True if MODE == "bool_counts" else max(1, calls_seen),
    })

calls_seen = 0
if MODE == "early_closure":
    emit_closure()
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    req = json.loads(line)
    mid = req.get("id")
    m = req.get("method")
    if m == "initialize":
        resp = {"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}, "serverInfo": {"name": "fake", "version": "1"}}}
    elif m == "tools/list":
        resp = {"jsonrpc": "2.0", "id": mid, "result": {"tools": [
            {"name": "file_rw", "inputSchema": {"type": "object"}},
            {"name": "net_local", "inputSchema": {"type": "object"}},
            {"name": "subproc_true", "inputSchema": {"type": "object"}},
            {"name": "delayed_worker", "inputSchema": {"type": "object"}},
        ]}}
    elif m == "tools/call":
        calls_seen += 1
        tname = (req.get("params") or {}).get("name")
        if tname == "file_rw":
            emit_event("file_write", {"target": os.path.join(os.path.dirname(sys.argv[2]), "work.txt")})
            emit_event("file_open", {"target": os.path.join(os.path.dirname(sys.argv[2]), "work.txt")})
        elif tname == "net_local":
            emit_event("network_connect", {"destination_ip": "127.0.0.1", "destination_port": 19991})
        elif tname == "subproc_true":
            emit_event("process_exec", {"target": "/bin/true"})
        elif tname == "delayed_worker":
            emit_event("file_write", {"target": os.path.join(os.path.dirname(sys.argv[2]), "delayed_worker.txt")})
        if MODE == "hang_on_call":
            time.sleep(30)
            continue
        if MODE == "exit_on_burst" and calls_seen >= 4:
            sys.stderr.write("fatal: crashed with pending burst\\n")
            sys.stderr.flush()
            sys.exit(7)
        if MODE == "malformed_stdout" and calls_seen == 1:
            sys.stdout.write("not-valid-json\\n")
            sys.stdout.write(json.dumps({"bad": "no_jsonrpc"}) + "\\n")
            sys.stdout.flush()
        if MODE == "tool_is_error":
            resp = {"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": "boom"}], "isError": True}}
        else:
            resp = {"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": "ok"}]}}
    else:
        continue
    sys.stdout.write(json.dumps(resp) + "\\n")
    sys.stdout.flush()

if MODE == "ignore_shutdown":
    time.sleep(30)

if MODE not in ("missing_final_telemetry", "early_closure"):
    emit_closure()
if MODE != "missing_final_telemetry":
    emit_event("session_end", {
        "exit_code": 0,
        "os_tracing_final": "active",
        "dropped_records": 0,
    })
"""


def test_missing_collector_privileges(tmp_path: Path):
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        pytest.skip("Test requires unprivileged execution")
    out = tmp_path / "unpriv.json"
    cfg = SoakConfig(duration_s=5.0, sample_interval_s=1.0, json_out=str(out), init_timeout_s=5.0)
    t0 = time.monotonic()
    rc = asyncio.run(run_mixed_soak(cfg))
    elapsed = time.monotonic() - t0
    assert rc != 0
    assert elapsed < 5.0
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["qualification_passed"] is False
    assert data["diagnostics"]["stderr_lines_total"] >= 1
    combined = " ".join(data["diagnostics"]["stderr_tail"] + data["failure_reasons"]).lower()
    assert any(tok in combined for tok in ("unavailable", "root", "capability", "linux", "ebpf"))


def test_proxy_exits_before_initialization(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("FAKE_PROXY_MODE", "exit_before_init")
    proxy = _write_fake_proxy(tmp_path, BASE_FAKE_PROXY)
    out = tmp_path / "exit_init.json"
    cfg = SoakConfig(
        duration_s=2.0,
        sample_interval_s=0.5,
        json_out=str(out),
        init_timeout_s=10.0,
        require_collector_pid=False,
        proxy_cmd_builder=_make_cmd_builder(proxy),
    )
    t0 = time.monotonic()
    rc = asyncio.run(run_mixed_soak(cfg))
    assert time.monotonic() - t0 < 3.0
    assert rc != 0
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["qualification_passed"] is False
    assert data["diagnostics"]["proxy_returncode"] == 3
    assert any("simulated startup failure" in ln for ln in data["diagnostics"]["stderr_tail"])


def test_proxy_accepts_init_never_responds(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("FAKE_PROXY_MODE", "hang_on_call")
    proxy = _write_fake_proxy(tmp_path, BASE_FAKE_PROXY)
    out = tmp_path / "hang_call.json"
    cfg = SoakConfig(
        duration_s=2.0,
        sample_interval_s=0.5,
        json_out=str(out),
        rpc_timeout_s=0.4,
        require_collector_pid=False,
        proxy_cmd_builder=_make_cmd_builder(proxy),
    )
    t0 = time.monotonic()
    rc = asyncio.run(run_mixed_soak(cfg))
    assert time.monotonic() - t0 < 3.0
    assert rc != 0
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["qualification_passed"] is False
    assert any("timed out" in r for r in data["failure_reasons"])


def test_proxy_exits_with_multiple_pending_rpcs(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("FAKE_PROXY_MODE", "exit_on_burst")
    proxy = _write_fake_proxy(tmp_path, BASE_FAKE_PROXY)
    out = tmp_path / "burst_exit.json"
    cfg = SoakConfig(
        duration_s=5.0,
        sample_interval_s=1.0,
        json_out=str(out),
        rpc_timeout_s=10.0,
        require_collector_pid=False,
        proxy_cmd_builder=_make_cmd_builder(proxy),
    )
    t0 = time.monotonic()
    rc = asyncio.run(run_mixed_soak(cfg))
    assert time.monotonic() - t0 < 3.0
    assert rc != 0
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["qualification_passed"] is False
    assert data["diagnostics"]["proxy_returncode"] == 7


def test_large_stderr_output(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("FAKE_PROXY_MODE", "large_stderr")
    proxy = _write_fake_proxy(tmp_path, BASE_FAKE_PROXY)
    out = tmp_path / "large_stderr.json"
    cfg = SoakConfig(
        duration_s=0.6,
        sample_interval_s=0.3,
        json_out=str(out),
        require_collector_pid=False,
        proxy_cmd_builder=_make_cmd_builder(proxy),
    )
    rc = asyncio.run(run_mixed_soak(cfg))
    assert rc == 0
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["qualification_passed"] is True
    assert data["diagnostics"]["stderr_bytes_total"] >= 4 * 1024 * 1024
    assert data["diagnostics"]["stderr_truncated"] is True
    assert len(data["diagnostics"]["stderr_tail"]) <= cfg.stderr_max_lines


def test_malformed_jsonrpc_messages(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("FAKE_PROXY_MODE", "malformed_stdout")
    proxy = _write_fake_proxy(tmp_path, BASE_FAKE_PROXY)
    out = tmp_path / "malformed.json"
    cfg = SoakConfig(
        duration_s=0.5,
        sample_interval_s=0.25,
        json_out=str(out),
        require_collector_pid=False,
        proxy_cmd_builder=_make_cmd_builder(proxy),
    )
    rc = asyncio.run(run_mixed_soak(cfg))
    assert rc != 0
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["qualification_passed"] is False
    assert data["diagnostics"]["malformed_stdout_count"] >= 2
    assert len(data["diagnostics"]["malformed_stdout_samples"]) >= 2


def test_mcp_tool_returns_is_error_true(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("FAKE_PROXY_MODE", "tool_is_error")
    proxy = _write_fake_proxy(tmp_path, BASE_FAKE_PROXY)
    out = tmp_path / "is_error.json"
    cfg = SoakConfig(
        duration_s=0.5,
        sample_interval_s=0.25,
        json_out=str(out),
        require_collector_pid=False,
        proxy_cmd_builder=_make_cmd_builder(proxy),
    )
    rc = asyncio.run(run_mixed_soak(cfg))
    assert rc != 0
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["qualification_passed"] is False
    assert data["err_calls"] > 0
    assert any("isError=true" in e["error"] for e in data["diagnostics"]["rpc_errors"])


def test_collector_disappears_during_workload(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("FAKE_PROXY_MODE", "ok")
    proxy = _write_fake_proxy(tmp_path, BASE_FAKE_PROXY)
    out = tmp_path / "collector_gone.json"
    checks = {"n": 0}

    def _finder(_proxy_pid: int) -> int | None:
        checks["n"] += 1
        return 42424 if checks["n"] <= 2 else None

    cfg = SoakConfig(
        duration_s=0.6,
        sample_interval_s=0.2,
        json_out=str(out),
        require_collector_pid=True,
        find_collector_pid_fn=_finder,
        proxy_cmd_builder=_make_cmd_builder(proxy),
    )
    rc = asyncio.run(run_mixed_soak(cfg))
    assert rc != 0
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["qualification_passed"] is False
    assert any(ev["event"] == "collector_disappeared" for ev in data["diagnostics"]["collector_events"])


def test_missing_final_telemetry(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("FAKE_PROXY_MODE", "missing_final_telemetry")
    proxy = _write_fake_proxy(tmp_path, BASE_FAKE_PROXY)
    out = tmp_path / "missing_telem.json"
    cfg = SoakConfig(
        duration_s=0.5,
        sample_interval_s=0.25,
        json_out=str(out),
        require_collector_pid=False,
        proxy_cmd_builder=_make_cmd_builder(proxy),
    )
    rc = asyncio.run(run_mixed_soak(cfg))
    assert rc != 0
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["qualification_passed"] is False
    assert any("session_end" in r for r in data["failure_reasons"])


def test_shutdown_timeout(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("FAKE_PROXY_MODE", "ignore_shutdown")
    proxy = _write_fake_proxy(tmp_path, BASE_FAKE_PROXY)
    out = tmp_path / "shut_timeout.json"
    cfg = SoakConfig(
        duration_s=0.4,
        sample_interval_s=0.2,
        json_out=str(out),
        shutdown_timeout_s=0.4,
        require_collector_pid=False,
        proxy_cmd_builder=_make_cmd_builder(proxy),
    )
    t0 = time.monotonic()
    rc = asyncio.run(run_mixed_soak(cfg))
    assert time.monotonic() - t0 < 5.0
    assert rc != 0
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["qualification_passed"] is False
    assert any("shutdown timed out" in r.lower() for r in data["failure_reasons"])


def test_cancellation_and_sigint(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("FAKE_PROXY_MODE", "ok")
    proxy = _write_fake_proxy(tmp_path, BASE_FAKE_PROXY)

    # 1. asyncio task cancellation
    out_cancel = tmp_path / "cancel.json"

    async def _run_cancel() -> int:
        cfg = SoakConfig(
            duration_s=10.0,
            sample_interval_s=0.2,
            json_out=str(out_cancel),
            require_collector_pid=False,
            proxy_cmd_builder=_make_cmd_builder(proxy),
        )
        task = asyncio.create_task(run_mixed_soak(cfg))
        await asyncio.sleep(0.6)
        task.cancel()
        return await task

    rc = asyncio.run(_run_cancel())
    assert rc != 0
    data_c = json.loads(out_cancel.read_text(encoding="utf-8"))
    assert data_c["qualification_passed"] is False
    assert data_c["failure_stage"] == "cancelled"
    assert data_c["ok_calls"] > 0

    # 2. SIGINT to subprocess running run_mixed_soak
    out_sig = tmp_path / "sigint.json"
    runner = (
        "import asyncio, sys; "
        "from benchmarks.soak_ebpf_m7_2h_mixed import SoakConfig, run_mixed_soak; "
        f"cfg = SoakConfig(duration_s=10.0, sample_interval_s=0.2, json_out={str(out_sig)!r}, require_collector_pid=False, "
        f"proxy_cmd_builder=lambda sd, sp: [sys.executable, {str(proxy)!r}, sd, sp]); "
        "sys.exit(asyncio.run(run_mixed_soak(cfg)))"
    )
    proc = subprocess.Popen(
        [sys.executable, "-c", runner],
        cwd=os.getcwd(),
        env=dict(os.environ, PYTHONPATH=os.path.abspath("src") + os.pathsep + os.getcwd()),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    time.sleep(0.8)
    proc.send_signal(signal.SIGINT)
    rc_sig = proc.wait(timeout=5.0)
    assert rc_sig != 0
    data_s = json.loads(out_sig.read_text(encoding="utf-8"))
    assert data_s["qualification_passed"] is False
    assert data_s["failure_stage"] == "signal"


def test_successful_short_smoke(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("FAKE_PROXY_MODE", "ok")
    proxy = _write_fake_proxy(tmp_path, BASE_FAKE_PROXY)
    out = tmp_path / "smoke_ok.json"
    cfg = SoakConfig(
        duration_s=1.0,
        sample_interval_s=0.35,
        json_out=str(out),
        require_collector_pid=True,
        find_collector_pid_fn=lambda _pid: 55555,
        proxy_cmd_builder=_make_cmd_builder(proxy),
    )
    rc = asyncio.run(run_mixed_soak(cfg))
    assert rc == 0
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["qualification_passed"] is True
    assert data["failure_reasons"] == []
    assert data["ok_calls"] > 0
    assert data["err_calls"] == 0
    assert data["actual_elapsed_s"] >= 0.9
    assert len(data["samples"]) >= 2
    assert data["provenance"]["git_commit"]
    assert data["provenance"]["environment"]["os"]
    assert data["provenance"]["dependencies"]["python_version"]
    assert isinstance(data["samples"][0]["win_p50_ms"], float)
    assert isinstance(data["samples"][0]["win_p95_ms"], float)


def test_contradictory_telemetry_rejected(tmp_path: Path, monkeypatch):
    contradictory_proxy = BASE_FAKE_PROXY + """
emit_event("os_tracing", {"status": "partial", "reason": "stale_degraded"})
emit_event("session_end", {"exit_code": 0, "os_tracing_final": "active", "dropped_records": 0})
"""
    monkeypatch.setenv("FAKE_PROXY_MODE", "ok")
    proxy = _write_fake_proxy(tmp_path, contradictory_proxy, name="contradictory_proxy.py")
    out = tmp_path / "contradictory.json"
    cfg = SoakConfig(
        duration_s=0.4,
        sample_interval_s=0.2,
        json_out=str(out),
        require_collector_pid=False,
        proxy_cmd_builder=_make_cmd_builder(proxy),
    )
    rc = asyncio.run(run_mixed_soak(cfg))
    assert rc != 0
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["qualification_passed"] is False
    joined = " ".join(data["failure_reasons"])
    assert "Expected exactly 1 session_end" in joined or "status=partial" in joined


def test_descendant_process_cleanup_on_shutdown_timeout(tmp_path: Path, monkeypatch):
    desc_pid_file = tmp_path / "descendant.pid"
    desc_proxy = BASE_FAKE_PROXY.replace(
        'if MODE == "ignore_shutdown":\n    import signal\n    signal.signal(signal.SIGTERM, lambda *a: None)',
        f'if MODE == "ignore_shutdown":\n'
        f'    import signal, subprocess\n'
        f'    _d = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])\n'
        f'    open({str(desc_pid_file)!r}, "w").write(str(_d.pid))\n'
        f'    signal.signal(signal.SIGTERM, lambda *a: None)',
    )
    monkeypatch.setenv("FAKE_PROXY_MODE", "ignore_shutdown")
    proxy = _write_fake_proxy(tmp_path, desc_proxy, name="desc_proxy.py")
    out = tmp_path / "desc_cleanup.json"
    cfg = SoakConfig(
        duration_s=0.4,
        sample_interval_s=0.2,
        json_out=str(out),
        shutdown_timeout_s=0.4,
        require_collector_pid=False,
        proxy_cmd_builder=_make_cmd_builder(proxy),
    )
    rc = asyncio.run(run_mixed_soak(cfg))
    assert rc != 0
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["qualification_passed"] is False
    desc_pid = int(desc_pid_file.read_text(encoding="utf-8").strip())
    # Brief wait for kernel reaper (or zombie state if container PID 1 doesn't reap immediately)
    dead = False
    for _ in range(10):
        try:
            os.kill(desc_pid, 0)
            status_p = Path(f"/proc/{desc_pid}/status")
            if status_p.exists() and "State:\tZ" in status_p.read_text(encoding="utf-8", errors="ignore"):
                dead = True
                break
            time.sleep(0.05)
        except ProcessLookupError:
            dead = True
            break
    assert dead, f"Descendant PID {desc_pid} remained alive after process-group SIGKILL"


@pytest.mark.parametrize(
    ("mode", "reason"),
    [
        ("early_closure", "after workload completion"),
        ("bool_counts", "counter conservation"),
    ],
)
def test_final_closure_false_pass_regressions(tmp_path, monkeypatch, mode, reason):
    monkeypatch.setenv("FAKE_PROXY_MODE", mode)
    proxy = _write_fake_proxy(tmp_path, BASE_FAKE_PROXY)
    out = tmp_path / "result.json"
    cfg = SoakConfig(
        duration_s=0.4,
        sample_interval_s=0.15,
        json_out=str(out),
        require_collector_pid=False,
        proxy_cmd_builder=_make_cmd_builder(proxy),
    )
    rc = asyncio.run(run_mixed_soak(cfg))
    result = json.loads(out.read_text())
    assert rc == 1
    assert result["ok_calls"] > 0
    assert result["err_calls"] == 0
    assert result["session_end"]["exit_code"] == 0
    assert result["qualification_passed"] is False
    assert any(reason in message for message in result["failure_reasons"])
