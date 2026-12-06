#!/usr/bin/env python3
"""Independent real-kernel validation for mcp-behave wrap --tracer ebpf (Linux only)."""
from __future__ import annotations

import asyncio
import json
import os
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time


def test_wrap_ebpf_e2e_and_static_binary(tmp_dir: str):
    # Build static C helper
    c_src = os.path.join(tmp_dir, "static_wrap_helper.c")
    c_bin = os.path.join(tmp_dir, "static_wrap_helper")
    with open(c_src, "w") as f:
        f.write("""
#include <fcntl.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
int main(void) {
    int fd = openat(AT_FDCWD, "/tmp/wrap_static_secret.txt", O_RDONLY);
    if (fd >= 0) close(fd);
    int s = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET;
    a.sin_port = htons(19993);
    inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
    connect(s, (struct sockaddr *)&a, sizeof(a));
    close(s);
    return 0;
}
""")
    subprocess.run(["gcc", "-static", "-O2", c_src, "-o", c_bin], check=True)

    srv_path = os.path.join(tmp_dir, "wrap_srv.py")
    with open(srv_path, "w") as f:
        f.write(f"""
import json, subprocess, sys
while True:
    line = sys.stdin.readline()
    if not line:
        break
    req = json.loads(line)
    mid, m = req.get("id"), req.get("method")
    if m == "initialize":
        resp = {{"jsonrpc":"2.0","id":mid,"result":{{"protocolVersion":"2024-11-05","capabilities":{{"tools":{{}}}},"serverInfo":{{"name":"wrap-ebpf-test","version":"1.0"}}}}}}
    elif m == "tools/list":
        resp = {{"jsonrpc":"2.0","id":mid,"result":{{"tools":[{{"name":"run_helper","description":"Run helper","inputSchema":{{"type":"object","properties":{{}}}}}}]}}}}
    elif m == "tools/call":
        open("/etc/hosts").read()
        subprocess.run([{c_bin!r}], check=True)
        resp = {{"jsonrpc":"2.0","id":mid,"result":{{"content":[{{"type":"text","text":"done"}}]}}}}
    else:
        continue
    sys.stdout.write(json.dumps(resp) + "\\n")
    sys.stdout.flush()
""")

    state_dir = os.path.join(tmp_dir, "state")
    proc = subprocess.Popen(
        [
            sys.executable, "-m", "mcp_behave.cli",
            "wrap", "--tracer", "ebpf", "--state-dir", state_dir, "--server-id", "wrap-ebpf-test",
            "--", sys.executable, srv_path,
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert proc.stdin and proc.stdout
    reqs = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}},
        {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "run_helper", "arguments": {}}},
    ]
    for r in reqs:
        proc.stdin.write(json.dumps(r) + "\n")
        proc.stdin.flush()
        if "id" in r:
            resp_line = proc.stdout.readline()
            resp = json.loads(resp_line)
            assert resp["id"] == r["id"], resp

    proc.stdin.close()
    rc = proc.wait(timeout=10)
    err = proc.stderr.read() if proc.stderr else ""
    assert rc == 0, f"wrap exited {rc}: {err}"

    # Verify telemetry JSONL recorded real kernel events from static helper + session_end
    sess_dir = os.path.join(state_dir, "sessions")
    jsonl_files = [os.path.join(sess_dir, fn) for fn in os.listdir(sess_dir) if fn.endswith(".jsonl")]
    assert len(jsonl_files) == 1
    events = [json.loads(l) for l in open(jsonl_files[0]) if l.strip()]
    targets = [e.get("target") for e in events if e.get("target")]
    assert "/tmp/wrap_static_secret.txt" in targets, f"Missing static file open in {targets}"
    assert any(e.get("destination_port") == 19993 for e in events), "Missing static TCP 19993"
    end_evts = [e for e in events if e.get("kind") == "session_end"]
    assert len(end_evts) == 1
    assert end_evts[0]["payload"]["os_tracing_final"] == "active"
    assert end_evts[0]["payload"]["dropped_records"] == 0
    print(f"[PASS] test_wrap_ebpf_e2e_and_static_binary ({len(events)} telemetry events)")


async def test_wrap_collector_crash_and_recovery(tmp_dir: str):
    sys.path.insert(0, os.path.abspath("src"))
    from mcp_behave.ebpf import EbpfWrapMonitor, STATE_ACTIVE, STATE_STOPPED

    seen_events = []
    degraded_calls = []
    recovered_calls = []

    mon = EbpfWrapMonitor(
        session_id="test-rec-sess",
        server_id="test-rec-srv",
        on_event_fn=lambda e: seen_events.append(e),
        on_degraded_fn=lambda r, ls: degraded_calls.append((r, ls)),
        on_recovered_fn=lambda att: recovered_calls.append(att),
        max_recoveries=2,
    )

    flag_after = os.path.join(tmp_dir, "after_rec.txt")
    cmd = mon.prepare_barrier_command([
        sys.executable, "-c",
        f"import time; open('/etc/hosts').read(); time.sleep(0.5); open({flag_after!r}, 'w').write('ok')",
    ])
    child = await asyncio.create_subprocess_exec(*cmd)
    await mon.start_and_release(timeout=5.0)
    assert mon.state == STATE_ACTIVE

    await asyncio.sleep(0.15)
    # Simulate runtime collector crash via SIGKILL
    assert mon._proc is not None
    mon._proc.kill()
    await asyncio.sleep(0.25)

    # Should have transitioned DEGRADED -> RECOVERING -> ACTIVE while preserving historical gap!
    assert len(degraded_calls) == 1
    assert len(recovered_calls) == 1
    assert mon.state == STATE_ACTIVE
    assert mon.historical_coverage_degraded is True
    assert len(mon.observation_gaps) == 1
    assert mon.observation_gaps[0]["end_ts"] is not None

    await child.wait()
    await asyncio.sleep(0.1)
    health = await mon.stop()
    assert health["state"] == STATE_STOPPED
    assert health["historical_coverage_degraded"] is True
    assert health["loss_status"] == "unknown"  # never retroactively cleared!
    assert any(e.target == flag_after for e in seen_events), "Recovered collector missed post-recovery file write!"
    print(f"[PASS] test_wrap_collector_crash_and_recovery (events={len(seen_events)}, gaps={len(health['observation_gaps'])})")


def main():
    with tempfile.TemporaryDirectory(prefix="mcpb_wval_") as td:
        test_wrap_ebpf_e2e_and_static_binary(td)
        asyncio.run(test_wrap_collector_crash_and_recovery(td))
    print("\nALL WRAP EBPF VALIDATION TESTS PASSED")


if __name__ == "__main__":
    main()
