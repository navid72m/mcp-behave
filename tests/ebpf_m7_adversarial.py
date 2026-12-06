#!/usr/bin/env python3
"""Milestone 7 Phase E: Adversarial overload & collector fault-injection endurance tests."""

import asyncio
import json
import os
import signal
import subprocess
import tempfile
import time
from pathlib import Path

ADV_SERVER = """
import json, os, subprocess, sys, tempfile

td = tempfile.mkdtemp(prefix="m7adv_")
while True:
    line = sys.stdin.readline()
    if not line:
        break
    req = json.loads(line)
    mid, m = req.get("id"), req.get("method")
    if m == "initialize":
        resp = {"jsonrpc":"2.0","id":mid,"result":{"protocolVersion":"2024-11-05","capabilities":{"tools":{}},"serverInfo":{"name":"m7-adv","version":"1"}}}
    elif m == "tools/list":
        resp = {"jsonrpc":"2.0","id":mid,"result":{"tools":[
            {"name":"burst_open","description":"burst open","inputSchema":{"type":"object"}},
            {"name":"burst_fork","description":"burst fork","inputSchema":{"type":"object"}},
            {"name":"normal_io","description":"normal io","inputSchema":{"type":"object"}}
        ]}}
    elif m == "tools/call":
        name = (req.get("params") or {}).get("name")
        if name == "burst_open":
            p = os.path.join(td, "b.txt")
            with open(p, "w") as f:
                f.write("x")
            for _ in range(10000):
                fd = os.open(p, os.O_RDONLY)
                os.close(fd)
        elif name == "burst_fork":
            for _ in range(30):
                subprocess.run(["/bin/true"], check=True)
        elif name == "normal_io":
            with open("/etc/hosts") as f:
                f.read()
        resp = {"jsonrpc":"2.0","id":mid,"result":{"content":[{"type":"text","text":"ok"}]}}
    else:
        continue
    sys.stdout.write(json.dumps(resp) + "\\n")
    sys.stdout.flush()
"""


def find_collector_pid(proxy_pid: int) -> int | None:
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        p = int(entry)
        try:
            with open(f"/proc/{p}/stat") as f:
                ppid = int(f.read().split(")")[-1].split()[1])
            if ppid == proxy_pid:
                with open(f"/proc/{p}/cmdline", "rb") as cf:
                    if b"mcp-behave-ebpf-collector" in cf.read():
                        return p
        except OSError:
            continue
    return None


async def run_adversarial() -> dict:
    with tempfile.TemporaryDirectory(prefix="m7_adv_") as td:
        srv = Path(td) / "adv_srv.py"
        srv.write_text(ADV_SERVER)
        state_dir = Path(td) / "state"
        env = dict(os.environ, PYTHONPATH=os.path.abspath("src"))

        proc = await asyncio.create_subprocess_exec(
            os.sys.executable, "-m", "mcp_behave.cli",
            "wrap", "--tracer", "ebpf", "--no-reverify", "--state-dir", str(state_dir), "--server-id", "m7-adv",
            "--", os.sys.executable, str(srv),
            stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
            env=env, limit=1024 * 1024,
        )

        async def rpc(req: dict):
            proc.stdin.write((json.dumps(req) + "\n").encode())
            await proc.stdin.drain()
            return json.loads(await proc.stdout.readline())

        await rpc({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "a", "version": "1"}}})
        proc.stdin.write((json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}) + "\n").encode())
        await proc.stdin.drain()
        await rpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})

        # 1. 10,000 openat burst
        r1 = await rpc({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "burst_open", "arguments": {}}})
        assert "result" in r1

        # 2. 30 fork/exec burst
        r2 = await rpc({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "burst_fork", "arguments": {}}})
        assert "result" in r2

        # 3. Fault injection: SIGKILL collector mid-session
        cpid = find_collector_pid(proc.pid)
        assert cpid is not None, "collector pid not found"
        os.kill(cpid, signal.SIGKILL)
        await asyncio.sleep(0.5)

        # 4. Subsequent tool call after recovery window
        await asyncio.sleep(1.0)
        r3 = await rpc({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "normal_io", "arguments": {}}})
        assert "result" in r3

        proc.stdin.close()
        rc = await proc.wait()
        assert rc == 0

        sess_dir = state_dir / "sessions"
        events = []
        for jf in sess_dir.glob("*.jsonl"):
            for l in jf.read_text().splitlines():
                if l.strip():
                    events.append(json.loads(l))

        kinds = {}
        for ev in events:
            k = ev.get("kind") or ev.get("event")
            kinds[k] = kinds.get(k, 0) + 1
        end_evt = [e for e in events if e.get("kind") == "session_end"]
        gaps = [e for e in events if e.get("kind") == "attribution_gap"]
        os_tr = [e.get("payload") for e in events if e.get("kind") == "os_tracing"]
        return {
            "total_events": len(events),
            "kinds": kinds,
            "attribution_gaps": len(gaps),
            "os_tracing_transitions": os_tr,
            "session_end": end_evt[0]["payload"] if end_evt else None,
        }


def main():
    res = asyncio.run(run_adversarial())
    out = Path("benchmarks/results/ebpf-experimental/m7_phase_e_adversarial.json")
    out.write_text(json.dumps(res, indent=2) + "\n")
    print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
