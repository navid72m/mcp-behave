#!/usr/bin/env python3
"""5-minute / 30-minute integrated wrap --tracer ebpf soak test (Linux only)."""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import platform
import shutil
import tempfile
import time

MCP_SOAK_SERVER = """
import json, socket, sys
while True:
    line = sys.stdin.readline()
    if not line:
        break
    req = json.loads(line)
    mid, m = req.get("id"), req.get("method")
    if m == "initialize":
        resp = {"jsonrpc":"2.0","id":mid,"result":{"protocolVersion":"2024-11-05","capabilities":{"tools":{}},"serverInfo":{"name":"m5-soak","version":"1"}}}
    elif m == "tools/list":
        resp = {"jsonrpc":"2.0","id":mid,"result":{"tools":[{"name":"io_work","description":"IO","inputSchema":{"type":"object","properties":{}}}]}}
    elif m == "tools/call":
        for _ in range(5):
            open("/etc/hosts").read()
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.connect(("127.0.0.1", 19991))
        except OSError:
            pass
        s.close()
        resp = {"jsonrpc":"2.0","id":mid,"result":{"content":[{"type":"text","text":"ok"}]}}
    else:
        continue
    sys.stdout.write(json.dumps(resp) + "\\n")
    sys.stdout.flush()
"""


def _read_rss_fds(pid: int) -> tuple[int | None, int | None]:
    rss = fds = None
    try:
        with open(f"/proc/{pid}/status") as f:
            for l in f:
                if l.startswith("VmRSS:"):
                    rss = int(l.split()[1])
                    break
    except OSError:
        pass
    try:
        fds = len(os.listdir(f"/proc/{pid}/fd"))
    except OSError:
        pass
    return rss, fds


async def run_soak(duration_s: int, sample_interval: int, json_out: str):
    with tempfile.TemporaryDirectory(prefix="mcpb_m5_soak_") as td:
        srv_path = os.path.join(td, "soak_srv.py")
        state_dir = os.path.join(td, "state")
        with open(srv_path, "w") as f:
            f.write(MCP_SOAK_SERVER)

        env = dict(os.environ, PYTHONPATH=os.path.abspath("src"))
        proc = await asyncio.create_subprocess_exec(
            os.sys.executable, "-m", "mcp_behave.cli",
            "wrap", "--tracer", "ebpf", "--no-reverify", "--state-dir", state_dir, "--server-id", "m5-soak",
            "--", os.sys.executable, srv_path,
            stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
            env=env, limit=1024 * 1024,
        )
        assert proc.stdin and proc.stdout

        async def rpc(req: dict):
            proc.stdin.write((json.dumps(req) + "\n").encode())
            await proc.stdin.drain()
            line = await proc.stdout.readline()
            return json.loads(line)

        await rpc({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "s", "version": "1"}}})
        proc.stdin.write((json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}) + "\n").encode())
        await proc.stdin.drain()
        await rpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})

        t0 = time.monotonic()
        next_sample = t0
        req_id = 10
        ok_calls = 0
        samples = []

        while time.monotonic() - t0 < duration_s:
            req_id += 1
            resp = await rpc({"jsonrpc": "2.0", "id": req_id, "method": "tools/call", "params": {"name": "io_work", "arguments": {}}})
            if "result" in resp:
                ok_calls += 1
            now = time.monotonic()
            if now >= next_sample:
                rss, fds = _read_rss_fds(proc.pid)
                samples.append({"elapsed_s": round(now - t0, 1), "proxy_rss_kib": rss, "proxy_fds": fds, "ok_calls": ok_calls})
                next_sample = now + sample_interval
            await asyncio.sleep(0.02)  # ~50 tool calls/s sustained

        proc.stdin.close()
        rc = await proc.wait()
        cerr = (await proc.stderr.read()).decode() if proc.stderr else ""
        assert rc == 0, f"wrap exited {rc}: {cerr}"

        sess_dir = os.path.join(state_dir, "sessions")
        jsonl_files = [os.path.join(sess_dir, fn) for fn in os.listdir(sess_dir) if fn.endswith(".jsonl")]
        end_evts = []
        total_events = 0
        for jf in jsonl_files:
            with open(jf) as f:
                for l in f:
                    if l.strip():
                        total_events += 1
                        ev = json.loads(l)
                        if ev.get("kind") == "session_end":
                            end_evts.append(ev)

        doc = {
            "environment": {"os": platform.platform(), "kernel": platform.release(), "arch": platform.machine()},
            "duration_s": duration_s,
            "ok_calls": ok_calls,
            "total_telemetry_events": total_events,
            "session_end_payload": end_evts[0]["payload"] if end_evts else None,
            "samples": samples,
        }
        os.makedirs(os.path.dirname(json_out), exist_ok=True)
        with open(json_out, "w") as f:
            json.dump(doc, f, indent=2)
        print(json.dumps({k: v for k, v in doc.items() if k != "samples"}, indent=2))
        print(f"Samples: {len(samples)}, RSS KiB: {[s['proxy_rss_kib'] for s in samples]}, FDs: {[s['proxy_fds'] for s in samples]}")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--duration", type=int, default=300)
    p.add_argument("--sample-interval", type=int, default=15)
    p.add_argument("--json-out", default="benchmarks/results/ebpf-experimental/linux_m5_wrap_soak_5m.json")
    a = p.parse_args()
    asyncio.run(run_soak(a.duration, a.sample_interval, a.json_out))


if __name__ == "__main__":
    main()
