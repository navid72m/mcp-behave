#!/usr/bin/env python3
"""Phase F: 2-hour (7,200s) mixed-workload operational endurance soak harness."""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import platform
import tempfile
import time

MCP_MIXED_SERVER = """
import json, os, socket, subprocess, sys, tempfile

td = tempfile.mkdtemp(prefix="m7_mixed_")
rw_path = os.path.join(td, "work.txt")
while True:
    line = sys.stdin.readline()
    if not line:
        break
    req = json.loads(line)
    mid, m = req.get("id"), req.get("method")
    if m == "initialize":
        resp = {"jsonrpc":"2.0","id":mid,"result":{"protocolVersion":"2024-11-05","capabilities":{"tools":{}},"serverInfo":{"name":"m7-mixed","version":"1"}}}
    elif m == "tools/list":
        resp = {"jsonrpc":"2.0","id":mid,"result":{"tools":[
            {"name":"file_rw","description":"Read and write synthetic file","inputSchema":{"type":"object"}},
            {"name":"net_local","description":"Local TCP connect","inputSchema":{"type":"object"}},
            {"name":"subproc_true","description":"Authorized fixture subprocess","inputSchema":{"type":"object"}}
        ]}}
    elif m == "tools/call":
        tname = (req.get("params") or {}).get("name")
        if tname == "file_rw":
            with open(rw_path, "w") as f:
                f.write("qual\\n")
            with open(rw_path, "r") as f:
                f.read()
        elif tname == "net_local":
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                s.connect(("127.0.0.1", 19991))
            except OSError:
                pass
            s.close()
        elif tname == "subproc_true":
            subprocess.run(["/bin/true"], check=True)
        resp = {"jsonrpc":"2.0","id":mid,"result":{"content":[{"type":"text","text":"ok"}]}}
    else:
        continue
    sys.stdout.write(json.dumps(resp) + "\\n")
    sys.stdout.flush()
"""


def _proc_stats(pid: int) -> dict:
    rss = pss = fds = cpu_s = None
    try:
        with open(f"/proc/{pid}/status") as f:
            for l in f:
                if l.startswith("VmRSS:"):
                    rss = int(l.split()[1])
                    break
    except OSError:
        pass
    try:
        with open(f"/proc/{pid}/smaps_rollup") as f:
            for l in f:
                if l.startswith("Pss:"):
                    pss = int(l.split()[1])
                    break
    except OSError:
        pass
    try:
        fds = len(os.listdir(f"/proc/{pid}/fd"))
    except OSError:
        pass
    try:
        with open(f"/proc/{pid}/stat") as f:
            parts = f.read().split(")")[-1].split()
            cpu_s = round((int(parts[11]) + int(parts[12])) / os.sysconf("SC_CLK_TCK"), 3)
    except OSError:
        pass
    return {"rss_kib": rss, "pss_kib": pss, "fds": fds, "cpu_s": cpu_s}


def _find_collector_pid(proxy_pid: int) -> int | None:
    try:
        for entry in os.listdir("/proc"):
            if not entry.isdigit():
                continue
            p = int(entry)
            try:
                with open(f"/proc/{p}/stat") as f:
                    if int(f.read().split(")")[-1].split()[1]) == proxy_pid:
                        with open(f"/proc/{p}/cmdline", "rb") as cf:
                            if b"mcp-behave-ebpf-collector" in cf.read():
                                return p
            except OSError:
                continue
    except OSError:
        pass
    return None


async def run_mixed_soak(duration_s: int, sample_interval: int, json_out: str):
    with tempfile.TemporaryDirectory(prefix="mcpb_mixed_soak_") as td:
        srv_path = os.path.join(td, "mixed_srv.py")
        state_dir = os.path.join(td, "state")
        with open(srv_path, "w") as f:
            f.write(MCP_MIXED_SERVER)

        env = dict(os.environ, PYTHONPATH=os.path.abspath("src"))
        proc = await asyncio.create_subprocess_exec(
            os.sys.executable, "-m", "mcp_behave.cli",
            "wrap", "--tracer", "ebpf", "--no-reverify", "--state-dir", state_dir, "--server-id", "m7-mixed-soak",
            "--", os.sys.executable, srv_path,
            stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
            env=env, limit=1024 * 1024,
        )
        assert proc.stdin and proc.stdout

        pending: dict[int, asyncio.Future] = {}

        async def reader_loop():
            while True:
                line = await proc.stdout.readline()
                if not line:
                    break
                try:
                    msg = json.loads(line)
                    rid = msg.get("id")
                    if rid in pending and not pending[rid].done():
                        pending[rid].set_result(msg)
                except Exception:
                    pass

        rtask = asyncio.create_task(reader_loop())

        async def rpc(req: dict):
            rid = req["id"]
            fut = asyncio.get_running_loop().create_future()
            pending[rid] = fut
            proc.stdin.write((json.dumps(req) + "\n").encode())
            await proc.stdin.drain()
            res = await fut
            pending.pop(rid, None)
            return res

        await rpc({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "s", "version": "1"}}})
        proc.stdin.write((json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}) + "\n").encode())
        await proc.stdin.drain()
        await rpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})

        t0 = time.monotonic()
        next_sample = t0
        req_id = 10
        ok_calls = err_calls = 0
        win_lats = []
        samples = []
        cycle = 0

        while time.monotonic() - t0 < duration_s:
            cycle += 1
            # Mixed workload: file_rw, net_local, concurrent burst, subproc_true, brief idle
            for tool in ("file_rw", "net_local"):
                req_id += 1
                c0 = time.perf_counter()
                r = await rpc({"jsonrpc": "2.0", "id": req_id, "method": "tools/call", "params": {"name": tool, "arguments": {}}})
                win_lats.append((time.perf_counter() - c0) * 1000.0)
                if "result" in r:
                    ok_calls += 1
                else:
                    err_calls += 1

            # 4-way concurrent burst
            burst_futs = []
            for _ in range(4):
                req_id += 1
                burst_futs.append(rpc({"jsonrpc": "2.0", "id": req_id, "method": "tools/call", "params": {"name": "file_rw", "arguments": {}}}))
            c0 = time.perf_counter()
            for r in await asyncio.gather(*burst_futs):
                if "result" in r:
                    ok_calls += 1
                else:
                    err_calls += 1
            win_lats.append((time.perf_counter() - c0) * 1000.0)

            if cycle % 5 == 0:
                req_id += 1
                r = await rpc({"jsonrpc": "2.0", "id": req_id, "method": "tools/call", "params": {"name": "subproc_true", "arguments": {}}})
                if "result" in r:
                    ok_calls += 1
                else:
                    err_calls += 1
                await asyncio.sleep(0.2)  # Idle/active transition

            now = time.monotonic()
            if now >= next_sample:
                pm = _proc_stats(proc.pid)
                cpid = _find_collector_pid(proc.pid)
                cm = _proc_stats(cpid) if cpid else {"rss_kib": None, "pss_kib": None, "fds": None, "cpu_s": None}
                win_lats.sort()
                n = len(win_lats)
                samples.append({
                    "elapsed_s": round(now - t0, 1),
                    "ok_calls": ok_calls,
                    "err_calls": err_calls,
                    "proxy": pm,
                    "collector": cm,
                    "win_p50_ms": round(win_lats[n // 2], 3) if n else None,
                    "win_p95_ms": round(win_lats[int(n * 0.95)], 3) if n else None,
                })
                win_lats.clear()
                next_sample = now + sample_interval
            await asyncio.sleep(0.02)

        proc.stdin.close()
        rc = await proc.wait()
        await rtask
        assert rc == 0

        sess_dir = os.path.join(state_dir, "sessions")
        events = []
        for fn in os.listdir(sess_dir):
            if fn.endswith(".jsonl"):
                with open(os.path.join(sess_dir, fn)) as f:
                    for l in f:
                        if l.strip():
                            events.append(json.loads(l))
        end_evts = [e for e in events if e.get("kind") == "session_end"]
        os_tr = [e for e in events if e.get("kind") == "os_tracing"]
        doc = {
            "environment": {"os": platform.platform(), "kernel": platform.release(), "arch": platform.machine()},
            "duration_s": duration_s,
            "ok_calls": ok_calls,
            "err_calls": err_calls,
            "total_events": len(events),
            "os_tracing_final": os_tr[-1]["payload"] if os_tr else None,
            "session_end": end_evts[0]["payload"] if end_evts else None,
            "samples": samples,
        }
        os.makedirs(os.path.dirname(json_out), exist_ok=True)
        with open(json_out, "w") as f:
            json.dump(doc, f, indent=2)
        print(json.dumps({k: v for k, v in doc.items() if k != "samples"}, indent=2))


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--duration", type=int, default=7200)
    p.add_argument("--sample-interval", type=int, default=60)
    p.add_argument("--json-out", default="benchmarks/results/ebpf-experimental/linux_release_qual_soak_2h.json")
    a = p.parse_args()
    asyncio.run(run_mixed_soak(a.duration, a.sample_interval, a.json_out))


if __name__ == "__main__":
    main()
