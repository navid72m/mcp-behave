#!/usr/bin/env python3
"""Milestone 7 Phase E: 30-minute (1,800s) integrated wrap --tracer ebpf soak test."""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import platform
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
        resp = {"jsonrpc":"2.0","id":mid,"result":{"protocolVersion":"2024-11-05","capabilities":{"tools":{}},"serverInfo":{"name":"m7-soak","version":"1"}}}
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


def _read_proc_metrics(pid: int) -> dict:
    rss = pss = fds = None
    cpu_s = None
    try:
        with open(f"/proc/{pid}/status") as f:
            for l in f:
                if l.startswith("VmRSS:"):
                    rss = int(l.split()[1])
                    break
    except OSError:
        pass
    try:
        pss_total = 0
        with open(f"/proc/{pid}/smaps_rollup") as f:
            for l in f:
                if l.startswith("Pss:"):
                    pss_total = int(l.split()[1])
                    break
        pss = pss_total
    except OSError:
        pass
    try:
        fds = len(os.listdir(f"/proc/{pid}/fd"))
    except OSError:
        pass
    try:
        with open(f"/proc/{pid}/stat") as f:
            parts = f.read().split(")")[-1].split()
            utime = int(parts[11])
            stime = int(parts[12])
            clk = os.sysconf("SC_CLK_TCK")
            cpu_s = round((utime + stime) / clk, 3)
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
                    parts = f.read().split(")")[-1].split()
                    ppid = int(parts[1])
                if ppid == proxy_pid:
                    with open(f"/proc/{p}/cmdline", "rb") as cf:
                        cmd = cf.read().decode(errors="replace")
                    if "mcp-behave-ebpf-collector" in cmd:
                        return p
            except OSError:
                continue
    except OSError:
        pass
    return None


def _dir_size(path: str) -> int:
    total = 0
    for root, _, files in os.walk(path):
        for fn in files:
            try:
                total += os.path.getsize(os.path.join(root, fn))
            except OSError:
                pass
    return total


async def run_soak(duration_s: int, sample_interval: int, json_out: str):
    with tempfile.TemporaryDirectory(prefix="mcpb_m7_soak_") as td:
        srv_path = os.path.join(td, "soak_srv.py")
        state_dir = os.path.join(td, "state")
        with open(srv_path, "w") as f:
            f.write(MCP_SOAK_SERVER)

        env = dict(os.environ, PYTHONPATH=os.path.abspath("src"))
        proc = await asyncio.create_subprocess_exec(
            os.sys.executable, "-m", "mcp_behave.cli",
            "wrap", "--tracer", "ebpf", "--no-reverify", "--state-dir", state_dir, "--server-id", "m7-soak",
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
        err_calls = 0
        window_lats = []
        samples = []

        while time.monotonic() - t0 < duration_s:
            req_id += 1
            c0 = time.perf_counter()
            resp = await rpc({"jsonrpc": "2.0", "id": req_id, "method": "tools/call", "params": {"name": "io_work", "arguments": {}}})
            window_lats.append((time.perf_counter() - c0) * 1000.0)
            if "result" in resp:
                ok_calls += 1
            else:
                err_calls += 1
            now = time.monotonic()
            if now >= next_sample:
                pm = _read_proc_metrics(proc.pid)
                cpid = _find_collector_pid(proc.pid)
                cm = _read_proc_metrics(cpid) if cpid else {"rss_kib": None, "fds": None, "cpu_s": None}
                window_lats.sort()
                n = len(window_lats)
                samples.append({
                    "elapsed_s": round(now - t0, 1),
                    "ok_calls": ok_calls,
                    "err_calls": err_calls,
                    "proxy_rss_kib": pm["rss_kib"],
                    "proxy_pss_kib": pm["pss_kib"],
                    "proxy_fds": pm["fds"],
                    "proxy_cpu_s": pm["cpu_s"],
                    "collector_rss_kib": cm["rss_kib"],
                    "collector_fds": cm["fds"],
                    "collector_cpu_s": cm["cpu_s"],
                    "storage_bytes": _dir_size(state_dir),
                    "win_p50_ms": round(window_lats[n // 2], 3) if n else None,
                    "win_p95_ms": round(window_lats[int(n * 0.95)], 3) if n else None,
                })
                window_lats.clear()
                next_sample = now + sample_interval
            await asyncio.sleep(0.02)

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
            "err_calls": err_calls,
            "total_telemetry_events": total_events,
            "session_end_payload": end_evts[0]["payload"] if end_evts else None,
            "samples": samples,
        }
        os.makedirs(os.path.dirname(json_out), exist_ok=True)
        with open(json_out, "w") as f:
            json.dump(doc, f, indent=2)
        print(json.dumps({k: v for k, v in doc.items() if k != "samples"}, indent=2))
        print(f"Samples: {len(samples)}")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--duration", type=int, default=1800)
    p.add_argument("--sample-interval", type=int, default=60)
    p.add_argument("--json-out", default="benchmarks/results/ebpf-experimental/linux_m7_wrap_soak_30m.json")
    a = p.parse_args()
    asyncio.run(run_soak(a.duration, a.sample_interval, a.json_out))


if __name__ == "__main__":
    main()
