#!/usr/bin/env python3
"""Milestone 5 Continuous Monitoring Benchmark (Linux only).

Compares identical persistent MCP workloads across:
  - raw (direct MCP server)
  - wrap_none (mcp-behave wrap --no-trace)
  - wrap_preload (mcp-behave wrap --tracer preload)
  - wrap_ebpf (mcp-behave wrap --tracer ebpf)

Separates startup/TTFR from steady-state P50/P95/P99 latency, throughput,
RSS, FDs, and telemetry storage growth across 3 randomized repetitions
(200 sequential + 200 concurrent c=16 + 100 syscall-active calls per rep).
"""
from __future__ import annotations

import asyncio
import json
import os
import platform
import random
import shutil
import statistics
import sys
import tempfile
import time


MCP_BENCH_SERVER = """
import json, socket, sys
while True:
    line = sys.stdin.readline()
    if not line:
        break
    req = json.loads(line)
    mid, m = req.get("id"), req.get("method")
    if m == "initialize":
        resp = {"jsonrpc":"2.0","id":mid,"result":{"protocolVersion":"2024-11-05","capabilities":{"tools":{}},"serverInfo":{"name":"m5-bench","version":"1"}}}
    elif m == "tools/list":
        resp = {"jsonrpc":"2.0","id":mid,"result":{"tools":[
            {"name":"ping","description":"Echo","inputSchema":{"type":"object","properties":{}}},
            {"name":"io_work","description":"Local IO","inputSchema":{"type":"object","properties":{}}}
        ]}}
    elif m == "tools/call":
        name = req.get("params", {}).get("name", "ping")
        if name == "io_work":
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


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, int(pct * (len(sorted_vals) - 1)))
    return sorted_vals[idx]


def _dir_bytes(path: str) -> int:
    total = 0
    for root, _, files in os.walk(path):
        for fn in files:
            try:
                total += os.path.getsize(os.path.join(root, fn))
            except OSError:
                pass
    return total


async def _bench_one(mode: str, srv_path: str, state_dir: str) -> dict:
    if mode == "raw":
        cmd = [sys.executable, srv_path]
    elif mode == "wrap_none":
        cmd = [sys.executable, "-m", "mcp_behave.cli", "wrap", "--no-trace", "--no-reverify", "--state-dir", state_dir, "--", sys.executable, srv_path]
    elif mode == "wrap_preload":
        cmd = [sys.executable, "-m", "mcp_behave.cli", "wrap", "--tracer", "preload", "--no-reverify", "--state-dir", state_dir, "--", sys.executable, srv_path]
    elif mode == "wrap_ebpf":
        cmd = [sys.executable, "-m", "mcp_behave.cli", "wrap", "--tracer", "ebpf", "--no-reverify", "--state-dir", state_dir, "--", sys.executable, srv_path]
    else:
        raise ValueError(mode)

    env = dict(os.environ, PYTHONPATH=os.path.abspath("src"))
    t_start = time.monotonic_ns()
    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL,
        env=env,
        limit=1024 * 1024,
    )
    assert proc.stdin and proc.stdout

    async def rpc(req: dict) -> float:
        t0 = time.monotonic_ns()
        proc.stdin.write((json.dumps(req) + "\n").encode())
        await proc.stdin.drain()
        line = await proc.stdout.readline()
        t1 = time.monotonic_ns()
        if not line:
            raise RuntimeError(f"{mode}: unexpected EOF")
        return (t1 - t0) / 1e6

    # Handshake + Time to first tool response
    await rpc({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "b", "version": "1"}}})
    proc.stdin.write((json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}) + "\n").encode())
    await proc.stdin.drain()
    await rpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
    await rpc({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "ping", "arguments": {}}})
    ttfr_ms = (time.monotonic_ns() - t_start) / 1e6

    # Warm-up 20 calls
    req_id = 10
    for _ in range(20):
        req_id += 1
        await rpc({"jsonrpc": "2.0", "id": req_id, "method": "tools/call", "params": {"name": "ping", "arguments": {}}})

    # 1. Sequential 200 ping calls
    seq_lats = []
    t_seq0 = time.monotonic_ns()
    for _ in range(200):
        req_id += 1
        seq_lats.append(await rpc({"jsonrpc": "2.0", "id": req_id, "method": "tools/call", "params": {"name": "ping", "arguments": {}}}))
    seq_rps = 200.0 / ((time.monotonic_ns() - t_seq0) / 1e9)

    # 2. Concurrent 200 ping calls (c=16) via pipeline
    inflight: dict[int, int] = {}
    conc_lats: list[float] = []
    sem = asyncio.Semaphore(16)
    done_ev = asyncio.Event()

    async def reader_loop():
        while len(conc_lats) < 200:
            line = await proc.stdout.readline()
            if not line:
                break
            msg = json.loads(line)
            rid = msg.get("id")
            if rid in inflight:
                conc_lats.append((time.monotonic_ns() - inflight.pop(rid)) / 1e6)
                sem.release()
        done_ev.set()

    rtask = asyncio.create_task(reader_loop())
    t_conc0 = time.monotonic_ns()
    for _ in range(200):
        await sem.acquire()
        req_id += 1
        inflight[req_id] = time.monotonic_ns()
        proc.stdin.write((json.dumps({"jsonrpc": "2.0", "id": req_id, "method": "tools/call", "params": {"name": "ping", "arguments": {}}}) + "\n").encode())
        await proc.stdin.drain()
    await done_ev.wait()
    await rtask
    conc_rps = 200.0 / ((time.monotonic_ns() - t_conc0) / 1e9)

    # 3. Syscall-active 100 io_work calls
    io_lats = []
    for _ in range(100):
        req_id += 1
        io_lats.append(await rpc({"jsonrpc": "2.0", "id": req_id, "method": "tools/call", "params": {"name": "io_work", "arguments": {}}}))

    # Measure proxy RSS before shutdown
    rss_kib = 0
    try:
        with open(f"/proc/{proc.pid}/status") as f:
            for l in f:
                if l.startswith("VmRSS:"):
                    rss_kib = int(l.split()[1])
                    break
    except OSError:
        pass

    t_shut0 = time.monotonic_ns()
    proc.stdin.close()
    rc = await proc.wait()
    shutdown_ms = (time.monotonic_ns() - t_shut0) / 1e6
    assert rc == 0, f"{mode} exited {rc}"

    storage_bytes = _dir_bytes(state_dir) if mode != "raw" else 0
    return {
        "mode": mode,
        "ttfr_ms": round(ttfr_ms, 2),
        "shutdown_ms": round(shutdown_ms, 2),
        "seq_lats": seq_lats,
        "seq_rps": seq_rps,
        "conc_lats": conc_lats,
        "conc_rps": conc_rps,
        "io_lats": io_lats,
        "proxy_rss_kib": rss_kib,
        "storage_bytes": storage_bytes,
    }


def main():
    modes = ["raw", "wrap_none", "wrap_preload", "wrap_ebpf"]
    reps = 3
    rng = random.Random(42)

    with tempfile.TemporaryDirectory(prefix="mcpb_m5_bench_") as td:
        srv_path = os.path.join(td, "srv.py")
        with open(srv_path, "w") as f:
            f.write(MCP_BENCH_SERVER)

        all_runs = {m: [] for m in modes}
        for rep in range(1, reps + 1):
            order = list(modes)
            rng.shuffle(order)
            for m in order:
                sdir = os.path.join(td, f"state_{rep}_{m}")
                os.makedirs(sdir, exist_ok=True)
                res = asyncio.run(_bench_one(m, srv_path, sdir))
                all_runs[m].append(res)
                shutil.rmtree(sdir, ignore_errors=True)

        summary = {}
        for m in modes:
            runs = all_runs[m]
            seq_all = sorted(x for r in runs for x in r["seq_lats"])
            conc_all = sorted(x for r in runs for x in r["conc_lats"])
            io_all = sorted(x for r in runs for x in r["io_lats"])
            summary[m] = {
                "samples_per_bucket": len(seq_all),
                "ttfr_median_ms": round(statistics.median([r["ttfr_ms"] for r in runs]), 2),
                "shutdown_median_ms": round(statistics.median([r["shutdown_ms"] for r in runs]), 2),
                "seq_p50_ms": round(_percentile(seq_all, 0.50), 3),
                "seq_p95_ms": round(_percentile(seq_all, 0.95), 3),
                "seq_p99_ms": round(_percentile(seq_all, 0.99), 3),
                "seq_rps_median": round(statistics.median([r["seq_rps"] for r in runs]), 1),
                "conc_p50_ms": round(_percentile(conc_all, 0.50), 3),
                "conc_p95_ms": round(_percentile(conc_all, 0.95), 3),
                "conc_p99_ms": round(_percentile(conc_all, 0.99), 3),
                "conc_rps_median": round(statistics.median([r["conc_rps"] for r in runs]), 1),
                "io_p50_ms": round(_percentile(io_all, 0.50), 3),
                "io_p95_ms": round(_percentile(io_all, 0.95), 3),
                "proxy_rss_kib_median": statistics.median([r["proxy_rss_kib"] for r in runs]),
                "storage_bytes_median": statistics.median([r["storage_bytes"] for r in runs]),
            }

        none_p95 = summary["wrap_none"]["seq_p95_ms"]
        for m in ("wrap_preload", "wrap_ebpf"):
            summary[m]["seq_p95_overhead_vs_wrap_none_pct"] = round(((summary[m]["seq_p95_ms"] - none_p95) / none_p95) * 100.0, 2)

        out_path = "benchmarks/results/ebpf-experimental/linux_m5_wrap_comparison.json"
        os.makedirs(os.path.dirname(out_path), exist_ok=True)
        with open(out_path, "w") as f:
            json.dump({"environment": {"os": platform.platform(), "kernel": platform.release(), "arch": platform.machine()}, "summary": summary}, f, indent=2)
        print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
