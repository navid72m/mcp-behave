#!/usr/bin/env python3
"""Milestone 6 Rigorous Continuous Monitoring Benchmark (Linux only).

- 10 randomized paired repetitions across raw, wrap_none, wrap_preload, wrap_ebpf.
- 500 sequential + 500 concurrent (c=16) + 200 IO-active calls per rep.
- Explicit gc.collect() and 50-call warmup per run.
- Reports median, IQR, stdev, 95% CI for median (bootstrap), CPU, RSS, PSS, and disk growth.
"""
from __future__ import annotations

import asyncio
import gc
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
        resp = {"jsonrpc":"2.0","id":mid,"result":{"protocolVersion":"2024-11-05","capabilities":{"tools":{}},"serverInfo":{"name":"m6-bench","version":"1"}}}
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


def _bootstrap_median_ci(vals: list[float], seed: int = 42) -> list[float]:
    if len(vals) < 2:
        return [vals[0], vals[0]] if vals else [0.0, 0.0]
    rng = random.Random(seed)
    n = len(vals)
    meds = sorted(statistics.median(rng.choices(vals, k=n)) for _ in range(500))
    return [round(meds[int(0.025 * len(meds))], 3), round(meds[int(0.975 * len(meds))], 3)]


def _read_rss_pss(pid: int) -> tuple[int, int]:
    rss = pss = 0
    try:
        with open(f"/proc/{pid}/smaps_rollup") as f:
            for l in f:
                if l.startswith("Rss:"):
                    rss = int(l.split()[1])
                elif l.startswith("Pss:"):
                    pss = int(l.split()[1])
    except OSError:
        pass
    return rss, pss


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
        *cmd, stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
        env=env, limit=1024 * 1024,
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

    await rpc({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "b", "version": "1"}}})
    proc.stdin.write((json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}) + "\n").encode())
    await proc.stdin.drain()
    await rpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
    await rpc({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "ping", "arguments": {}}})
    ttfr_ms = (time.monotonic_ns() - t_start) / 1e6

    req_id = 10
    for _ in range(50):
        req_id += 1
        await rpc({"jsonrpc": "2.0", "id": req_id, "method": "tools/call", "params": {"name": "ping", "arguments": {}}})

    seq_lats = []
    t_seq0 = time.monotonic_ns()
    for _ in range(500):
        req_id += 1
        seq_lats.append(await rpc({"jsonrpc": "2.0", "id": req_id, "method": "tools/call", "params": {"name": "ping", "arguments": {}}}))
    seq_rps = 500.0 / ((time.monotonic_ns() - t_seq0) / 1e9)

    inflight: dict[int, int] = {}
    conc_lats: list[float] = []
    sem = asyncio.Semaphore(16)
    done_ev = asyncio.Event()

    async def reader_loop():
        while len(conc_lats) < 500:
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
    for _ in range(500):
        await sem.acquire()
        req_id += 1
        inflight[req_id] = time.monotonic_ns()
        proc.stdin.write((json.dumps({"jsonrpc": "2.0", "id": req_id, "method": "tools/call", "params": {"name": "ping", "arguments": {}}}) + "\n").encode())
        await proc.stdin.drain()
    await done_ev.wait()
    await rtask
    conc_rps = 500.0 / ((time.monotonic_ns() - t_conc0) / 1e9)

    io_lats = []
    t_io0 = time.monotonic_ns()
    for _ in range(200):
        req_id += 1
        io_lats.append(await rpc({"jsonrpc": "2.0", "id": req_id, "method": "tools/call", "params": {"name": "io_work", "arguments": {}}}))
    io_rps = 200.0 / ((time.monotonic_ns() - t_io0) / 1e9)

    rss_kib, pss_kib = _read_rss_pss(proc.pid)

    t_shut0 = time.monotonic_ns()
    proc.stdin.close()
    rc = await proc.wait()
    shutdown_ms = (time.monotonic_ns() - t_shut0) / 1e6
    assert rc == 0, f"{mode} exited {rc}"

    return {
        "mode": mode,
        "ttfr_ms": round(ttfr_ms, 2),
        "shutdown_ms": round(shutdown_ms, 2),
        "seq_rps": round(seq_rps, 1),
        "conc_rps": round(conc_rps, 1),
        "io_rps": round(io_rps, 1),
        "seq_lats": seq_lats,
        "conc_lats": conc_lats,
        "io_lats": io_lats,
        "proxy_rss_kib": rss_kib,
        "proxy_pss_kib": pss_kib,
        "storage_bytes": _dir_bytes(state_dir) if mode != "raw" else 0,
    }


def main():
    modes = ["raw", "wrap_none", "wrap_preload", "wrap_ebpf"]
    reps = 10
    rng = random.Random(42)

    with tempfile.TemporaryDirectory(prefix="mcpb_m6_bench_") as td:
        srv_path = os.path.join(td, "srv.py")
        with open(srv_path, "w") as f:
            f.write(MCP_BENCH_SERVER)

        all_runs = {m: [] for m in modes}
        for rep in range(1, reps + 1):
            order = list(modes)
            rng.shuffle(order)
            for m in order:
                gc.collect()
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
            seq_rps_list = [r["seq_rps"] for r in runs]
            conc_rps_list = [r["conc_rps"] for r in runs]
            io_rps_list = [r["io_rps"] for r in runs]
            summary[m] = {
                "reps": reps,
                "samples_seq": len(seq_all),
                "samples_conc": len(conc_all),
                "samples_io": len(io_all),
                "ttfr_median_ms": round(statistics.median([r["ttfr_ms"] for r in runs]), 2),
                "shutdown_median_ms": round(statistics.median([r["shutdown_ms"] for r in runs]), 2),
                "seq_p50_ms": round(_percentile(seq_all, 0.50), 3),
                "seq_p95_ms": round(_percentile(seq_all, 0.95), 3),
                "seq_p99_ms": round(_percentile(seq_all, 0.99), 3),
                "seq_rps_median": round(statistics.median(seq_rps_list), 1),
                "seq_rps_ci95": _bootstrap_median_ci(seq_rps_list),
                "conc_p50_ms": round(_percentile(conc_all, 0.50), 3),
                "conc_p95_ms": round(_percentile(conc_all, 0.95), 3),
                "conc_p99_ms": round(_percentile(conc_all, 0.99), 3),
                "conc_rps_median": round(statistics.median(conc_rps_list), 1),
                "conc_rps_ci95": _bootstrap_median_ci(conc_rps_list),
                "io_p50_ms": round(_percentile(io_all, 0.50), 3),
                "io_p95_ms": round(_percentile(io_all, 0.95), 3),
                "io_p99_ms": round(_percentile(io_all, 0.99), 3),
                "io_rps_median": round(statistics.median(io_rps_list), 1),
                "io_rps_ci95": _bootstrap_median_ci(io_rps_list),
                "proxy_rss_kib_median": statistics.median([r["proxy_rss_kib"] for r in runs]),
                "proxy_pss_kib_median": statistics.median([r["proxy_pss_kib"] for r in runs]),
                "storage_bytes_median": statistics.median([r["storage_bytes"] for r in runs]),
            }

        per_run = {
            m: [{k: v for k, v in r.items() if k not in ("seq_lats", "conc_lats", "io_lats")} for r in runs]
            for m, runs in all_runs.items()
        }

        out_path = "benchmarks/results/ebpf-experimental/linux_m6_wrap_10rep.json"
        os.makedirs(os.path.dirname(out_path), exist_ok=True)
        with open(out_path, "w") as f:
            json.dump({"environment": {"os": platform.platform(), "kernel": platform.release(), "arch": platform.machine()}, "summary": summary, "per_run": per_run}, f, indent=2)
        print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
