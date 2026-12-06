#!/usr/bin/env python3
"""Milestone 7 Phase D: cProfile & stage-breakdown profiling of wrap --tracer ebpf."""

import asyncio
import cProfile
import json
import os
import pstats
import tempfile
import time
from pathlib import Path

from mcp_behave.wrap import run_proxy


SERVER_SCRIPT = """
import json, sys, os, tempfile

td = tempfile.mkdtemp(prefix="m7prof_")
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    req = json.loads(line)
    rid = req.get("id")
    m = req.get("method")
    if m == "initialize":
        resp = {"jsonrpc": "2.0", "id": rid, "result": {"protocolVersion": "2024-11-05", "capabilities": {}, "serverInfo": {"name": "prof", "version": "1"}}}
    elif m == "tools/list":
        resp = {"jsonrpc": "2.0", "id": rid, "result": {"tools": [{"name": "io_ping", "description": "io", "inputSchema": {"type": "object"}}]}}
    elif m == "tools/call":
        args = (req.get("params") or {}).get("arguments") or {}
        if args.get("do_io"):
            p = os.path.join(td, "f.txt")
            with open(p, "w") as f:
                f.write("x")
        resp = {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": "ok"}]}}
    else:
        resp = {"jsonrpc": "2.0", "id": rid, "result": {}}
    sys.stdout.write(json.dumps(resp) + "\\n")
    sys.stdout.flush()
"""


class CaptureWriter:
    def __init__(self):
        self._buf = bytearray()
        self._waiters = {}

    def write(self, data: bytes):
        self._buf.extend(data)
        while b"\n" in self._buf:
            line, _, rest = self._buf.partition(b"\n")
            self._buf = bytearray(rest)
            try:
                msg = json.loads(line.decode())
                rid = msg.get("id")
                if rid in self._waiters and not self._waiters[rid].done():
                    self._waiters[rid].set_result(msg)
            except Exception:
                pass

    async def drain(self):
        return None

    async def wait_for(self, rid, timeout=10.0):
        fut = self._waiters.get(rid)
        if fut is None:
            fut = asyncio.get_running_loop().create_future()
            self._waiters[rid] = fut
        return await asyncio.wait_for(fut, timeout=timeout)


async def run_profiled(tracer_mode: str, n_calls: int = 500):
    with tempfile.TemporaryDirectory(prefix=f"m7prof_{tracer_mode}_") as td:
        srv = Path(td) / "srv.py"
        srv.write_text(SERVER_SCRIPT)
        reader = asyncio.StreamReader()
        writer = CaptureWriter()

        timings = {}

        async def feeder():
            t0 = time.perf_counter()
            reader.feed_data((json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}) + "\n").encode())
            await writer.wait_for(1)
            timings["init_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)

            reader.feed_data((json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}) + "\n").encode())
            await writer.wait_for(2)

            seq_lats = []
            for i in range(n_calls):
                rid = 100 + i
                c0 = time.perf_counter()
                reader.feed_data((json.dumps({
                    "jsonrpc": "2.0", "id": rid, "method": "tools/call",
                    "params": {"name": "io_ping", "arguments": {"do_io": True}}
                }) + "\n").encode())
                await writer.wait_for(rid)
                seq_lats.append((time.perf_counter() - c0) * 1000.0)
            seq_lats.sort()
            timings["io_calls"] = n_calls
            timings["io_p50_ms"] = round(seq_lats[len(seq_lats) // 2], 3)
            timings["io_p95_ms"] = round(seq_lats[int(len(seq_lats) * 0.95)], 3)
            timings["io_p99_ms"] = round(seq_lats[int(len(seq_lats) * 0.99)], 3)
            timings["total_loop_ms"] = round(sum(seq_lats), 2)
            reader.feed_eof()

        pr = cProfile.Profile()
        pr.enable()
        task = asyncio.create_task(feeder())
        rc = await run_proxy(
            server_cmd=["/opt/venv/bin/python3", str(srv)],
            server_id=f"prof_{tracer_mode}",
            state_dir=td,
            stdin_reader_override=reader,
            stdout_writer_override=writer,
            enable_reverify=False,
            enable_trace=(tracer_mode != "none"),
            tracer=tracer_mode,
        )
        await task
        pr.disable()
        assert rc == 0

        ps = pstats.Stats(pr).sort_stats("cumtime")
        top_funcs = []
        for func, (cc, nc, tt, ct, callers) in sorted(ps.stats.items(), key=lambda kv: kv[1][3], reverse=True)[:15]:
            top_funcs.append({
                "file": os.path.basename(func[0]),
                "line": func[1],
                "func": func[2],
                "ncalls": nc,
                "tottime_ms": round(tt * 1000.0, 2),
                "cumtime_ms": round(ct * 1000.0, 2),
            })
        return {"tracer": tracer_mode, "timings": timings, "top_cumtime": top_funcs}


def main():
    res = {}
    for mode in ("none", "ebpf"):
        res[mode] = asyncio.run(run_profiled(mode, n_calls=500))
    out_path = Path("benchmarks/results/ebpf-experimental/m7_phase_d_profile.json")
    out_path.write_text(json.dumps(res, indent=2) + "\n")
    print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
