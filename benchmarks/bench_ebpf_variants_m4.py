#!/usr/bin/env python3
"""Milestone 4 Variant Waterfall & E2E Benchmark Runner (Linux only).

Measures full lifecycle stages (probe.run + report_json) across 10 repetitions
for a named optimization variant (A, B, C, D, E) and saves raw JSON.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import platform
import statistics
import sys
import tempfile
import time


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--variant", required=True, help="Variant label: A, B, C, D, E")
    parser.add_argument("--reps", type=int, default=10)
    args = parser.parse_args()

    sys.path.insert(0, os.path.abspath("src"))
    from mcp_behave import analyze as analyze_mod, probe as probe_mod, report as report_mod

    with tempfile.TemporaryDirectory(prefix="mcpb_m4_var_") as tmp_dir:
        srv_path = os.path.join(tmp_dir, "bench_srv.py")
        with open(srv_path, "w") as f:
            f.write("""
import json, socket, subprocess, sys
while True:
    line = sys.stdin.readline()
    if not line:
        break
    req = json.loads(line)
    mid, m = req.get("id"), req.get("method")
    if m == "initialize":
        resp = {"jsonrpc":"2.0","id":mid,"result":{"protocolVersion":"2024-11-05","capabilities":{"tools":{}},"serverInfo":{"name":"m4-bench","version":"1"}}}
    elif m == "tools/list":
        resp = {"jsonrpc":"2.0","id":mid,"result":{"tools":[{"name":"work","description":"Local helper","inputSchema":{"type":"object","properties":{}}}]}}
    elif m == "resources/list":
        resp = {"jsonrpc":"2.0","id":mid,"result":{"resources":[]}}
    elif m == "prompts/list":
        resp = {"jsonrpc":"2.0","id":mid,"result":{"prompts":[]}}
    elif m == "tools/call":
        for _ in range(20):
            open("/etc/hosts").read()
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.connect(("127.0.0.1", 19991))
        except OSError:
            pass
        s.close()
        subprocess.run(["/bin/true"], check=True)
        resp = {"jsonrpc":"2.0","id":mid,"result":{"content":[{"type":"text","text":"ok"}]}}
    else:
        continue
    sys.stdout.write(json.dumps(resp) + "\\n")
    sys.stdout.flush()
""")

        # Warm-up 1 run for none & ebpf
        for b in ("none", "ebpf"):
            asyncio.run(probe_mod.run([sys.executable, srv_path], call_timeout=5.0, tracer=b, out_dir=os.path.join(tmp_dir, f"warm_{b}"), rounds=1))

        records = []
        for rep in range(1, args.reps + 1):
            # Untraced baseline
            out_none = os.path.join(tmp_dir, f"none_{rep}")
            t0 = time.monotonic_ns()
            asyncio.run(probe_mod.run([sys.executable, srv_path], call_timeout=5.0, tracer="none", out_dir=out_none, rounds=1))
            none_probe_ms = (time.monotonic_ns() - t0) / 1e6

            # eBPF
            out_ebpf = os.path.join(tmp_dir, f"ebpf_{rep}")
            t0 = time.monotonic_ns()
            asyncio.run(probe_mod.run([sys.executable, srv_path], call_timeout=5.0, tracer="ebpf", out_dir=out_ebpf, rounds=1))
            ebpf_probe_ms = (time.monotonic_ns() - t0) / 1e6

            t_an0 = time.monotonic_ns()
            prof = analyze_mod.analyze(os.path.join(out_ebpf, "trace.log"))
            analyze_ms = (time.monotonic_ns() - t_an0) / 1e6

            t_rep0 = time.monotonic_ns()
            rep_json = report_mod.report_json(out_ebpf, resolve_dns=False)
            report_ms = (time.monotonic_ns() - t_rep0) / 1e6

            man = json.load(open(os.path.join(out_ebpf, "manifest.json")))
            eh = man["_stats"].get("ebpf_health") or {}
            records.append({
                "rep": rep,
                "none_probe_ms": round(none_probe_ms, 3),
                "ebpf_probe_ms": round(ebpf_probe_ms, 3),
                "analyze_ms": round(analyze_ms, 3),
                "report_ms": round(report_ms, 3),
                "events_received": eh.get("events_received", 0),
                "loss_status": eh.get("loss_status"),
                "probe_timings_ms": eh.get("probe_timings_ms", {}),
                "py_collector_start_ms": eh.get("py_collector_start_ms"),
                "py_collector_stop_ms": eh.get("py_collector_stop_ms"),
                "py_jsonl_decode_ms": eh.get("py_jsonl_decode_ms"),
                "c_timings_us": eh.get("timings_us", {}),
                "findings_count": len(rep_json.get("findings", [])),
            })

        def med(vals):
            return round(statistics.median(vals), 3)

        summary = {
            "variant": args.variant,
            "reps": args.reps,
            "none_probe_median_ms": med([r["none_probe_ms"] for r in records]),
            "ebpf_probe_median_ms": med([r["ebpf_probe_ms"] for r in records]),
            "analyze_median_ms": med([r["analyze_ms"] for r in records]),
            "report_median_ms": med([r["report_ms"] for r in records]),
            "waterfall_medians_ms": {
                "barrier_spawn_to_pid_ms": med([r["probe_timings_ms"].get("barrier_spawn_to_pid_ms", 0) for r in records]),
                "collector_start_ms": med([r["probe_timings_ms"].get("collector_start_ms", 0) for r in records]),
                "c_open_ms": round(med([r["c_timings_us"].get("open_us", 0) for r in records]) / 1000.0, 3),
                "c_load_ms": round(med([r["c_timings_us"].get("load_us", 0) for r in records]) / 1000.0, 3),
                "c_attach_ms": round(med([r["c_timings_us"].get("attach_us", 0) for r in records]) / 1000.0, 3),
                "c_reg_rb_ms": round(med([r["c_timings_us"].get("reg_rb_us", 0) for r in records]) / 1000.0, 3),
                "mcp_exercise_ms": med([r["probe_timings_ms"].get("mcp_exercise_ms", 0) for r in records]),
                "collector_stop_and_decode_ms": med([r["probe_timings_ms"].get("collector_stop_and_decode_ms", 0) for r in records]),
                "py_collector_stop_ms": med([r.get("py_collector_stop_ms", 0) for r in records]),
                "c_drain_ms": round(med([r["c_timings_us"].get("drain_us", 0) for r in records]) / 1000.0, 3),
                "c_stats_ms": round(med([r["c_timings_us"].get("stats_us", 0) for r in records]) / 1000.0, 3),
                "c_cleanup_ms": round(med([r["c_timings_us"].get("cleanup_us", 0) for r in records]) / 1000.0, 3),
                "py_jsonl_decode_ms": med([r.get("py_jsonl_decode_ms", 0) for r in records]),
                "trace_log_write_ms": med([r["probe_timings_ms"].get("trace_log_write_ms", 0) for r in records]),
            },
        }
        out_dir = "benchmarks/results/ebpf-experimental"
        os.makedirs(out_dir, exist_ok=True)
        out_path = os.path.join(out_dir, f"waterfall_variant_{args.variant}.json")
        with open(out_path, "w") as f:
            json.dump({"environment": {"os": platform.platform(), "kernel": platform.release(), "arch": platform.machine()}, "summary": summary, "records": records}, f, indent=2)
        print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
