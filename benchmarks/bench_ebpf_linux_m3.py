#!/usr/bin/env python3
"""Milestone 3 Benchmark Suite (Linux only):
  1. Controlled sustained-rate sweep (1k..500k ops/s + unrestricted burst).
  2. Pipeline stage bottleneck profiling (kernel vs JSONL+fflush vs Python decode/analyze).
  3. End-to-end MCP audit comparison (untraced, ld_preload, strace, ebpf; 20 reps).
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import platform
import random
import resource
import signal
import statistics
import subprocess
import sys
import tempfile
import time

COLLECTOR_BIN = "src/mcp_behave/ebpf/build/mcp-behave-ebpf-collector"
BPF_OBJ = "src/mcp_behave/ebpf/build/mcp_behave.bpf.o"


def _compile_paced_gen(bin_path: str):
    c_path = bin_path + ".c"
    with open(c_path, "w") as f:
        f.write("""
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>

static inline long long now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000000000LL + ts.tv_nsec;
}

int main(int argc, char **argv) {
    long duration_ms = argc > 1 ? atol(argv[1]) : 5000;
    long target_rate = argc > 2 ? atol(argv[2]) : 1000;
    long max_ops     = argc > 3 ? atol(argv[3]) : 0; /* >0 for fixed-count burst */

    long long start = now_ns();
    long long end_ns = start + duration_ms * 1000000LL;
    long ops = 0;

    if (max_ops > 0) {
        for (ops = 0; ops < max_ops; ops++) {
            int fd = openat(AT_FDCWD, "/tmp/paced_nonexistent_99", O_RDONLY);
            if (fd >= 0) close(fd);
        }
    } else {
        double ns_per_op = 1e9 / (double)target_rate;
        while (1) {
            long long t = now_ns();
            if (t >= end_ns) break;
            long long expected_ops = (long long)((double)(t - start) / ns_per_op) + 1;
            while (ops < expected_ops) {
                int fd = openat(AT_FDCWD, "/tmp/paced_nonexistent_99", O_RDONLY);
                if (fd >= 0) close(fd);
                ops++;
            }
            if (target_rate <= 50000) {
                struct timespec req = {0, 50000}; /* 50 us sleep */
                nanosleep(&req, NULL);
            }
        }
    }
    long long elapsed_ns = now_ns() - start;
    fprintf(stderr, "OPS=%ld ELAPSED_NS=%lld\\n", ops, elapsed_ns);
    return 0;
}
""")
    subprocess.run(["gcc", "-O2", c_path, "-o", bin_path], check=True)


def run_sustained_rate_sweep(tmp_dir: str, tier_ms: int = 10000) -> list[dict]:
    gen_bin = os.path.join(tmp_dir, "paced_gen")
    _compile_paced_gen(gen_bin)

    tiers = [
        {"name": "1k_ops_s", "rate": 1000, "duration_ms": tier_ms, "max_ops": 0},
        {"name": "10k_ops_s", "rate": 10000, "duration_ms": tier_ms, "max_ops": 0},
        {"name": "25k_ops_s", "rate": 25000, "duration_ms": tier_ms, "max_ops": 0},
        {"name": "50k_ops_s", "rate": 50000, "duration_ms": tier_ms, "max_ops": 0},
        {"name": "100k_ops_s", "rate": 100000, "duration_ms": tier_ms, "max_ops": 0},
        {"name": "200k_ops_s", "rate": 200000, "duration_ms": tier_ms, "max_ops": 0},
        {"name": "500k_ops_s", "rate": 500000, "duration_ms": tier_ms, "max_ops": 0},
        {"name": "unrestricted_burst_100k", "rate": 0, "duration_ms": 0, "max_ops": 100000},
    ]

    results = []
    for tier in tiers:
        out_file = os.path.join(tmp_dir, f"sweep_{tier['name']}.jsonl")
        if os.path.exists(out_file):
            os.unlink(out_file)

        r_fd, w_fd = os.pipe()
        gen_err_r, gen_err_w = os.pipe()
        pid = os.fork()
        if pid == 0:
            os.close(w_fd)
            os.close(gen_err_r)
            os.dup2(gen_err_w, 2)
            os.close(gen_err_w)
            os.read(r_fd, 1)
            os.close(r_fd)
            os.execvp(gen_bin, [gen_bin, str(tier["duration_ms"]), str(tier["rate"]), str(tier["max_ops"])])
        os.close(r_fd)
        os.close(gen_err_w)

        col = subprocess.Popen(
            [COLLECTOR_BIN, "--bpf-obj", BPF_OBJ, "--pid", str(pid), "--out", out_file],
            stderr=subprocess.PIPE, text=True,
        )
        assert '"ready":true' in col.stderr.readline()

        os.write(w_fd, b"1")
        os.close(w_fd)
        os.waitpid(pid, 0)
        gen_out = os.read(gen_err_r, 4096).decode()
        os.close(gen_err_r)

        ops = 0
        elapsed_ns = 1
        for tok in gen_out.strip().split():
            if tok.startswith("OPS="):
                ops = int(tok.split("=")[1])
            elif tok.startswith("ELAPSED_NS="):
                elapsed_ns = int(tok.split("=")[1])

        time.sleep(0.15)
        col.send_signal(signal.SIGTERM)
        _, cerr = col.communicate(timeout=10)
        shutdown = {}
        for line in cerr.splitlines():
            if '"shutdown":true' in line:
                shutdown = json.loads(line)

        elapsed_s = elapsed_ns / 1e9
        achieved_op_rate = ops / elapsed_s
        events_rx = shutdown.get("events_received", 0)
        rb_drops = shutdown.get("ringbuf_drops", 0)
        inf_drops = shutdown.get("inflight_drops", 0)
        map_fails = shutdown.get("map_insert_fails", 0)
        inv = shutdown.get("invalid_records", 0)
        kernel_loss = rb_drops + inf_drops + map_fails
        total_accounted = events_rx + kernel_loss

        results.append({
            "tier": tier["name"],
            "requested_op_rate": tier["rate"] or "unrestricted",
            "duration_s": round(elapsed_s, 3),
            "target_ops": ops,
            "achieved_op_rate": round(achieved_op_rate, 1),
            "delivered_event_rate": round(events_rx / elapsed_s, 1),
            "events_received": events_rx,
            "kernel_loss": kernel_loss,
            "ringbuf_drops": rb_drops,
            "inflight_drops": inf_drops,
            "map_insert_fails": map_fails,
            "userspace_invalid_records": inv,
            "loss_pct": round((kernel_loss / max(1, total_accounted)) * 100.0, 2),
            "loss_status": "known_nonzero" if kernel_loss > 0 else "known_zero",
        })
        if os.path.exists(out_file):
            os.unlink(out_file)
    return results


def run_bottleneck_profile(tmp_dir: str) -> dict:
    """Isolate pipeline stage costs on a fixed 20,000-openat workload."""
    gen_bin = os.path.join(tmp_dir, "paced_gen")
    if not os.path.exists(gen_bin):
        _compile_paced_gen(gen_bin)

    N = 20000
    # 1. Raw target execution (20,000 openat at 25k/s -> ~0.8s)
    t0 = time.perf_counter()
    subprocess.run([gen_bin, "0", "0", str(N)], stderr=subprocess.DEVNULL, check=True)
    raw_ms = (time.perf_counter() - t0) * 1000.0

    # 2. Collector writing to /dev/null (isolates kernel BPF + ringbuf + collector poll)
    r_fd, w_fd = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(w_fd); os.read(r_fd, 1); os.close(r_fd)
        os.execvp(gen_bin, [gen_bin, "0", "0", str(N)])
    os.close(r_fd)
    col = subprocess.Popen([COLLECTOR_BIN, "--bpf-obj", BPF_OBJ, "--pid", str(pid), "--out", "/dev/null"], stderr=subprocess.PIPE, text=True)
    assert '"ready":true' in col.stderr.readline()
    t0 = time.perf_counter()
    os.write(w_fd, b"1"); os.close(w_fd)
    os.waitpid(pid, 0)
    devnull_target_ms = (time.perf_counter() - t0) * 1000.0
    time.sleep(0.1)
    col.send_signal(signal.SIGTERM)
    _, cerr_null = col.communicate(timeout=10)
    stats_null = [json.loads(l) for l in cerr_null.splitlines() if '"shutdown":true' in l][0]

    # 3. Collector writing JSONL to disk (adds fprintf + fflush I/O)
    out_file = os.path.join(tmp_dir, "prof.jsonl")
    r_fd, w_fd = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(w_fd); os.read(r_fd, 1); os.close(r_fd)
        os.execvp(gen_bin, [gen_bin, "0", "0", str(N)])
    os.close(r_fd)
    col = subprocess.Popen([COLLECTOR_BIN, "--bpf-obj", BPF_OBJ, "--pid", str(pid), "--out", out_file], stderr=subprocess.PIPE, text=True)
    assert '"ready":true' in col.stderr.readline()
    t0 = time.perf_counter()
    os.write(w_fd, b"1"); os.close(w_fd)
    os.waitpid(pid, 0)
    file_target_ms = (time.perf_counter() - t0) * 1000.0
    time.sleep(0.1)
    col.send_signal(signal.SIGTERM)
    _, cerr_file = col.communicate(timeout=10)
    stats_file = [json.loads(l) for l in cerr_file.splitlines() if '"shutdown":true' in l][0]

    # 4. Python JSONL parse + BehavioralEvent construction
    from mcp_behave.ebpf import EbpfCollector
    from mcp_behave.events import events_to_profile
    c = EbpfCollector(raw_jsonl_path=out_file)
    t_py0 = time.perf_counter()
    evts = c._parse_raw_jsonl()
    py_parse_ms = (time.perf_counter() - t_py0) * 1000.0

    # 5. Python events_to_profile()
    t_prof0 = time.perf_counter()
    _ = events_to_profile(evts)
    py_profile_ms = (time.perf_counter() - t_prof0) * 1000.0

    return {
        "workload_openat_count": N,
        "raw_target_ms": round(raw_ms, 2),
        "ebpf_devnull_target_ms": round(devnull_target_ms, 2),
        "ebpf_devnull_stats": stats_null,
        "ebpf_jsonl_target_ms": round(file_target_ms, 2),
        "ebpf_jsonl_stats": stats_file,
        "python_jsonl_decode_ms": round(py_parse_ms, 2),
        "python_events_to_profile_ms": round(py_profile_ms, 2),
        "decoded_event_count": len(evts),
    }


def run_e2e_mcp_comparison(tmp_dir: str, reps: int = 20) -> dict:
    """Compare full mcp_behave.probe.run() end-to-end across backends."""
    sys.path.insert(0, os.path.abspath("src"))
    from mcp_behave import probe as probe_mod, report as report_mod

    srv_path = os.path.join(tmp_dir, "bench_mcp_srv.py")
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
        resp = {"jsonrpc":"2.0","id":mid,"result":{"protocolVersion":"2024-11-05","capabilities":{"tools":{}},"serverInfo":{"name":"bench-srv","version":"1"}}}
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

    backends = ["none", "preload", "strace", "ebpf"]
    rng = random.Random(42)
    records = []

    for rep in range(1, reps + 1):
        order = list(backends)
        rng.shuffle(order)
        for b in order:
            out_dir = os.path.join(tmp_dir, f"e2e_{rep}_{b}")
            t0 = time.perf_counter()
            asyncio.run(probe_mod.run([sys.executable, srv_path], call_timeout=5.0, tracer=b, out_dir=out_dir, rounds=1))
            audit_ms = (time.perf_counter() - t0) * 1000.0
            man = json.load(open(os.path.join(out_dir, "manifest.json")))
            rep_json = report_mod.report_json(out_dir, resolve_dns=False)
            eh = man["_stats"].get("ebpf_health") or {}
            records.append({
                "rep": rep,
                "backend": b,
                "audit_ms": round(audit_ms, 2),
                "events_received": eh.get("events_received"),
                "loss_status": eh.get("loss_status"),
                "findings_count": len(rep_json.get("findings", [])),
            })

    summary = {}
    none_med = statistics.median([r["audit_ms"] for r in records if r["backend"] == "none"])
    for b in backends:
        vals = sorted(r["audit_ms"] for r in records if r["backend"] == b)
        p95_idx = min(len(vals) - 1, int(0.95 * (len(vals) - 1)))
        summary[b] = {
            "audit_median_ms": round(statistics.median(vals), 2),
            "audit_p95_ms": round(vals[p95_idx], 2),
            "audit_min_ms": round(min(vals), 2),
            "audit_max_ms": round(max(vals), 2),
            "audit_stdev_ms": round(statistics.stdev(vals), 2),
            "overhead_vs_untraced_pct": round(((statistics.median(vals) - none_med) / none_med) * 100.0, 1),
            "median_findings": statistics.median([r["findings_count"] for r in records if r["backend"] == b]),
        }
    return {"repetitions": reps, "note": "20 reps characterize median/spread; not sufficient for reliable P99.", "summary": summary, "records": records}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", choices=("all", "profile-e2e", "sweep"), default="all")
    parser.add_argument("--tier-ms", type=int, default=10000)
    args = parser.parse_args()

    out_dir = "benchmarks/results/ebpf-experimental"
    os.makedirs(out_dir, exist_ok=True)
    env_meta = {
        "os": platform.platform(),
        "kernel": platform.release(),
        "arch": platform.machine(),
        "container": "Docker/OrbStack ubuntu:24.04 (virtualized aarch64)",
    }

    with tempfile.TemporaryDirectory(prefix="mcpb_m3_") as tmp_dir:
        if args.mode in ("all", "profile-e2e"):
            prof = {"environment": env_meta, "profile": run_bottleneck_profile(tmp_dir)}
            with open(os.path.join(out_dir, "linux_bottleneck_profile.json"), "w") as f:
                json.dump(prof, f, indent=2)
            print("=== BOTTLENECK PROFILE ===")
            print(json.dumps(prof["profile"], indent=2))

            e2e = {"environment": env_meta, **run_e2e_mcp_comparison(tmp_dir, reps=20)}
            with open(os.path.join(out_dir, "linux_e2e_mcp_20rep.json"), "w") as f:
                json.dump(e2e, f, indent=2)
            print("\n=== E2E MCP AUDIT COMPARISON (20 REPS) ===")
            print(json.dumps(e2e["summary"], indent=2))

        if args.mode in ("all", "sweep"):
            sweep = {"environment": env_meta, "tiers": run_sustained_rate_sweep(tmp_dir, tier_ms=args.tier_ms)}
            with open(os.path.join(out_dir, "linux_sustained_rate_sweep.json"), "w") as f:
                json.dump(sweep, f, indent=2)
            print("\n=== SUSTAINED RATE SWEEP ===")
            print(json.dumps(sweep["tiers"], indent=2))


if __name__ == "__main__":
    main()
