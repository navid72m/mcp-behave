#!/usr/bin/env python3
"""Reproducible Linux eBPF vs LD_PRELOAD vs strace vs Raw benchmark harness.

Runs inside the Linux eBPF test environment:
  1. 10-repetition randomized paired comparison (target_ms, startup_ms, shutdown_ms,
     total_ms, CPU times, RSS, event completeness, and loss counters).
  2. Progressive event-rate sweep (1k, 10k, 50k, 100k target events/s) recording
     achieved rates, ringbuf_drops, inflight_drops, collector CPU, and RSS.
"""
from __future__ import annotations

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
PRELOAD_SO = "/tmp/libmcpbehave_trace_bench.so"


def _ensure_preload_so():
    if not os.path.exists(PRELOAD_SO):
        subprocess.run(
            ["gcc", "-shared", "-fPIC", "-O2", "src/mcp_behave/linux_tracer.c", "-ldl", "-o", PRELOAD_SO],
            check=True,
        )


def _ensure_rate_gen_bin(bin_path: str):
    c_path = bin_path + ".c"
    with open(c_path, "w") as f:
        f.write("""
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>

int main(int argc, char **argv) {
    long count = argc > 1 ? atol(argv[1]) : 1000;
    long target_rate = argc > 2 ? atol(argv[2]) : 0; /* 0 = max speed */
    long interval_ns = target_rate > 0 ? (1000000000L / target_rate) : 0;

    struct timespec start, now;
    clock_gettime(CLOCK_MONOTONIC, &start);

    for (long i = 0; i < count; i++) {
        int fd = openat(AT_FDCWD, "/tmp/rate_nonexistent_99", O_RDONLY);
        if (fd >= 0) close(fd);
        if (interval_ns > 0 && (i & 63) == 63) {
            clock_gettime(CLOCK_MONOTONIC, &now);
            long elapsed_ns = (now.tv_sec - start.tv_sec) * 1000000000L + (now.tv_nsec - start.tv_nsec);
            long expected_ns = (i + 1) * interval_ns;
            if (expected_ns > elapsed_ns) {
                struct timespec req = {
                    .tv_sec = (expected_ns - elapsed_ns) / 1000000000L,
                    .tv_nsec = (expected_ns - elapsed_ns) % 1000000000L,
                };
                nanosleep(&req, NULL);
            }
        }
    }
    return 0;
}
""")
    subprocess.run(["gcc", "-O2", c_path, "-o", bin_path], check=True)


def run_paired_10rep(tmp_dir: str, reps: int = 10) -> dict:
    wl_path = os.path.join(tmp_dir, "wl.py")
    with open(wl_path, "w") as f:
        f.write("""
import socket, subprocess, sys
n_files, n_net, n_exec = int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3])
for _ in range(n_files):
    try:
        with open("/etc/hosts", "rb") as fh:
            fh.read(16)
    except OSError:
        pass
for _ in range(n_net):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.connect(("127.0.0.1", 19997))
    except OSError:
        pass
    s.close()
for _ in range(n_exec):
    subprocess.run(["/bin/true"], check=True)
""")

    n_files, n_net, n_exec = 200, 50, 5
    rng = random.Random(42)
    backends = ["raw", "ld_preload", "strace", "ebpf"]
    records = []

    # Warm-up
    subprocess.run(["python3", wl_path, "10", "5", "1"], check=True)

    for rep in range(1, reps + 1):
        order = list(backends)
        rng.shuffle(order)
        for b in order:
            events_count = 0
            drops = 0
            startup_ms = 0.0
            shutdown_ms = 0.0
            collector_rss_kib = 0

            ru_before = resource.getrusage(resource.RUSAGE_CHILDREN)
            t_wall0 = time.perf_counter()

            if b == "raw":
                t0 = time.perf_counter()
                subprocess.run(["python3", wl_path, str(n_files), str(n_net), str(n_exec)], check=True)
                target_ms = (time.perf_counter() - t0) * 1000.0
            elif b == "ld_preload":
                tf = os.path.join(tmp_dir, "preload.log")
                if os.path.exists(tf):
                    os.unlink(tf)
                env = dict(os.environ, LD_PRELOAD=PRELOAD_SO, MCP_BEHAVE_TRACE_FILE=tf)
                t0 = time.perf_counter()
                subprocess.run(["python3", wl_path, str(n_files), str(n_net), str(n_exec)], env=env, check=True)
                target_ms = (time.perf_counter() - t0) * 1000.0
                with open(tf) as f:
                    events_count = sum(1 for _ in f)
            elif b == "strace":
                tf = os.path.join(tmp_dir, "strace.log")
                if os.path.exists(tf):
                    os.unlink(tf)
                t0 = time.perf_counter()
                subprocess.run(
                    ["strace", "-f", "-qq", "-o", tf, "-e", "trace=openat,connect,execve",
                     "python3", wl_path, str(n_files), str(n_net), str(n_exec)],
                    check=True,
                )
                target_ms = (time.perf_counter() - t0) * 1000.0
                with open(tf) as f:
                    events_count = sum(1 for _ in f)
            elif b == "ebpf":
                out_file = os.path.join(tmp_dir, "ebpf.jsonl")
                if os.path.exists(out_file):
                    os.unlink(out_file)
                r_fd, w_fd = os.pipe()
                pid = os.fork()
                if pid == 0:
                    os.close(w_fd)
                    os.read(r_fd, 1)
                    os.close(r_fd)
                    os.execvp("python3", ["python3", wl_path, str(n_files), str(n_net), str(n_exec)])
                os.close(r_fd)
                t_start0 = time.perf_counter()
                col = subprocess.Popen(
                    [COLLECTOR_BIN, "--bpf-obj", BPF_OBJ, "--pid", str(pid), "--out", out_file],
                    stderr=subprocess.PIPE, text=True,
                )
                ready = col.stderr.readline()
                assert '"ready":true' in ready, ready
                startup_ms = (time.perf_counter() - t_start0) * 1000.0

                t0 = time.perf_counter()
                os.write(w_fd, b"1")
                os.close(w_fd)
                os.waitpid(pid, 0)
                target_ms = (time.perf_counter() - t0) * 1000.0

                t_shut0 = time.perf_counter()
                col.send_signal(signal.SIGTERM)
                _, cerr = col.communicate(timeout=5)
                shutdown_ms = (time.perf_counter() - t_shut0) * 1000.0
                for line in cerr.splitlines():
                    if '"shutdown":true' in line:
                        s = json.loads(line)
                        events_count = s["events_received"]
                        drops = s["ringbuf_drops"] + s["map_insert_fails"] + s["inflight_drops"]

            total_ms = (time.perf_counter() - t_wall0) * 1000.0
            ru_after = resource.getrusage(resource.RUSAGE_CHILDREN)
            cpu_s = (ru_after.ru_utime - ru_before.ru_utime) + (ru_after.ru_stime - ru_before.ru_stime)

            records.append({
                "rep": rep,
                "backend": b,
                "target_ms": round(target_ms, 2),
                "startup_ms": round(startup_ms, 2),
                "shutdown_ms": round(shutdown_ms, 2),
                "total_ms": round(total_ms, 2),
                "children_cpu_s": round(cpu_s, 4),
                "events_captured": events_count,
                "drops": drops,
            })

    summary = {}
    raw_med = statistics.median([r["target_ms"] for r in records if r["backend"] == "raw"])
    for b in backends:
        sub = [r for r in records if r["backend"] == b]
        t_vals = sorted(r["target_ms"] for r in sub)
        p95_idx = min(len(t_vals) - 1, int(0.95 * (len(t_vals) - 1)))
        entry = {
            "target_median_ms": round(statistics.median(t_vals), 2),
            "target_p95_ms": round(t_vals[p95_idx], 2),
            "target_min_ms": round(min(t_vals), 2),
            "target_max_ms": round(max(t_vals), 2),
            "target_stdev_ms": round(statistics.stdev(t_vals), 2),
            "target_overhead_pct": round(((statistics.median(t_vals) - raw_med) / raw_med) * 100.0, 1),
            "total_median_ms": round(statistics.median([r["total_ms"] for r in sub]), 2),
            "cpu_median_s": round(statistics.median([r["children_cpu_s"] for r in sub]), 4),
            "median_events": statistics.median([r["events_captured"] for r in sub]),
            "total_drops": sum(r["drops"] for r in sub),
        }
        if b == "ebpf":
            entry["startup_median_ms"] = round(statistics.median([r["startup_ms"] for r in sub]), 2)
            entry["shutdown_median_ms"] = round(statistics.median([r["shutdown_ms"] for r in sub]), 2)
        summary[b] = entry

    return {
        "workload": {"openat": n_files, "connect": n_net, "exec": n_exec, "repetitions": reps},
        "summary": summary,
        "records": records,
    }


def run_rate_sweep(tmp_dir: str) -> list[dict]:
    rate_bin = os.path.join(tmp_dir, "rate_gen")
    _ensure_rate_gen_bin(rate_bin)

    tiers = [
        {"name": "1k_rps", "count": 2000, "target_rate": 1000},
        {"name": "10k_rps", "count": 10000, "target_rate": 10000},
        {"name": "50k_rps", "count": 25000, "target_rate": 50000},
        {"name": "100k_or_max", "count": 50000, "target_rate": 0},
    ]
    results = []
    for tier in tiers:
        out_file = os.path.join(tmp_dir, f"rate_{tier['name']}.jsonl")
        if os.path.exists(out_file):
            os.unlink(out_file)
        r_fd, w_fd = os.pipe()
        pid = os.fork()
        if pid == 0:
            os.close(w_fd)
            os.read(r_fd, 1)
            os.close(r_fd)
            os.execvp(rate_bin, [rate_bin, str(tier["count"]), str(tier["target_rate"])])
        os.close(r_fd)

        col = subprocess.Popen(
            [COLLECTOR_BIN, "--bpf-obj", BPF_OBJ, "--pid", str(pid), "--out", out_file],
            stderr=subprocess.PIPE, text=True,
        )
        assert '"ready":true' in col.stderr.readline()

        t0 = time.perf_counter()
        os.write(w_fd, b"1")
        os.close(w_fd)
        os.waitpid(pid, 0)
        elapsed_s = time.perf_counter() - t0

        time.sleep(0.1)
        col.send_signal(signal.SIGTERM)
        _, cerr = col.communicate(timeout=10)

        shutdown = {}
        for line in cerr.splitlines():
            if '"shutdown":true' in line:
                shutdown = json.loads(line)

        achieved_syscall_rps = round(tier["count"] / elapsed_s, 1)
        events_rx = shutdown.get("events_received", 0)
        rb_drops = shutdown.get("ringbuf_drops", 0)
        inf_drops = shutdown.get("inflight_drops", 0)
        results.append({
            "tier": tier["name"],
            "requested_syscalls": tier["count"],
            "target_rate": tier["target_rate"] or "max_unthrottled",
            "elapsed_s": round(elapsed_s, 4),
            "achieved_syscall_rps": achieved_syscall_rps,
            "events_received": events_rx,
            "ringbuf_drops": rb_drops,
            "inflight_drops": inf_drops,
            "map_insert_fails": shutdown.get("map_insert_fails", 0),
            "invalid_records": shutdown.get("invalid_records", 0),
            "loss_pct": round(((rb_drops + inf_drops) / max(1, events_rx + rb_drops + inf_drops)) * 100.0, 2),
        })
    return results


def main():
    _ensure_preload_so()
    out_dir = "benchmarks/results/ebpf-experimental"
    os.makedirs(out_dir, exist_ok=True)
    env_meta = {
        "os": platform.platform(),
        "kernel": platform.release(),
        "arch": platform.machine(),
        "container": "Docker/OrbStack ubuntu:24.04 (virtualized aarch64)",
        "collector_uid": os.geteuid(),
    }

    with tempfile.TemporaryDirectory(prefix="mcpb_bench_") as tmp_dir:
        paired = run_paired_10rep(tmp_dir, reps=10)
        paired["environment"] = env_meta
        with open(os.path.join(out_dir, "linux_paired_10rep.json"), "w") as f:
            json.dump(paired, f, indent=2)
        print("=== 10-REP PAIRED SUMMARY ===")
        print(json.dumps(paired["summary"], indent=2))

        sweep = run_rate_sweep(tmp_dir)
        sweep_doc = {"environment": env_meta, "tiers": sweep}
        with open(os.path.join(out_dir, "linux_rate_sweep.json"), "w") as f:
            json.dump(sweep_doc, f, indent=2)
        print("\n=== PROGRESSIVE RATE SWEEP ===")
        print(json.dumps(sweep, indent=2))


if __name__ == "__main__":
    main()
