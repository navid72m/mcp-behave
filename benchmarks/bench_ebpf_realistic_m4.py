#!/usr/bin/env python3
"""Milestone 4 Realistic Workload Duration Sweep, Persistent Collector & Smooth Rate Study (Linux only)."""
from __future__ import annotations

import asyncio
import json
import os
import platform
import random
import signal
import statistics
import subprocess
import sys
import tempfile
import time

COLLECTOR_BIN = "src/mcp_behave/ebpf/build/mcp-behave-ebpf-collector"
BPF_OBJ = "src/mcp_behave/ebpf/build/mcp_behave.bpf.o"


def run_realistic_durations(tmp_dir: str) -> list[dict]:
    sys.path.insert(0, os.path.abspath("src"))
    from mcp_behave import probe as probe_mod

    srv_path = os.path.join(tmp_dir, "dur_srv.py")
    with open(srv_path, "w") as f:
        f.write("""
import json, os, socket, sys, time
SLEEP_S = float(os.environ.get("BENCH_SLEEP_S", "0.0"))
while True:
    line = sys.stdin.readline()
    if not line:
        break
    req = json.loads(line)
    mid, m = req.get("id"), req.get("method")
    if m == "initialize":
        resp = {"jsonrpc":"2.0","id":mid,"result":{"protocolVersion":"2024-11-05","capabilities":{"tools":{}},"serverInfo":{"name":"dur","version":"1"}}}
    elif m == "tools/list":
        resp = {"jsonrpc":"2.0","id":mid,"result":{"tools":[{"name":"work","description":"Work","inputSchema":{"type":"object","properties":{}}}]}}
    elif m == "resources/list":
        resp = {"jsonrpc":"2.0","id":mid,"result":{"resources":[]}}
    elif m == "prompts/list":
        resp = {"jsonrpc":"2.0","id":mid,"result":{"prompts":[]}}
    elif m == "tools/call":
        for _ in range(10):
            open("/etc/hosts").read()
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.connect(("127.0.0.1", 19991))
        except OSError:
            pass
        s.close()
        if SLEEP_S > 0:
            time.sleep(SLEEP_S)
        resp = {"jsonrpc":"2.0","id":mid,"result":{"content":[{"type":"text","text":"ok"}]}}
    else:
        continue
    sys.stdout.write(json.dumps(resp) + "\\n")
    sys.stdout.flush()
""")

    configs = [
        {"label": "20ms", "sleep_s": 0.0, "reps": 5},
        {"label": "100ms", "sleep_s": 0.085, "reps": 5},
        {"label": "500ms", "sleep_s": 0.485, "reps": 3},
        {"label": "1s", "sleep_s": 0.985, "reps": 3},
        {"label": "5s", "sleep_s": 4.985, "reps": 2},
    ]
    backends = ["none", "preload", "strace", "ebpf"]
    rng = random.Random(42)
    results = []

    for cfg in configs:
        os.environ["BENCH_SLEEP_S"] = str(cfg["sleep_s"])
        recs = {b: [] for b in backends}
        ebpf_events = []
        ebpf_drops = 0

        for rep in range(1, cfg["reps"] + 1):
            order = list(backends)
            rng.shuffle(order)
            for b in order:
                out_dir = os.path.join(tmp_dir, f"d_{cfg['label']}_{rep}_{b}")
                t0 = time.monotonic_ns()
                asyncio.run(probe_mod.run([sys.executable, srv_path], call_timeout=10.0, tracer=b, out_dir=out_dir, rounds=1, unsafe_host=True))
                ms = (time.monotonic_ns() - t0) / 1e6
                recs[b].append(ms)
                if b == "ebpf":
                    man = json.load(open(os.path.join(out_dir, "manifest.json")))
                    eh = man["_stats"].get("ebpf_health") or {}
                    ebpf_events.append(eh.get("events_received", 0))
                    ebpf_drops += eh.get("ringbuf_drops", 0) + eh.get("map_insert_fails", 0) + eh.get("inflight_drops", 0)

        base_med = statistics.median(recs["none"])
        row = {"workload": cfg["label"], "reps": cfg["reps"], "ebpf_median_events": statistics.median(ebpf_events), "ebpf_total_drops": ebpf_drops}
        for b in backends:
            m = statistics.median(recs[b])
            row[f"{b}_median_ms"] = round(m, 2)
            row[f"{b}_delta_ms"] = round(m - base_med, 2)
            row[f"{b}_overhead_pct"] = round(((m - base_med) / base_med) * 100.0, 2)
        results.append(row)
    return results


def run_persistent_collector_bench(tmp_dir: str) -> dict:
    """Measure standalone persistent collector idle CPU, RSS, and active steady-state overhead."""
    out_file = os.path.join(tmp_dir, "persist.jsonl")
    r_fd, w_fd = os.pipe()
    done_r, done_w = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(w_fd); os.close(done_r)
        os.read(r_fd, 1); os.close(r_fd)
        # Phase 1: 2s idle
        time.sleep(2.0)
        # Phase 2: 1,000 openat + connect ops
        import socket
        for _ in range(1000):
            open("/etc/hosts").read()
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                s.connect(("127.0.0.1", 19991))
            except OSError:
                pass
            s.close()
        os.write(done_w, b"1"); os.close(done_w)
        os._exit(0)
    os.close(r_fd); os.close(done_w)

    col = subprocess.Popen([COLLECTOR_BIN, "--bpf-obj", BPF_OBJ, "--pid", str(pid), "--out", out_file], stderr=subprocess.PIPE, text=True)
    assert '"ready":true' in col.stderr.readline()
    os.write(w_fd, b"1"); os.close(w_fd)

    # Sample collector CPU & RSS during 2s idle window
    def read_proc_cpu_ticks(p: int) -> int:
        with open(f"/proc/{p}/stat") as f:
            parts = f.read().split()
        return int(parts[13]) + int(parts[14])

    hz = os.sysconf("SC_CLK_TCK")
    t0 = time.monotonic()
    c0 = read_proc_cpu_ticks(col.pid)
    time.sleep(1.5)
    t1 = time.monotonic()
    c1 = read_proc_cpu_ticks(col.pid)
    idle_cpu_pct = ((c1 - c0) / hz) / (t1 - t0) * 100.0

    rss_kib = None
    with open(f"/proc/{col.pid}/status") as f:
        for line in f:
            if line.startswith("VmRSS:"):
                rss_kib = int(line.split()[1])
                break

    os.read(done_r, 1); os.close(done_r)
    os.waitpid(pid, 0)
    col.send_signal(signal.SIGTERM)
    _, cerr = col.communicate(timeout=5)
    shutdown = [json.loads(l) for l in cerr.splitlines() if '"shutdown":true' in l][0]
    return {
        "idle_window_s": round(t1 - t0, 3),
        "idle_collector_cpu_pct_of_one_core": round(idle_cpu_pct, 3),
        "collector_rss_kib": rss_kib,
        "events_received": shutdown["events_received"],
        "ringbuf_drops": shutdown["ringbuf_drops"],
    }


def run_smooth_rate_check(tmp_dir: str) -> list[dict]:
    """Verify 25k, 50k, 100k ops/s with smooth spin-pacing (no nanosleep micro-bursts), 3 reps x 3s."""
    c_path = os.path.join(tmp_dir, "smooth_gen.c")
    bin_path = os.path.join(tmp_dir, "smooth_gen")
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
    long duration_ms = atol(argv[1]);
    long target_rate = atol(argv[2]);
    long long start = now_ns(), end_ns = start + duration_ms * 1000000LL;
    double ns_per_op = 1e9 / (double)target_rate;
    long ops = 0;
    while (1) {
        long long t = now_ns();
        if (t >= end_ns) break;
        long long expected = (long long)((double)(t - start) / ns_per_op) + 1;
        while (ops < expected) {
            int fd = openat(AT_FDCWD, "/tmp/smooth_99", O_RDONLY);
            if (fd >= 0) close(fd);
            ops++;
        }
    }
    fprintf(stderr, "OPS=%ld ELAPSED_NS=%lld\\n", ops, now_ns() - start);
    return 0;
}
""")
    subprocess.run(["gcc", "-O2", c_path, "-o", bin_path], check=True)
    out_rows = []
    for rate in (25000, 50000, 100000):
        for rep in range(1, 4):
            out_file = os.path.join(tmp_dir, f"sm_{rate}_{rep}.jsonl")
            r_fd, w_fd = os.pipe()
            er, ew = os.pipe()
            pid = os.fork()
            if pid == 0:
                os.close(w_fd); os.close(er)
                os.dup2(ew, 2); os.close(ew)
                os.read(r_fd, 1); os.close(r_fd)
                os.execvp(bin_path, [bin_path, "3000", str(rate)])
            os.close(r_fd); os.close(ew)
            col = subprocess.Popen([COLLECTOR_BIN, "--bpf-obj", BPF_OBJ, "--pid", str(pid), "--out", out_file], stderr=subprocess.PIPE, text=True)
            assert '"ready":true' in col.stderr.readline()
            os.write(w_fd, b"1"); os.close(w_fd)
            os.waitpid(pid, 0)
            gout = os.read(er, 1024).decode(); os.close(er)
            ops = int(gout.split("OPS=")[1].split()[0])
            ens = int(gout.split("ELAPSED_NS=")[1].split()[0])
            col.send_signal(signal.SIGTERM)
            _, cerr = col.communicate(timeout=5)
            sh = [json.loads(l) for l in cerr.splitlines() if '"shutdown":true' in l][0]
            if os.path.exists(out_file): os.unlink(out_file)
            out_rows.append({
                "rate": rate, "rep": rep,
                "achieved_ops_s": round(ops / (ens / 1e9), 1),
                "events_received": sh["events_received"],
                "ringbuf_drops": sh["ringbuf_drops"],
            })
    return out_rows


def main():
    out_dir = "benchmarks/results/ebpf-experimental"
    os.makedirs(out_dir, exist_ok=True)
    env_meta = {"os": platform.platform(), "kernel": platform.release(), "arch": platform.machine()}
    with tempfile.TemporaryDirectory(prefix="mcpb_m4_real_") as tmp_dir:
        dur = run_realistic_durations(tmp_dir)
        pers = run_persistent_collector_bench(tmp_dir)
        smooth = run_smooth_rate_check(tmp_dir)
        doc = {"environment": env_meta, "realistic_durations": dur, "persistent_collector": pers, "smooth_rate_check": smooth}
        with open(os.path.join(out_dir, "linux_m4_realistic_and_persistent.json"), "w") as f:
            json.dump(doc, f, indent=2)
        print("=== REALISTIC DURATIONS ===")
        print(json.dumps(dur, indent=2))
        print("\n=== PERSISTENT COLLECTOR ===")
        print(json.dumps(pers, indent=2))
        print("\n=== SMOOTH RATE CHECK (50k vs 100k) ===")
        print(json.dumps(smooth, indent=2))


if __name__ == "__main__":
    main()
