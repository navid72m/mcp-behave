#!/usr/bin/env python3
"""Endurance stress & soak test for the experimental eBPF collector (Linux only).

Supports --duration 300 (5-minute stress) and --duration 1800 (30-minute soak).
Includes a sustained baseline phase, an intentional overload burst, and an
overload recovery phase, sampling RSS, CPU, FDs, and storage growth.
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import signal
import subprocess
import tempfile
import time

COLLECTOR_BIN = "src/mcp_behave/ebpf/build/mcp-behave-ebpf-collector"
BPF_OBJ = "src/mcp_behave/ebpf/build/mcp_behave.bpf.o"


def _compile_soak_gen(bin_path: str):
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
    long total_s = argc > 1 ? atol(argv[1]) : 300;
    long burst_start_s = (long)(total_s * 0.70);
    long burst_end_s   = burst_start_s + 2; /* 2-second overload burst */

    long long start = now_ns();
    long long end_ns = start + total_s * 1000000000LL;
    long ops = 0;

    while (1) {
        long long t = now_ns();
        if (t >= end_ns) break;
        long elapsed_s = (t - start) / 1000000000LL;

        if (elapsed_s >= burst_start_s && elapsed_s < burst_end_s) {
            /* Intentional overload burst */
            for (int k = 0; k < 2000; k++) {
                int fd = openat(AT_FDCWD, "/tmp/soak_burst_99", O_RDONLY);
                if (fd >= 0) close(fd);
                ops++;
            }
        } else {
            /* Sustainable ~5,000 ops/s (50 ops per 10ms tick) */
            for (int k = 0; k < 50; k++) {
                int fd = openat(AT_FDCWD, "/tmp/soak_steady_99", O_RDONLY);
                if (fd >= 0) close(fd);
                ops++;
            }
            struct timespec req = {0, 10000000}; /* 10 ms */
            nanosleep(&req, NULL);
        }
    }
    fprintf(stderr, "SOAK_OPS=%ld\\n", ops);
    return 0;
}
""")
    subprocess.run(["gcc", "-O2", c_path, "-o", bin_path], check=True)


def _sample_proc(pid: int, out_file: str) -> dict:
    rss_kib = None
    fds = None
    try:
        with open(f"/proc/{pid}/status") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    rss_kib = int(line.split()[1])
                    break
    except OSError:
        pass
    try:
        fds = len(os.listdir(f"/proc/{pid}/fd"))
    except OSError:
        pass
    out_bytes = os.path.getsize(out_file) if os.path.exists(out_file) else 0
    return {"ts": round(time.time(), 2), "collector_rss_kib": rss_kib, "collector_fds": fds, "jsonl_bytes": out_bytes}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--duration", type=int, default=300)
    parser.add_argument("--sample-interval", type=int, default=15)
    parser.add_argument("--json-out", default="benchmarks/results/ebpf-experimental/linux_soak_5m.json")
    args = parser.parse_args()

    with tempfile.TemporaryDirectory(prefix="mcpb_soak_") as td:
        gen_bin = os.path.join(td, "soak_gen")
        _compile_soak_gen(gen_bin)
        out_file = os.path.join(td, "soak_events.jsonl")

        r_fd, w_fd = os.pipe()
        err_r, err_w = os.pipe()
        pid = os.fork()
        if pid == 0:
            os.close(w_fd); os.close(err_r)
            os.dup2(err_w, 2); os.close(err_w)
            os.read(r_fd, 1); os.close(r_fd)
            os.execvp(gen_bin, [gen_bin, str(args.duration)])
        os.close(r_fd); os.close(err_w)

        col = subprocess.Popen(
            [COLLECTOR_BIN, "--bpf-obj", BPF_OBJ, "--pid", str(pid), "--out", out_file],
            stderr=subprocess.PIPE, text=True,
        )
        assert '"ready":true' in col.stderr.readline()
        os.write(w_fd, b"1"); os.close(w_fd)

        samples = []
        while True:
            ret = os.waitpid(pid, os.WNOHANG)
            if ret[0] != 0:
                break
            samples.append(_sample_proc(col.pid, out_file))
            time.sleep(args.sample_interval)

        gen_err = os.read(err_r, 4096).decode().strip()
        os.close(err_r)
        soak_ops = int(gen_err.split("=")[1]) if "SOAK_OPS=" in gen_err else 0

        time.sleep(0.2)
        col.send_signal(signal.SIGTERM)
        _, cerr = col.communicate(timeout=15)
        shutdown = {}
        for line in cerr.splitlines():
            if '"shutdown":true' in line:
                shutdown = json.loads(line)

        events_rx = shutdown.get("events_received", 0)
        rb_drops = shutdown.get("ringbuf_drops", 0)
        reconciled_total = events_rx + rb_drops + shutdown.get("inflight_drops", 0)
        doc = {
            "environment": {
                "os": platform.platform(),
                "kernel": platform.release(),
                "arch": platform.machine(),
            },
            "duration_s": args.duration,
            "target_ops": soak_ops,
            "shutdown_stats": shutdown,
            "reconciled_total": reconciled_total,
            "collector_rc": col.returncode,
            "samples": samples,
        }
        os.makedirs(os.path.dirname(args.json_out), exist_ok=True)
        with open(args.json_out, "w") as f:
            json.dump(doc, f, indent=2)
        print(json.dumps({k: v for k, v in doc.items() if k != "samples"}, indent=2))
        print(f"Samples collected: {len(samples)}, RSS range KiB: {[s['collector_rss_kib'] for s in samples]}")


if __name__ == "__main__":
    main()
