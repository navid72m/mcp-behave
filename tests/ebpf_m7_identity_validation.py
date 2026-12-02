#!/usr/bin/env python3
"""Milestone 7 Phase C: Real-kernel Thread/Process Identity Lifecycle & Capacity Study."""

import json
import os
import statistics
import subprocess
import tempfile
import time
import tracemalloc
from pathlib import Path

from mcp_behave.attribution import AttributionEngine
from mcp_behave.events import BehavioralEvent, EVENT_FILE_OPEN


ROOT = Path(__file__).resolve().parent.parent
COLLECTOR = ROOT / "src/mcp_behave/ebpf/build/mcp-behave-ebpf-collector"
BPF_OBJ = ROOT / "src/mcp_behave/ebpf/build/mcp_behave.bpf.o"


C_LIFECYCLE_PROG = r"""
#define _GNU_SOURCE
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static void touch_file(const char *p) {
    int fd = open(p, O_CREAT | O_WRONLY | O_TRUNC, 0600);
    if (fd >= 0) close(fd);
}

static void *worker_sleep_exit(void *arg) {
    usleep(20000);
    pthread_exit(arg);
}

static void *worker_noop(void *arg) {
    (void)arg;
    return NULL;
}

static void *worker_exec(void *arg) {
    const char *marker = (const char *)arg;
    execl("/bin/sh", "sh", "-c", marker, NULL);
    _exit(127);
}

static void *worker_fork(void *arg) {
    const char *child_marker = (const char *)arg;
    pid_t pid = fork();
    if (pid == 0) {
        touch_file(child_marker);
        _exit(0);
    }
    if (pid > 0) {
        waitpid(pid, NULL, 0);
    }
    return NULL;
}

int main(int argc, char **argv) {
    if (argc < 3) return 2;
    const char *mode = argv[1];
    const char *dir = argv[2];
    char p1[512], p2[512];

    if (strcmp(mode, "pthread_exit") == 0) {
        pthread_t t[4];
        for (int i = 0; i < 4; i++) pthread_create(&t[i], NULL, worker_sleep_exit, NULL);
        for (int i = 0; i < 4; i++) pthread_join(t[i], NULL);
        snprintf(p1, sizeof(p1), "%s/after_pthread_exit.txt", dir);
        touch_file(p1);
    } else if (strcmp(mode, "rapid_churn") == 0) {
        for (int i = 0; i < 100; i++) {
            pthread_t t;
            if (pthread_create(&t, NULL, worker_noop, NULL) == 0) pthread_join(t, NULL);
        }
        snprintf(p1, sizeof(p1), "%s/after_rapid_churn.txt", dir);
        touch_file(p1);
    } else if (strcmp(mode, "nonleader_exec") == 0) {
        snprintf(p1, sizeof(p1), "touch %s/after_nonleader_exec.txt", dir);
        pthread_t t;
        pthread_create(&t, NULL, worker_exec, p1);
        sleep(2);
    } else if (strcmp(mode, "multithreaded_fork") == 0) {
        snprintf(p1, sizeof(p1), "%s/fork_child_marker.txt", dir);
        snprintf(p2, sizeof(p2), "%s/fork_parent_after.txt", dir);
        pthread_t t;
        pthread_create(&t, NULL, worker_fork, p1);
        pthread_join(t, NULL);
        touch_file(p2);
    }
    return 0;
}
"""


def run_ebpf_case(bin_path: Path, mode: str, tmpdir: Path) -> dict:
    out_jsonl = tmpdir / f"{mode}.jsonl"
    # Spawn target stopped via python preexec or wrapper shell that waits for SIGCONT
    # Easier: launch a tiny python wrapper that prints its PID, waits for a byte on pipe, then execs bin_path
    r_fd, w_fd = os.pipe()
    os.set_inheritable(r_fd, True)
    target = subprocess.Popen(
        [
            "python3",
            "-c",
            f"import os; os.read({r_fd}, 1); os.execv({repr(str(bin_path))}, [{repr(str(bin_path))}, {repr(mode)}, {repr(str(tmpdir))}])",
        ],
        pass_fds=(r_fd,),
    )
    os.close(r_fd)

    col = subprocess.Popen(
        [str(COLLECTOR), "--bpf-obj", str(BPF_OBJ), "--pid", str(target.pid), "--out", str(out_jsonl)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    ready = False
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        line = col.stderr.readline()
        if '"ready":true' in line:
            ready = True
            break
    assert ready, f"Collector failed to become ready for {mode}"

    # Release target
    os.write(w_fd, b"1")
    os.close(w_fd)
    rc = target.wait(timeout=10)
    time.sleep(0.15)
    col.terminate()
    _, col_err = col.communicate(timeout=5)

    events = [json.loads(line) for line in out_jsonl.read_text().splitlines() if line.strip()]
    return {"rc": rc, "events": events, "collector_stderr": col_err.strip()}


def benchmark_attribution_capacities() -> list[dict]:
    results = []
    for cap in (256, 1024, 4096, 10000):
        tracemalloc.start()
        eng = AttributionEngine(server_id="bench", max_completed_calls=cap)
        t0 = time.perf_counter()
        # Simulate 12,000 completed calls + 1,000 attribute_os_event calls
        for i in range(12000):
            rid = f"r_{i}"
            s = 100.0 + i * 0.001
            eng.on_tool_call_start(rid, "tool_a", 1000.0 + i * 0.001, start_mono=s)
            eng.on_tool_call_end(rid, 1000.0 + i * 0.001 + 0.0005, end_mono=s + 0.0005)
        t_calls = time.perf_counter() - t0

        latencies_us = []
        for i in range(1000):
            ev = BehavioralEvent(
                event=EVENT_FILE_OPEN,
                session_id="s1",
                target="/tmp/x",
                extra={"monotonic_ts": 100.0 + (11999 - (i % min(cap, 1000))) * 0.001 + 0.0002},
            )
            a0 = time.perf_counter_ns()
            eng.attribute_os_event(ev)
            latencies_us.append((time.perf_counter_ns() - a0) / 1000.0)

        current_mem, peak_mem = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        latencies_us.sort()
        results.append({
            "max_completed_calls": cap,
            "retained": len(eng._completed_calls),
            "evicted": eng.evicted_completed_calls,
            "calls_12k_ms": round(t_calls * 1000.0, 2),
            "lookup_p50_us": round(statistics.median(latencies_us), 2),
            "lookup_p95_us": round(latencies_us[int(len(latencies_us) * 0.95)], 2),
            "lookup_p99_us": round(latencies_us[int(len(latencies_us) * 0.99)], 2),
            "peak_mem_kib": round(peak_mem / 1024.0, 1),
        })
    return results


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="m7_phase_c_") as td:
        tmpdir = Path(td)
        src = tmpdir / "lifecycle.c"
        bin_path = tmpdir / "lifecycle"
        src.write_text(C_LIFECYCLE_PROG)
        subprocess.run(["gcc", "-O2", "-pthread", str(src), "-o", str(bin_path)], check=True)

        summary = {"lifecycle": {}, "capacity_study": []}

        for mode, expected_marker in [
            ("pthread_exit", "after_pthread_exit.txt"),
            ("rapid_churn", "after_rapid_churn.txt"),
            ("nonleader_exec", "after_nonleader_exec.txt"),
            ("multithreaded_fork", "fork_child_marker.txt"),
        ]:
            res = run_ebpf_case(bin_path, mode, tmpdir)
            paths = [e.get("path", "") for e in res["events"] if e.get("event") == "file_open"]
            exits = [e for e in res["events"] if e.get("event") == "process_exit"]
            matched = any(expected_marker in p for p in paths)
            extra_ok = True
            if mode == "multithreaded_fork":
                extra_ok = any("fork_parent_after.txt" in p for p in paths)
            assert res["rc"] == 0, f"{mode} exited {res['rc']}"
            assert matched and extra_ok, f"{mode} missing marker {expected_marker} in {paths}"
            summary["lifecycle"][mode] = {
                "exit_code": res["rc"],
                "total_events": len(res["events"]),
                "exit_events": len(exits),
                "marker_observed": matched and extra_ok,
            }

        summary["capacity_study"] = benchmark_attribution_capacities()
        print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
