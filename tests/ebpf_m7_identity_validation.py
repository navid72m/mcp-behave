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

static pthread_barrier_t exit_barrier;

static void *worker_concurrent_exit(void *arg) {
    touch_file((const char *)arg);
    pthread_barrier_wait(&exit_barrier);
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
    } else if (strcmp(mode, "concurrent_exit") == 0) {
        pthread_t threads[8];
        static char paths[8][512];
        if (pthread_barrier_init(&exit_barrier, NULL, 9) != 0) return 3;
        for (int i = 0; i < 8; i++) {
            snprintf(paths[i], sizeof(paths[i]), "%s/worker_%d", dir, i);
            if (pthread_create(&threads[i], NULL, worker_concurrent_exit, paths[i]) != 0) return 4;
        }
        char release;
        if (read(STDIN_FILENO, &release, 1) != 1) return 5;
        pthread_barrier_wait(&exit_barrier);
        pthread_exit(NULL);
    } else if (strcmp(mode, "nonleader_exec") == 0) {
        snprintf(p1, sizeof(p1), "printf x > %s/after_nonleader_exec.txt", dir);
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


def run_ebpf_case(bin_path: Path, mode: str, tmpdir: Path, *, map_probe: Path | None = None) -> dict:
    import asyncio
    from mcp_behave.ebpf import EbpfWrapMonitor

    async def _run() -> dict:
        events: list[dict] = []

        def _on_ev(ev: BehavioralEvent) -> None:
            events.append({"event": ev.event, "path": ev.target, "pid": ev.pid})

        mon = EbpfWrapMonitor(
            session_id=f"m7_id_{mode}",
            server_id=f"m7_srv_{mode}",
            on_event_fn=_on_ev,
        )
        cmd = mon.prepare_barrier_command([str(bin_path), mode, str(tmpdir)])
        target = await asyncio.create_subprocess_exec(*cmd, stdin=asyncio.subprocess.PIPE)
        retired = False
        try:
            await mon.start_and_release(timeout=5.0, barrier_proc=target)
            if map_probe is not None:
                async def wait_exec_pid():
                    while True:
                        for event in events:
                            if event["event"] == "process_exec" and event["path"] == str(bin_path):
                                return event["pid"]
                        await asyncio.sleep(.005)

                kernel_pid = await asyncio.wait_for(wait_exec_pid(), timeout=3.0)
                assert mon._proc is not None
                map_id = _find_membership_map(map_probe, mon._proc.pid, kernel_pid)
            assert target.stdin is not None
            if mode == "concurrent_exit":
                target.stdin.write(b"1")
                await asyncio.wait_for(target.stdin.drain(), timeout=2.0)
            target.stdin.close()
            rc = await asyncio.wait_for(target.wait(), timeout=10.0)
            if map_probe is not None:
                result = subprocess.run(
                    [str(map_probe), str(map_id), str(kernel_pid)], check=False, timeout=3
                )
                assert result.returncode == 1, "retired TGID still has a kernel membership entry"
                retired = True
            health = await mon.stop()
        finally:
            if target.returncode is None:
                target.kill()
                await asyncio.wait_for(target.wait(), timeout=3)
            await mon.stop()
        return {"rc": rc, "events": events, "health": health, "membership_retired": retired}

    return asyncio.run(_run())


def _find_membership_map(probe: Path, collector_pid: int, kernel_pid: int) -> int:
    for descriptor in Path(f"/proc/{collector_pid}/fdinfo").iterdir():
        try:
            fields = descriptor.read_text().splitlines()
        except FileNotFoundError:
            continue
        for line in fields:
            if not line.startswith("map_id:"):
                continue
            map_id = int(line.split()[1])
            result = subprocess.run(
                [str(probe), str(map_id), str(kernel_pid)], check=False, timeout=3
            )
            if result.returncode == 0:
                return map_id
            assert result.returncode == 2, "could not confirm the registered target membership"
    raise AssertionError("collector did not own a populated target_pids map")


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
            paths = [e.get("path", "") for e in res["events"] if e.get("event") in ("file_open", "file_write")]
            exits = [e for e in res["events"] if e.get("event") == "process_exit"]
            matched = any(expected_marker in p for p in paths)
            extra_ok = True
            if mode == "multithreaded_fork":
                extra_ok = any("fork_parent_after.txt" in p for p in paths)
            assert res["rc"] == 0, f"{mode} exited {res['rc']}"
            assert matched and extra_ok, f"{mode} missing marker {expected_marker} in {paths}"
            assert res["health"]["verdict"] == "known_zero", f"{mode} health={res['health']}"
            summary["lifecycle"][mode] = {
                "exit_code": res["rc"],
                "total_events": len(res["events"]),
                "exit_events": len(exits),
                "marker_observed": matched and extra_ok,
                "verdict": res["health"]["verdict"],
            }

        summary["capacity_study"] = benchmark_attribution_capacities()
        print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
