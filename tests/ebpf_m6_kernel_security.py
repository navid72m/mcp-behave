#!/usr/bin/env python3
"""Milestone 6 real-kernel security & isolation tests (Linux only)."""
from __future__ import annotations

import asyncio
import json
import os
import signal
import subprocess
import sys
import tempfile
import time

COLLECTOR_BIN = "src/mcp_behave/ebpf/build/mcp-behave-ebpf-collector"
BPF_OBJ = "src/mcp_behave/ebpf/build/mcp_behave.bpf.o"


def test_post_attach_cap_drop():
    """Verify collector drops CapEff/CapPrm after BPF attach."""
    out = "/tmp/m6_cap_drop.jsonl"
    if os.path.exists(out):
        os.unlink(out)
    col = subprocess.Popen(
        [COLLECTOR_BIN, "--bpf-obj", BPF_OBJ, "--pid", str(os.getpid()), "--out", out],
        stderr=subprocess.PIPE,
        text=True,
    )
    assert '"ready":true' in col.stderr.readline()
    status = open(f"/proc/{col.pid}/status").read()
    cap_eff = [l.split()[1] for l in status.splitlines() if l.startswith("CapEff:")][0]
    cap_prm = [l.split()[1] for l in status.splitlines() if l.startswith("CapPrm:")][0]
    col.send_signal(signal.SIGTERM)
    col.communicate(timeout=5)
    assert cap_eff == "0000000000000000", f"Expected CapEff=0, got {cap_eff}"
    assert cap_prm == "0000000000000000", f"Expected CapPrm=0, got {cap_prm}"
    print("[PASS] test_post_attach_cap_drop (CapEff=0, CapPrm=0)")


def test_main_thread_exit_preserves_worker_tracing(tmp_dir: str):
    """F-04 regression: main thread exiting via pthread_exit must not blind worker threads."""
    c_src = os.path.join(tmp_dir, "mthread_exit.c")
    c_bin = os.path.join(tmp_dir, "mthread_exit")
    marker = os.path.join(tmp_dir, "after_leader_exit.txt")
    with open(c_src, "w") as f:
        f.write(f"""
#define _GNU_SOURCE
#include <fcntl.h>
#include <pthread.h>
#include <unistd.h>

static void *worker(void *arg) {{
    (void)arg;
    usleep(150000); /* wait 150ms so main thread exits first */
    int fd = openat(AT_FDCWD, "{marker}", O_RDONLY);
    if (fd >= 0) close(fd);
    return NULL;
}}

int main(void) {{
    pthread_t th;
    pthread_create(&th, NULL, worker, NULL);
    pthread_detach(th);
    pthread_exit(NULL); /* main thread exits while worker is still alive! */
}}
""")
    subprocess.run(["gcc", "-O2", "-pthread", c_src, "-o", c_bin], check=True)

    r_fd, w_fd = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(w_fd); os.read(r_fd, 1); os.close(r_fd)
        os.execvp(c_bin, [c_bin])
    os.close(r_fd)
    out_file = os.path.join(tmp_dir, "mthread.jsonl")
    col = subprocess.Popen([COLLECTOR_BIN, "--bpf-obj", BPF_OBJ, "--pid", str(pid), "--out", out_file], stderr=subprocess.PIPE, text=True)
    assert '"ready":true' in col.stderr.readline()
    os.write(w_fd, b"1"); os.close(w_fd)
    os.waitpid(pid, 0)
    time.sleep(0.25)
    col.send_signal(signal.SIGTERM)
    col.communicate(timeout=5)
    evts = [json.loads(l) for l in open(out_file) if l.strip()]
    assert any(e.get("path") == marker for e in evts), f"Worker thread blinded after main thread pthread_exit!"
    print("[PASS] test_main_thread_exit_preserves_worker_tracing")


def test_concurrent_collectors_isolation(tmp_dir: str):
    """Run 2, 4, and 8 simultaneous collectors and verify strict session isolation."""
    for n in (2, 4, 8):
        procs = []
        cols = []
        outs = []
        wfds = []
        files = []
        for i in range(n):
            fp = os.path.join(tmp_dir, f"iso_{n}_{i}.txt")
            files.append(fp)
            r_fd, w_fd = os.pipe()
            pid = os.fork()
            if pid == 0:
                os.close(w_fd); os.read(r_fd, 1); os.close(r_fd)
                open(fp, "w").write(str(i))
                os._exit(0)
            os.close(r_fd)
            wfds.append(w_fd)
            procs.append(pid)
            of = os.path.join(tmp_dir, f"iso_{n}_{i}.jsonl")
            outs.append(of)
            c = subprocess.Popen([COLLECTOR_BIN, "--bpf-obj", BPF_OBJ, "--pid", str(pid), "--out", of], stderr=subprocess.PIPE, text=True)
            assert '"ready":true' in c.stderr.readline()
            cols.append(c)

        for w in wfds:
            os.write(w, b"1"); os.close(w)
        for p in procs:
            os.waitpid(p, 0)
        time.sleep(0.08)
        for c in cols:
            c.send_signal(signal.SIGTERM)
        for c in cols:
            _, cerr = c.communicate(timeout=5)
            assert c.returncode == 0

        for i in range(n):
            evts = [json.loads(l) for l in open(outs[i]) if l.strip()]
            paths = {e.get("path") for e in evts}
            assert files[i] in paths, f"Session {i}/{n} missed its own file"
            for j in range(n):
                if j != i:
                    assert files[j] not in paths, f"Cross-session leak: session {i}/{n} saw {files[j]}"
        print(f"[PASS] test_concurrent_collectors_isolation (n={n})")


async def test_recovery_refuses_reused_or_mismatched_pid():
    """F-03 regression: verify recovery refuses to attach if target_identity mismatches."""
    sys.path.insert(0, os.path.abspath("src"))
    from mcp_behave.ebpf import EbpfWrapMonitor, STATE_FAILED

    mon = EbpfWrapMonitor(session_id="s1", server_id="srv", on_event_fn=lambda e: None)
    cmd = mon.prepare_barrier_command([sys.executable, "-c", "import time; time.sleep(0.5)"])
    child = await asyncio.create_subprocess_exec(*cmd)
    tpid = await mon.start_and_release(timeout=5.0)
    # Tamper recorded starttime to simulate PID reuse by another process
    mon._target_identity = (999999999, 0)
    assert mon._proc is not None
    mon._proc.kill()
    await asyncio.sleep(0.2)
    assert mon.state == STATE_FAILED, f"Expected STATE_FAILED on identity mismatch, got {mon.state}"
    assert mon.recovered_scope_uncertain is True
    await child.wait()
    await mon.stop()
    print("[PASS] test_recovery_refuses_reused_or_mismatched_pid")


def main():
    test_post_attach_cap_drop()
    with tempfile.TemporaryDirectory(prefix="mcpb_m6_") as td:
        test_main_thread_exit_preserves_worker_tracing(td)
        test_concurrent_collectors_isolation(td)
        asyncio.run(test_recovery_refuses_reused_or_mismatched_pid())
    print("\nALL MILESTONE 6 KERNEL SECURITY TESTS PASSED")


if __name__ == "__main__":
    main()
