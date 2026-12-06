#!/usr/bin/env python3
"""Independent real-kernel eBPF validation suite (Linux only, requires CAP_BPF+CAP_PERFMON or root).

Run inside the reproducible Linux environment:
  docker run --rm --privileged -v "$PWD:/workspace" -w /workspace mcp-behave-ebpf-dev \
    bash -c "mount -t tracefs nodev /sys/kernel/tracing 2>/dev/null || true; PYTHONPATH=src python3 tests/ebpf_kernel_validation.py"
"""
from __future__ import annotations

import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

COLLECTOR_BIN = "src/mcp_behave/ebpf/build/mcp-behave-ebpf-collector"
BPF_OBJ = "src/mcp_behave/ebpf/build/mcp_behave.bpf.o"


def _run_with_collector(child_fn, tmp_dir: str, timeout_s: float = 15.0):
    """Spawn child_fn in a forked process held at a pipe barrier until collector is READY."""
    out_file = tempfile.mktemp(prefix="ebpf_val_", suffix=".jsonl", dir=tmp_dir)
    r_fd, w_fd = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(w_fd)
        os.read(r_fd, 1)
        os.close(r_fd)
        try:
            child_fn()
            os._exit(0)
        except Exception as exc:
            print(f"CHILD ERROR: {exc}", file=sys.stderr)
            os._exit(1)

    os.close(r_fd)
    col = subprocess.Popen(
        [COLLECTOR_BIN, "--bpf-obj", BPF_OBJ, "--pid", str(pid), "--out", out_file],
        stderr=subprocess.PIPE,
        text=True,
    )
    ready_line = col.stderr.readline().strip()
    assert '"ready":true' in ready_line, f"Collector failed to ready: {ready_line}"

    os.write(w_fd, b"1")
    os.close(w_fd)

    _, status = os.waitpid(pid, 0)
    assert os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0, f"Child failed: {status}"
    time.sleep(0.08)
    col.send_signal(signal.SIGTERM)
    _, cerr = col.communicate(timeout=timeout_s)
    assert col.returncode == 0, f"Collector exited {col.returncode}: {cerr}"

    shutdown_stats = {}
    for line in cerr.splitlines():
        if '"shutdown":true' in line:
            shutdown_stats = json.loads(line)

    with open(out_file, encoding="utf-8") as f:
        events = [json.loads(l) for l in f if l.strip()]
    return events, shutdown_stats


def test_file_net_exec_outcomes(tmp_dir: str):
    # Start a local TCP server for a successful connect
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    port = srv.getsockname()[1]

    def _accept_loop():
        try:
            conn, _ = srv.accept()
            conn.close()
        except OSError:
            pass

    t = threading.Thread(target=_accept_loop, daemon=True)
    t.start()

    ok_path = os.path.join(tmp_dir, "ok_file.txt")
    missing_path = os.path.join(tmp_dir, "missing_999.txt")

    def child():
        with open(ok_path, "w") as f:
            f.write("ok\n")
        with open(ok_path, "r") as f:
            f.read()
        try:
            open(missing_path, "r")
        except FileNotFoundError:
            pass

        # Successful TCP connect
        s_ok = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s_ok.connect(("127.0.0.1", port))
        s_ok.close()

        # Failed TCP connect
        s_fail = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s_fail.connect(("127.0.0.1", 19996))
        except OSError:
            pass
        s_fail.close()

        subprocess.run(["/bin/true"], check=True)

    events, stats = _run_with_collector(child, tmp_dir)
    srv.close()

    ok_opens = [e for e in events if e["event"] == "file_open" and e["path"] == ok_path and e["return_code"] >= 0]
    fail_opens = [e for e in events if e["event"] == "file_open" and e["path"] == missing_path and e["return_code"] == -2]
    net_ok = [e for e in events if e["event"] == "network_connect" and e["port"] == port and e["return_code"] == 0]
    net_fail = [e for e in events if e["event"] == "network_connect" and e["port"] == 19996 and e["return_code"] == -111]
    execs = [e for e in events if e["event"] == "process_exec" and e["path"] == "/bin/true"]

    assert len(ok_opens) >= 2, f"Missing successful file_open: {ok_opens}"
    assert len(fail_opens) == 1, f"Missing failed file_open (-ENOENT): {fail_opens}"
    assert len(net_ok) == 1, f"Missing successful network_connect (ret=0): {net_ok}"
    assert len(net_fail) == 1, f"Missing failed network_connect (-ECONNREFUSED): {net_fail}"
    assert len(execs) == 1, f"Missing process_exec /bin/true: {execs}"
    assert stats["ringbuf_drops"] == 0
    print("[PASS] test_file_net_exec_outcomes")


def test_multithreaded_and_paths(tmp_dir: str):
    long_name = "a" * 270
    long_path = os.path.join(tmp_dir, long_name)

    def child():
        os.chdir(tmp_dir)
        # Relative path
        with open("rel_file.txt", "w") as f:
            f.write("rel")
        # Truncated path (> 256 bytes)
        try:
            open(long_path, "r")
        except OSError:
            pass

        def worker(idx: int):
            p = os.path.join(tmp_dir, f"thread_{idx}.txt")
            with open(p, "w") as f:
                f.write(str(idx))
            subprocess.run(["/bin/true"], check=True)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(4)]
        for th in threads:
            th.start()
        for th in threads:
            th.join()

    events, stats = _run_with_collector(child, tmp_dir)
    assert any(e["path"] == "rel_file.txt" for e in events), "Missing relative path"
    trunc_evts = [e for e in events if e.get("truncated") == 1 and "aaaa" in e.get("path", "")]
    assert len(trunc_evts) >= 1, "Missing truncated=1 indicator for >256B path"
    for i in range(4):
        assert any(e["path"].endswith(f"thread_{i}.txt") for e in events), f"Missing thread_{i}.txt"
    tids = {e["tid"] for e in events if "thread_" in e.get("path", "")}
    assert len(tids) >= 2, f"Expected multiple distinct TIDs, got {tids}"
    execs = [e for e in events if e["event"] == "process_exec" and e["path"] == "/bin/true"]
    assert len(execs) == 4, f"Expected 4 /bin/true execs from threads, got {len(execs)}"
    print("[PASS] test_multithreaded_and_paths")


def test_static_binary_success_and_failure(tmp_dir: str):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(2)
    port = srv.getsockname()[1]

    def _accept():
        try:
            c, _ = srv.accept()
            c.close()
        except OSError:
            pass

    threading.Thread(target=_accept, daemon=True).start()

    ok_file = os.path.join(tmp_dir, "static_ok.txt")
    with open(ok_file, "w") as f:
        f.write("hello")
    missing_file = os.path.join(tmp_dir, "static_missing.txt")

    c_src = os.path.join(tmp_dir, "static_full.c")
    c_bin = os.path.join(tmp_dir, "static_full")
    with open(c_src, "w") as f:
        f.write(f"""
#include <fcntl.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
int main(void) {{
    int fd1 = openat(AT_FDCWD, "{ok_file}", O_RDONLY);
    if (fd1 >= 0) close(fd1);
    int fd2 = openat(AT_FDCWD, "{missing_file}", O_RDONLY);
    if (fd2 >= 0) close(fd2);

    int s1 = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a1 = {{0}};
    a1.sin_family = AF_INET;
    a1.sin_port = htons({port});
    inet_pton(AF_INET, "127.0.0.1", &a1.sin_addr);
    connect(s1, (struct sockaddr *)&a1, sizeof(a1));
    close(s1);

    int s2 = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a2 = {{0}};
    a2.sin_family = AF_INET;
    a2.sin_port = htons(19995);
    inet_pton(AF_INET, "127.0.0.1", &a2.sin_addr);
    connect(s2, (struct sockaddr *)&a2, sizeof(a2));
    close(s2);
    return 0;
}}
""")
    subprocess.run(["gcc", "-static", "-O2", c_src, "-o", c_bin], check=True)

    def child():
        subprocess.run([c_bin], check=True)

    events, _ = _run_with_collector(child, tmp_dir)
    srv.close()

    assert any(e["path"] == ok_file and e["return_code"] >= 0 for e in events)
    assert any(e["path"] == missing_file and e["return_code"] == -2 for e in events)
    assert any(e["event"] == "network_connect" and e["port"] == port and e["return_code"] == 0 for e in events)
    assert any(e["event"] == "network_connect" and e["port"] == 19995 and e["return_code"] == -111 for e in events)
    print("[PASS] test_static_binary_success_and_failure")


def test_concurrent_sessions_and_unrelated_exclusion(tmp_dir: str):
    p1_file = os.path.join(tmp_dir, "sess1_only.txt")
    p2_file = os.path.join(tmp_dir, "sess2_only.txt")
    bg_file = os.path.join(tmp_dir, "unrelated_host_proc.txt")

    def spawn_held(target_path: str):
        r, w = os.pipe()
        pid = os.fork()
        if pid == 0:
            os.close(w)
            os.read(r, 1)
            os.close(r)
            with open(target_path, "w") as f:
                f.write("x")
            os._exit(0)
        os.close(r)
        return pid, w

    p1, w1 = spawn_held(p1_file)
    p2, w2 = spawn_held(p2_file)
    out1 = os.path.join(tmp_dir, "c1.jsonl")
    out2 = os.path.join(tmp_dir, "c2.jsonl")

    c1 = subprocess.Popen([COLLECTOR_BIN, "--bpf-obj", BPF_OBJ, "--pid", str(p1), "--out", out1], stderr=subprocess.PIPE, text=True)
    c2 = subprocess.Popen([COLLECTOR_BIN, "--bpf-obj", BPF_OBJ, "--pid", str(p2), "--out", out2], stderr=subprocess.PIPE, text=True)
    assert '"ready":true' in c1.stderr.readline()
    assert '"ready":true' in c2.stderr.readline()

    # Unrelated background process runs concurrently
    bg = subprocess.Popen(["python3", "-c", f"open({bg_file!r}, 'w').write('bg')"])
    os.write(w1, b"1"); os.close(w1)
    os.write(w2, b"1"); os.close(w2)

    os.waitpid(p1, 0)
    os.waitpid(p2, 0)
    bg.wait()
    time.sleep(0.08)
    c1.send_signal(signal.SIGTERM); c2.send_signal(signal.SIGTERM)
    c1.communicate(timeout=5); c2.communicate(timeout=5)

    ev1 = [json.loads(l) for l in open(out1) if l.strip()]
    ev2 = [json.loads(l) for l in open(out2) if l.strip()]
    assert any(e["path"] == p1_file for e in ev1)
    assert not any(e["path"] == p2_file for e in ev1), "Cross-session leak into c1!"
    assert not any(e["path"] == bg_file for e in ev1), "Unrelated process leaked into c1!"
    assert any(e["path"] == p2_file for e in ev2)
    assert not any(e["path"] == p1_file for e in ev2), "Cross-session leak into c2!"
    assert not any(e["path"] == bg_file for e in ev2), "Unrelated process leaked into c2!"
    print("[PASS] test_concurrent_sessions_and_unrelated_exclusion")


def test_abrupt_collector_kill_and_ringbuf_pressure(tmp_dir: str):
    # 1. Abrupt SIGKILL to collector mid-run
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(w)
        os.read(r, 1)
        os.close(r)
        time.sleep(0.2)
        os._exit(0)
    os.close(r)
    out_k = os.path.join(tmp_dir, "killed.jsonl")
    col = subprocess.Popen([COLLECTOR_BIN, "--bpf-obj", BPF_OBJ, "--pid", str(pid), "--out", out_k], stderr=subprocess.PIPE, text=True)
    assert '"ready":true' in col.stderr.readline()
    os.write(w, b"1"); os.close(w)
    col.kill()
    col.wait(timeout=5)
    assert col.returncode != 0
    _, st = os.waitpid(pid, 0)
    assert os.WIFEXITED(st) and os.WEXITSTATUS(st) == 0

    # 2. Ring-buffer burst pressure (15,000 openat syscalls)
    def burst_child():
        for _ in range(15000):
            try:
                open("/tmp/nonexistent_burst_999", "r")
            except OSError:
                pass

    events, stats = _run_with_collector(burst_child, tmp_dir, timeout_s=20.0)
    burst_evts = [e for e in events if e.get("path") == "/tmp/nonexistent_burst_999"]
    total_accounted = stats["events_received"] + stats["ringbuf_drops"] + stats["inflight_drops"]
    assert len(burst_evts) > 0, "Expected burst events"
    assert total_accounted >= 15000, f"Unaccounted burst events: {stats}"
    print(f"[PASS] test_abrupt_collector_kill_and_ringbuf_pressure (captured={len(burst_evts)}, drops={stats['ringbuf_drops']})")


def main():
    with tempfile.TemporaryDirectory(prefix="mcpb_kval_") as tmp_dir:
        test_file_net_exec_outcomes(tmp_dir)
        test_multithreaded_and_paths(tmp_dir)
        test_static_binary_success_and_failure(tmp_dir)
        test_concurrent_sessions_and_unrelated_exclusion(tmp_dir)
        test_abrupt_collector_kill_and_ringbuf_pressure(tmp_dir)
    print("\nALL REAL-KERNEL VALIDATION TESTS PASSED")


if __name__ == "__main__":
    main()
