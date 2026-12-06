#!/usr/bin/env python3
"""Phase F: 2-hour (7,200s) mixed-workload operational endurance soak harness."""
from __future__ import annotations

import argparse
import asyncio
from collections import deque
from collections.abc import Mapping
from dataclasses import dataclass, field
import hashlib
import importlib.metadata
import json
import os
import platform
from pathlib import Path
import secrets
import signal
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SRC_DIR = os.path.join(REPO_ROOT, "src")
if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from mcp_behave.qualification_storage import source_hashes as storage_source_hashes

from benchmarks._m7_storage_evidence import (
    IDENTITY_FIELDS, AsyncLiveEvidence, EvidenceError, LiveEvidence, RpcLedger,
    collect_events, copy_live_value, read_completion, require, snapshot_database,
)

RPC_PROGRESS_LIMIT = 3.0

MCP_MIXED_SERVER = """
import json, os, socket, subprocess, sys

td = os.path.dirname(os.path.abspath(__file__))
rw_path = os.path.join(td, "work.txt")
while True:
    line = sys.stdin.readline()
    if not line:
        break
    req = json.loads(line)
    mid, m = req.get("id"), req.get("method")
    if m == "initialize":
        resp = {"jsonrpc":"2.0","id":mid,"result":{"protocolVersion":"2024-11-05","capabilities":{"tools":{}},"serverInfo":{"name":"m7-mixed","version":"1"}}}
    elif m == "tools/list":
        resp = {"jsonrpc":"2.0","id":mid,"result":{"tools":[
            {"name":"file_rw","description":"Read and write synthetic file","inputSchema":{"type":"object"}},
            {"name":"net_local","description":"Local TCP connect","inputSchema":{"type":"object"}},
            {"name":"subproc_true","description":"Authorized fixture subprocess","inputSchema":{"type":"object"}},
            {"name":"delayed_worker","description":"Delayed thread file open","inputSchema":{"type":"object"}}
        ]}}
    elif m == "tools/call":
        tname = (req.get("params") or {}).get("name")
        if tname == "file_rw":
            with open(rw_path, "w") as f:
                f.write("qual\\n")
            with open(rw_path, "r") as f:
                f.read()
        elif tname == "net_local":
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                s.connect(("127.0.0.1", 19991))
            except OSError:
                pass
            s.close()
        elif tname == "subproc_true":
            subprocess.run(["/bin/true"], check=True)
        elif tname == "delayed_worker":
            import threading, time as _t
            dw_path = os.path.join(os.path.dirname(rw_path), "delayed_worker.txt")
            def _worker():
                _t.sleep(0.15)
                with open(dw_path, "w") as f:
                    f.write("delayed\\n")
            th = threading.Thread(target=_worker)
            th.start()
            th.join()
        resp = {"jsonrpc":"2.0","id":mid,"result":{"content":[{"type":"text","text":"ok"}]}}
    else:
        continue
    sys.stdout.write(json.dumps(resp) + "\\n")
    sys.stdout.flush()
"""

EXPECTED_TOOLS = ("file_rw", "net_local", "subproc_true", "delayed_worker")


@dataclass
class SoakConfig:
    """Configuration and explicit deadlines for the mixed soak harness."""

    duration_s: float = 7200.0
    sample_interval_s: float = 60.0
    json_out: str = "benchmarks/results/ebpf-experimental/linux_release_qual_soak_2h.json"
    init_timeout_s: float = 15.0
    write_timeout_s: float = 5.0
    rpc_timeout_s: float = 10.0
    shutdown_timeout_s: float = 10.0
    collector_ready_timeout_s: float = 10.0
    stderr_max_lines: int = 200
    stderr_max_bytes: int = 32768
    require_collector_pid: bool = True
    proxy_cmd_builder: Callable[[str, str], list[str]] | None = None
    find_collector_pid_fn: Callable[[int], int | None] | None = None
    storage_evidence_for_fixture: bool = False
    preflight_fingerprint: str | None = None


def _log(msg: str) -> None:
    ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    print(f"[{ts}] [soak_ebpf_m7_2h_mixed] {msg}", flush=True)


def _sha256_file(path: str) -> str | None:
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def _git_cmd(*args: str) -> str | None:
    try:
        out = subprocess.check_output(
            ["git", *args],
            cwd=REPO_ROOT,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=3.0,
        )
        return out.strip()
    except Exception:
        return None


def _collect_provenance() -> dict[str, Any]:
    """Collect exact Git commit, source tree, native artifact hashes, dependencies, and environment."""
    git_commit = _git_cmd("rev-parse", "HEAD") or "unknown"
    git_tree = _git_cmd("rev-parse", "HEAD^{tree}") or "unknown"
    git_branch = _git_cmd("rev-parse", "--abbrev-ref", "HEAD") or "unknown"
    git_status = _git_cmd("status", "--porcelain")
    git_dirty = bool(git_status) if git_status is not None else None

    key_sources = [
        "benchmarks/soak_ebpf_m7_2h_mixed.py",
        "src/mcp_behave/wrap.py",
        "src/mcp_behave/telemetry.py",
        "src/mcp_behave/qualification_storage.py",
        "src/mcp_behave/protocol.py",
        "src/mcp_behave/manifest.py",
        "benchmarks/_m7_storage_evidence.py",
        "src/mcp_behave/ebpf/wrap_monitor.py",
        "src/mcp_behave/ebpf/loader.py",
        "src/mcp_behave/ebpf/collector.c",
        "src/mcp_behave/ebpf/barrier.c",
        "src/mcp_behave/ebpf/Makefile",
        "src/mcp_behave/ebpf/bpf/mcp_behave.h",
        "src/mcp_behave/ebpf/trusted_open.h",
        "src/mcp_behave/ebpf/sha256_inline.h",
        "src/mcp_behave/ebpf/bpf/mcp_behave.bpf.c",
    ]
    source_hashes = {}
    for rel in key_sources:
        abs_p = os.path.join(REPO_ROOT, rel)
        if os.path.exists(abs_p):
            source_hashes[rel] = _sha256_file(abs_p)

    native_artifacts: dict[str, Any] = {}
    ebpf_supported: tuple[bool, str] | None = None
    try:
        from mcp_behave.ebpf.loader import find_ebpf_artifacts, is_ebpf_supported

        ebpf_supported = is_ebpf_supported()
        col_bin, bpf_obj = find_ebpf_artifacts()
        for label, path in (("collector", col_bin), ("bpf_obj", bpf_obj)):
            if path:
                native_artifacts[label] = {"path": path, "sha256": _sha256_file(path)}
        barrier_path = os.path.join(os.path.dirname(col_bin), "mcp-behave-ebpf-barrier") if col_bin else None
        if barrier_path and os.path.exists(barrier_path):
            native_artifacts["barrier"] = {"path": barrier_path, "sha256": _sha256_file(barrier_path)}
    except Exception as exc:
        native_artifacts["error"] = repr(exc)

    deps: dict[str, str | None] = {}
    for pkg in ("mcp-behave", "pytest", "anyio"):
        try:
            deps[pkg] = importlib.metadata.version(pkg)
        except importlib.metadata.PackageNotFoundError:
            deps[pkg] = None

    return {
        "git_commit": git_commit,
        "git_tree": git_tree,
        "git_branch": git_branch,
        "git_dirty": git_dirty,
        "source_hashes": source_hashes,
        "native_artifacts": native_artifacts,
        "dependencies": {
            "python_version": platform.python_version(),
            "python_executable": sys.executable,
            "packages": deps,
        },
        "environment": {
            "os": platform.platform(),
            "system": platform.system(),
            "kernel": platform.release(),
            "arch": platform.machine(),
            "hostname": platform.node(),
            "uid": os.getuid() if hasattr(os, "getuid") else None,
            "euid": os.geteuid() if hasattr(os, "geteuid") else None,
            "ebpf_supported": ebpf_supported[0] if ebpf_supported else None,
            "ebpf_support_reason": ebpf_supported[1] if ebpf_supported else None,
        },
    }


def _proc_stats(pid: int) -> dict[str, Any]:
    rss = pss = fds = cpu_s = None
    try:
        with open(f"/proc/{pid}/status") as f:
            for l in f:
                if l.startswith("VmRSS:"):
                    rss = int(l.split()[1])
                    break
    except OSError:
        pass
    try:
        with open(f"/proc/{pid}/smaps_rollup") as f:
            for l in f:
                if l.startswith("Pss:"):
                    pss = int(l.split()[1])
                    break
    except OSError:
        pass
    try:
        fds = len(os.listdir(f"/proc/{pid}/fd"))
    except OSError:
        pass
    try:
        with open(f"/proc/{pid}/stat") as f:
            parts = f.read().split(")")[-1].split()
            cpu_s = round((int(parts[11]) + int(parts[12])) / os.sysconf("SC_CLK_TCK"), 3)
    except OSError:
        pass
    return {"rss_kib": rss, "pss_kib": pss, "fds": fds, "cpu_s": cpu_s}


def _find_collector_pid(proxy_pid: int) -> int | None:
    try:
        for entry in os.listdir("/proc"):
            if not entry.isdigit():
                continue
            p = int(entry)
            try:
                with open(f"/proc/{p}/stat") as f:
                    if int(f.read().split(")")[-1].split()[1]) == proxy_pid:
                        with open(f"/proc/{p}/cmdline", "rb") as cf:
                            if b"mcp-behave-ebpf-collector" in cf.read():
                                return p
            except OSError:
                continue
    except OSError:
        pass
    return None


@dataclass
class _StderrCapture:
    max_lines: int = 200
    max_bytes: int = 32768
    lines_total: int = 0
    bytes_total: int = 0
    truncated: bool = False
    _tail: deque[str] = field(init=False)
    _tail_bytes: int = 0

    def __post_init__(self) -> None:
        self._tail = deque(maxlen=self.max_lines)

    def feed_chunk(self, chunk: bytes, partial_buf: str) -> str:
        self.bytes_total += len(chunk)
        text = partial_buf + chunk.decode("utf-8", errors="replace")
        parts = text.split("\n")
        rem = parts.pop()  # incomplete trailing line
        for line in parts:
            self._append_line(line)
        # If a single line without newlines grows huge, flush a bounded slice
        if len(rem) > 4096:
            self._append_line(rem[:1024] + "...[line-truncated]")
            rem = ""
            self.truncated = True
        return rem

    def flush_remainder(self, rem: str) -> None:
        if rem:
            self._append_line(rem)

    def _append_line(self, line: str) -> None:
        self.lines_total += 1
        if len(line) > 1024:
            line = line[:1024] + "...[truncated]"
            self.truncated = True
        if len(self._tail) >= self.max_lines:
            evicted = self._tail.popleft()
            self._tail_bytes -= len(evicted.encode("utf-8", errors="replace"))
            self.truncated = True
        self._tail.append(line)
        self._tail_bytes += len(line.encode("utf-8", errors="replace"))
        while self._tail_bytes > self.max_bytes and len(self._tail) > 1:
            evicted = self._tail.popleft()
            self._tail_bytes -= len(evicted.encode("utf-8", errors="replace"))
            self.truncated = True

    def summary(self) -> dict[str, Any]:
        return {
            "stderr_lines_total": self.lines_total,
            "stderr_bytes_total": self.bytes_total,
            "stderr_truncated": self.truncated,
            "stderr_tail": list(self._tail),
        }


class _McpRpcClient:
    """Async JSON-RPC client with explicit deadlines, EOF detection, and bounded stderr draining."""

    def __init__(self, proc: asyncio.subprocess.Process, stderr_cap: _StderrCapture, *, check_rpcs=False) -> None:
        self.proc = proc
        self.stderr_cap = stderr_cap
        self.pending: dict[int, tuple[asyncio.Future[tuple[dict[str, Any], float]], float]] = {}
        self.observed_rpcs = RpcLedger() if check_rpcs else {}
        self.malformed_stdout_count: int = 0
        self.malformed_stdout_samples: deque[str] = deque(maxlen=20)
        self.connection_error: BaseException | None = None
        self.eof_event = asyncio.Event()
        self._reader_task: asyncio.Task[None] | None = None
        self._stderr_task: asyncio.Task[None] | None = None
        self._wait_task: asyncio.Task[None] | None = None

    def start(self) -> None:
        self._reader_task = asyncio.create_task(self._reader_loop(), name="soak-stdout-reader")
        self._stderr_task = asyncio.create_task(self._stderr_loop(), name="soak-stderr-drain")
        self._wait_task = asyncio.create_task(self._wait_loop(), name="soak-proc-wait")

    def _reject_all_pending(self, exc: BaseException) -> None:
        if self.connection_error is None:
            self.connection_error = exc
        for rid in list(self.pending.keys()):
            entry = self.pending.pop(rid, None)
            if entry is not None:
                fut, _ = entry
                if not fut.done():
                    fut.set_exception(exc)

    async def _stderr_loop(self) -> None:
        assert self.proc.stderr is not None
        rem = ""
        try:
            while True:
                chunk = await self.proc.stderr.read(8192)
                if not chunk:
                    break
                rem = self.stderr_cap.feed_chunk(chunk, rem)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self.stderr_cap.feed_chunk(f"\n[stderr_drain_error: {exc!r}]\n".encode(), "")
        finally:
            self.stderr_cap.flush_remainder(rem)

    async def _wait_loop(self) -> None:
        try:
            rc = await self.proc.wait()
            if self.pending:
                self._reject_all_pending(ConnectionError(f"Proxy exited with returncode={rc}"))
        except asyncio.CancelledError:
            raise

    async def _reader_loop(self) -> None:
        assert self.proc.stdout is not None
        try:
            while True:
                try:
                    line = await self.proc.stdout.readline()
                except (ValueError, asyncio.LimitOverrunError) as exc:
                    self.malformed_stdout_count += 1
                    self.malformed_stdout_samples.append(f"<overrun: {exc!r}>")
                    self._reject_all_pending(ConnectionError(f"Stdout line limit exceeded: {exc!r}"))
                    break
                if not line:
                    self.eof_event.set()
                    if self.proc.returncode is None:
                        try:
                            await asyncio.wait_for(self.proc.wait(), timeout=0.5)
                        except asyncio.TimeoutError:
                            pass
                    self._reject_all_pending(
                        ConnectionError(f"Proxy stdout closed (EOF), returncode={self.proc.returncode}")
                    )
                    break

                raw_text = line.decode("utf-8", errors="replace").strip()
                if not raw_text:
                    continue
                try:
                    msg = json.loads(raw_text)
                except json.JSONDecodeError as exc:
                    self.malformed_stdout_count += 1
                    self.malformed_stdout_samples.append(raw_text[:256])
                    # Cannot correlate id; fail fast if any RPC is waiting? No, mark malformed and let RPCs or qualification fail.
                    continue

                if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
                    self.malformed_stdout_count += 1
                    self.malformed_stdout_samples.append(raw_text[:256])
                    rid = msg.get("id") if isinstance(msg, dict) else None
                    if isinstance(rid, int) and rid in self.pending:
                        fut, _ = self.pending.pop(rid)
                        if not fut.done():
                            fut.set_exception(ValueError(f"Malformed JSON-RPC message for id={rid}"))
                    continue

                rid = msg.get("id")
                if type(rid) is int and rid in self.pending:
                    fut, sent_t0 = self.pending.pop(rid)
                    if not fut.done():
                        lat_ms = (time.perf_counter() - sent_t0) * 1000.0
                        fut.set_result((msg, lat_ms))
                elif isinstance(self.observed_rpcs, RpcLedger) and ("result" in msg or "error" in msg):
                    self.malformed_stdout_count += 1
                    self.malformed_stdout_samples.append("unexpected or repeated client RPC response ID")
        except asyncio.CancelledError:
            self._reject_all_pending(asyncio.CancelledError("Reader cancelled"))
            raise
        except Exception as exc:
            self._reject_all_pending(ConnectionError(f"Stdout reader error: {exc!r}"))
        finally:
            self.eof_event.set()
            if self.pending:
                self._reject_all_pending(
                    ConnectionError(f"Reader loop exited unexpectedly, returncode={self.proc.returncode}")
                )

    async def rpc(self, req: dict[str, Any], *, timeout_s: float, write_timeout_s: float) -> tuple[dict[str, Any], float]:
        if self.connection_error is not None:
            raise self.connection_error
        if self.proc.returncode is not None:
            raise ConnectionError(f"Proxy already exited with returncode={self.proc.returncode}")
        assert self.proc.stdin is not None

        rid = int(req["id"])
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[tuple[dict[str, Any], float]] = loop.create_future()
        sent_t0 = time.perf_counter()
        self.pending[rid] = (fut, sent_t0)
        try:
            payload = (json.dumps(req) + "\n").encode("utf-8")
            self.proc.stdin.write(payload)
            await asyncio.wait_for(self.proc.stdin.drain(), timeout=write_timeout_s)
            result = await asyncio.wait_for(fut, timeout=timeout_s)
            if isinstance(self.observed_rpcs, RpcLedger):
                self.observed_rpcs.capture(rid, req, result[0])
            else:
                self.observed_rpcs[rid] = (req["method"], req.get("params", {}).get("name"))
            return result
        except asyncio.TimeoutError as exc:
            raise TimeoutError(f"RPC id={rid} method={req.get('method')} timed out after {timeout_s}s") from exc
        except (BrokenPipeError, ConnectionResetError, OSError) as exc:
            raise ConnectionError(f"RPC write failed for id={rid}: {exc!r}") from exc
        finally:
            self.pending.pop(rid, None)

    async def notify(self, msg: dict[str, Any], *, write_timeout_s: float) -> None:
        if self.connection_error is not None:
            raise self.connection_error
        if self.proc.returncode is not None:
            raise ConnectionError(f"Proxy already exited with returncode={self.proc.returncode}")
        assert self.proc.stdin is not None
        try:
            self.proc.stdin.write((json.dumps(msg) + "\n").encode("utf-8"))
            await asyncio.wait_for(self.proc.stdin.drain(), timeout=write_timeout_s)
        except (BrokenPipeError, ConnectionResetError, OSError) as exc:
            raise ConnectionError(f"Notification write failed: {exc!r}") from exc

    async def close_tasks(self) -> None:
        tasks = [t for t in (self._reader_task, self._stderr_task, self._wait_task) if t is not None]
        for t in tasks:
            if not t.done():
                t.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)


def _validate_initialize_response(resp: dict[str, Any]) -> str | None:
    if "error" in resp:
        return f"initialize returned JSON-RPC error: {resp['error']}"
    res = resp.get("result")
    if not isinstance(res, dict):
        return "initialize missing valid result object"
    if not res.get("protocolVersion") or not isinstance(res.get("capabilities"), dict):
        return "initialize result missing protocolVersion or capabilities"
    return None


def _validate_tools_list_response(resp: dict[str, Any]) -> str | None:
    if "error" in resp:
        return f"tools/list returned JSON-RPC error: {resp['error']}"
    res = resp.get("result")
    if not isinstance(res, dict) or not isinstance(res.get("tools"), list):
        return "tools/list missing valid tools list"
    names = {t.get("name") for t in res["tools"] if isinstance(t, dict)}
    missing = [t for t in EXPECTED_TOOLS if t not in names]
    if missing:
        return f"tools/list missing expected tools: {missing}"
    return None


def _check_tool_call_response(resp: dict[str, Any], tool_name: str) -> str | None:
    if "error" in resp:
        return f"tool {tool_name} JSON-RPC error: {resp['error']}"
    res = resp.get("result")
    if not isinstance(res, dict):
        return f"tool {tool_name} missing valid result object"
    if res.get("isError") is True:
        return f"tool {tool_name} returned MCP isError=true"
    return None


def _read_session_events(state_dir: str) -> tuple[list[dict[str, Any]], int]:
    sess_dir = os.path.join(state_dir, "sessions")
    events: list[dict[str, Any]] = []
    malformed = 0
    if not os.path.isdir(sess_dir):
        return events, malformed
    for fn in sorted(os.listdir(sess_dir)):
        if not fn.endswith(".jsonl"):
            continue
        with open(os.path.join(sess_dir, fn), encoding="utf-8", errors="replace") as f:
            for line in f:
                s = line.strip()
                if not s:
                    continue
                try:
                    obj = json.loads(s)
                    if isinstance(obj, dict):
                        events.append(obj)
                    else:
                        malformed += 1
                except json.JSONDecodeError:
                    malformed += 1
    return events, malformed


def _write_report(json_out: str, doc: dict[str, Any]) -> None:
    out_dir = os.path.dirname(os.path.abspath(json_out))
    os.makedirs(out_dir, exist_ok=True)
    with open(json_out, "w", encoding="utf-8") as f:
        json.dump(doc, f, indent=2)


async def _terminate_proc(proc: asyncio.subprocess.Process | None) -> None:
    if proc is None:
        return
    pgid: int | None = None
    if hasattr(os, "getpgid"):
        try:
            pgid = os.getpgid(proc.pid)
        except (ProcessLookupError, PermissionError, OSError):
            pgid = None

    if proc.returncode is None:
        try:
            if pgid is not None and hasattr(os, "killpg"):
                os.killpg(pgid, signal.SIGTERM)
            else:
                proc.terminate()
        except (ProcessLookupError, PermissionError, OSError):
            try:
                proc.terminate()
            except ProcessLookupError:
                pass
        try:
            await asyncio.wait_for(proc.wait(), timeout=2.0)
        except asyncio.TimeoutError:
            try:
                if pgid is not None and hasattr(os, "killpg"):
                    os.killpg(pgid, signal.SIGKILL)
                else:
                    proc.kill()
            except (ProcessLookupError, PermissionError, OSError):
                try:
                    proc.kill()
                except ProcessLookupError:
                    pass
            try:
                await asyncio.wait_for(proc.wait(), timeout=2.0)
            except asyncio.TimeoutError:
                pass
    elif pgid is not None and hasattr(os, "killpg"):
        # Proxy already exited; ensure any lingering process-group descendants are reaped/killed
        try:
            os.killpg(pgid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError, OSError):
            pass


async def run_mixed_soak(config: SoakConfig) -> int:
    """Run the mixed-workload soak harness, always preserving diagnostics and returning exit code."""
    provenance = _collect_provenance()
    find_collector = config.find_collector_pid_fn or _find_collector_pid
    _log(
        f"Starting mixed soak: duration={config.duration_s}s sample_interval={config.sample_interval_s}s "
        f"commit={provenance['git_commit'][:12]} os={provenance['environment']['system']} "
        f"ebpf_supported={provenance['environment']['ebpf_supported']}"
    )

    failure_reasons: list[str] = []
    failure_stage: str | None = None
    ok_calls = 0
    err_calls = 0
    rpc_errors: deque[dict[str, Any]] = deque(maxlen=50)
    collector_events: list[dict[str, Any]] = []
    samples: list[dict[str, Any]] = []
    win_lats: list[float] = []
    actual_elapsed_s = 0.0
    t0: float | None = None
    stderr_cap = _StderrCapture(max_lines=config.stderr_max_lines, max_bytes=config.stderr_max_bytes)

    proc: asyncio.subprocess.Process | None = None
    client: _McpRpcClient | None = None
    events: list[dict[str, Any]] = []
    malformed_jsonl = 0
    total_events = 0
    storage_required = config.proxy_cmd_builder is None or config.storage_evidence_for_fixture
    approved_sources = storage_source_hashes() if storage_required else None
    evidence = None
    seal = None
    snapshot = None
    watcher = None
    live = None
    live_worker = None
    expected_session = None
    expected_identity = {}
    seen_event_count = 0
    initial_collector_pid: int | None = None
    collector_coverage_gap = False
    sig_received: str | None = None
    exit_code = 1

    loop = asyncio.get_running_loop()
    main_task = asyncio.current_task()

    def _on_signal(sig_name: str) -> None:
        nonlocal sig_received
        if sig_received is None:
            sig_received = sig_name
            _log(f"Received {sig_name}; initiating cleanup")
            if main_task is not None and not main_task.done():
                main_task.cancel()

    registered_sigs: list[signal.Signals] = []
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, _on_signal, sig.name)
            registered_sigs.append(sig)
        except (NotImplementedError, RuntimeError):
            pass

    large_capacity = config.proxy_cmd_builder is None
    result_parent = Path(config.json_out).absolute().parent
    if large_capacity:
        result_parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="mcpb_mixed_soak_", dir=result_parent if large_capacity else None) as td:
        srv_path = os.path.join(td, "mixed_srv.py")
        state_dir = os.path.join(td, "state")
        os.makedirs(state_dir, exist_ok=True)
        if storage_required:
            parent = Path(config.json_out).absolute().parent
            parent.mkdir(parents=True, exist_ok=True)
            evidence = Path(tempfile.mkdtemp(prefix="m7-evidence.", dir=parent))
            nonce = secrets.token_hex(32)
            live = LiveEvidence(Path(state_dir) / "telemetry.db")
        with open(srv_path, "w", encoding="utf-8") as f:
            f.write(MCP_MIXED_SERVER)

        if config.proxy_cmd_builder is not None:
            cmd = config.proxy_cmd_builder(state_dir, srv_path)
        else:
            cmd = [
                sys.executable,
                "-m",
                "mcp_behave.cli",
                "wrap",
                "--tracer",
                "ebpf",
                "--no-reverify",
                "--state-dir",
                state_dir,
                "--qualification-capacity",
                *(["--qualification-fingerprint", config.preflight_fingerprint] if config.preflight_fingerprint else []),
                "--qualification-evidence",
                str(evidence),
                nonce,
                "--server-id",
                "m7-mixed-soak",
                "--",
                sys.executable,
                srv_path,
            ]

        env = dict(os.environ, PYTHONPATH=SRC_DIR)
        if config.storage_evidence_for_fixture:
            env.update(MCPB_FIXTURE_EVIDENCE=str(evidence), MCPB_FIXTURE_NONCE=nonce)
        try:
            failure_stage = "startup"
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=env,
                limit=1024 * 1024,
                start_new_session=(os.name == "posix"),
            )
            assert proc.stdin and proc.stdout and proc.stderr
            client = _McpRpcClient(proc, stderr_cap, check_rpcs=storage_required)
            client.start()

            # 1. MCP initialize & tools/list with explicit init deadline
            failure_stage = "initialize"
            init_deadline = time.monotonic() + config.init_timeout_s
            init_resp, _ = await client.rpc(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "s", "version": "1"}},
                },
                timeout_s=max(0.1, init_deadline - time.monotonic()),
                write_timeout_s=config.write_timeout_s,
            )
            init_err = _validate_initialize_response(init_resp)
            if init_err:
                raise RuntimeError(init_err)

            await client.notify(
                {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}},
                write_timeout_s=config.write_timeout_s,
            )

            failure_stage = "tools_list"
            tl_resp, _ = await client.rpc(
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
                timeout_s=max(0.1, init_deadline - time.monotonic()),
                write_timeout_s=config.write_timeout_s,
            )
            tl_err = _validate_tools_list_response(tl_resp)
            if tl_err:
                raise RuntimeError(tl_err)

            # 2. Verify eBPF collector readiness BEFORE starting endurance timer
            failure_stage = "collector_readiness"
            ready_deadline = time.monotonic() + config.collector_ready_timeout_s
            collector_ready = False
            startup_rows = []

            if live is not None:
                live_worker = AsyncLiveEvidence(live)

            def startup_status(evts):
                session, identity = expected_session, expected_identity
                if any(e.get("kind") in ("blind_spot", "telemetry_drop") for e in evts):
                    raise RuntimeError("Telemetry gap emitted during collector readiness")
                os_tr = [e for e in evts if e.get("kind") == "os_tracing"]
                if os_tr:
                    latest_tr = os_tr[-1].get("payload")
                    if not isinstance(latest_tr, Mapping):
                        raise RuntimeError("Malformed os_tracing payload during startup")
                    st = latest_tr.get("status")
                    if st in ("disabled", "failed", "partial") or latest_tr.get("historical_coverage_degraded") is True:
                        raise RuntimeError(f"Collector reported non-active startup status={st}: {latest_tr}")
                    ls = latest_tr.get("loss_status")
                    if ls not in (None, "known_zero"):
                        raise RuntimeError(f"Collector reported non-zero/unknown startup loss_status={ls}")
                    active_ok = st == "active"
                else:
                    active_ok = False
                if active_ok and live is not None:
                    starts = [e for e in evts if e.get("kind") == "session_start"]
                    require(len(starts) == len(os_tr) == 1 and evts.index(starts[0]) < evts.index(os_tr[0]),
                            "live readiness is not bound to a single session start")
                    session = starts[0].get("session_id")
                    require(isinstance(session, str) and session and
                            all(e.get("session_id") == session for e in evts), "live startup session mismatch")
                    require(latest_tr.get("backend") == "ebpf" and latest_tr.get("reason") == "ebpf_ready",
                            "invalid live eBPF readiness")
                    identity = {key: latest_tr.get(key) for key in IDENTITY_FIELDS}
                    require(identity["generation_id"] == 1 and
                            all(type(value) is int and value > 0 for value in identity.values()),
                            "invalid live readiness target identity")
                return active_ok, session, identity

            active_ok = False

            def inspect_startup(delta):
                staged_rows = startup_rows + list(delta)
                staged_status = startup_status(staged_rows)

                def commit():
                    nonlocal startup_rows, active_ok, expected_session, expected_identity
                    startup_rows = staged_rows
                    active_ok, expected_session, expected_identity = staged_status

                return commit

            while time.monotonic() < ready_deadline:
                if proc.returncode is not None:
                    raise ConnectionError(f"Proxy exited during collector readiness check (rc={proc.returncode})")
                if live_worker is not None:
                    delta = await live_worker.poll(inspect_startup)
                    if delta is None:
                        await asyncio.sleep(live_worker.next_poll_delay())
                        continue
                    evts = startup_rows
                else:
                    evts, init_malformed_jsonl = _read_session_events(state_dir)
                    if init_malformed_jsonl > 0:
                        raise RuntimeError(f"Malformed JSONL in session telemetry during startup ({init_malformed_jsonl} lines)")
                    active_ok, expected_session, expected_identity = startup_status(evts)
                cpid = find_collector(proc.pid)
                if active_ok and (not config.require_collector_pid or cpid is not None):
                    initial_collector_pid = cpid
                    collector_ready = True
                    seen_event_count = len(evts)
                    break
                await asyncio.sleep(0.05)

            if not collector_ready:
                raise TimeoutError(
                    f"eBPF collector readiness not verified within {config.collector_ready_timeout_s}s"
                )

            _log(
                f"Initialization and collector readiness verified (collector_pid={initial_collector_pid}); "
                f"starting {config.duration_s}s endurance timer"
            )

            # 3. Workload loop
            failure_stage = "workload"
            t0 = time.monotonic()
            next_sample = t0
            req_id = 10
            cycle = 0
            last_collector_pid = initial_collector_pid
            last_progress = loop.time()
            progress_timer: asyncio.TimerHandle | None = None
            progress_expired = False
            progress_error = "live SQLite evidence stopped progressing during RPC activity"

            def expire_progress():
                nonlocal progress_timer, progress_expired
                assert progress_timer is not None and watcher is not None
                deadline = progress_timer.when()
                if loop.time() < deadline:
                    progress_timer = loop.call_at(deadline, expire_progress)
                    return
                progress_expired = watcher.cancel()

            def _record_call_result(resp: dict[str, Any], lat_ms: float, tool_name: str) -> None:
                nonlocal ok_calls, err_calls, progress_timer
                win_lats.append(lat_ms)
                err = _check_tool_call_response(resp, tool_name)
                if err is None:
                    ok_calls += 1
                    # Arm once per interval without an acknowledged batch, independently of poll delivery.
                    if watcher is not None and not watcher.done() and progress_timer is None:
                        progress_timer = loop.call_at(last_progress + RPC_PROGRESS_LIMIT, expire_progress)
                else:
                    err_calls += 1
                    rpc_errors.append({"tool": tool_name, "error": err})

            def _check_collector_health() -> int | None:
                nonlocal collector_coverage_gap, last_collector_pid, seen_event_count
                assert proc is not None
                cpid = find_collector(proc.pid)
                if initial_collector_pid is not None:
                    if cpid is None and last_collector_pid is not None:
                        collector_coverage_gap = True
                        collector_events.append({
                            "elapsed_s": round(time.monotonic() - t0, 3) if t0 else 0.0,
                            "event": "collector_disappeared",
                            "previous_pid": last_collector_pid,
                        })
                        last_collector_pid = None
                    elif cpid is not None and last_collector_pid is None:
                        collector_coverage_gap = True
                        collector_events.append({
                            "elapsed_s": round(time.monotonic() - t0, 3) if t0 else 0.0,
                            "event": "collector_recovered",
                            "new_pid": cpid,
                        })
                        last_collector_pid = cpid
                    elif cpid is not None and cpid != last_collector_pid:
                        collector_coverage_gap = True
                        collector_events.append({
                            "elapsed_s": round(time.monotonic() - t0, 3) if t0 else 0.0,
                            "event": "collector_pid_changed",
                            "previous_pid": last_collector_pid,
                            "new_pid": cpid,
                        })
                        last_collector_pid = cpid

                if live is None:
                    evts, _ = _read_session_events(state_dir)
                    if len(evts) > seen_event_count:
                        _inspect_health(evts[seen_event_count:])
                        seen_event_count = len(evts)
                return cpid

            class LiveDegradation(EvidenceError):
                def __init__(self, kind, diagnostic):
                    super().__init__(f"live telemetry degradation: {kind}")
                    self.diagnostic = diagnostic

            def _inspect_health(records):
                nonlocal collector_coverage_gap
                diagnostics = []
                for event in records:
                    if live is not None:
                        require(event.get("session_id") == expected_session, "unexpected live session identity")
                    kind = event.get("kind")
                    payload = event.get("payload") or {}
                    unhealthy = kind in ("blind_spot", "telemetry_drop") or (
                        kind == "os_tracing" and
                        (payload.get("status") not in (None, "active")
                         or payload.get("historical_coverage_degraded") is True
                         or payload.get("loss_status") not in (None, "known_zero"))
                    )
                    if unhealthy:
                        diagnostic = {
                            "elapsed_s": round(time.monotonic() - t0, 3),
                            "event": "os_tracing_degraded" if kind == "os_tracing" else kind,
                            "payload": copy_live_value(payload),
                        }
                        if live is not None:
                            raise LiveDegradation(kind, diagnostic)
                        diagnostics.append(diagnostic)
                if diagnostics:
                    collector_coverage_gap = True
                    collector_events.extend(diagnostics)

            watch_stop = asyncio.Event()

            def inspect_workload(records):
                _inspect_health(records)

                def commit():
                    nonlocal last_progress, progress_timer
                    now = loop.time()
                    if progress_timer is not None and now >= progress_timer.when():
                        raise EvidenceError(progress_error)
                    if records:
                        last_progress = now
                        if progress_timer is not None:
                            progress_timer.cancel()
                            progress_timer = None

                return commit

            async def _watch():
                try:
                    while not watch_stop.is_set():
                        await live_worker.poll(inspect_workload)
                        try:
                            await asyncio.wait_for(watch_stop.wait(), live_worker.next_poll_delay())
                        except asyncio.TimeoutError:
                            pass
                except LiveDegradation as exc:
                    # Preserve the rejection reason separately from accepted live state.
                    collector_events.append(exc.diagnostic)
                    raise
                except asyncio.CancelledError:
                    if progress_expired:
                        raise EvidenceError(progress_error) from None
                    raise
                finally:
                    if progress_timer is not None:
                        progress_timer.cancel()

            if live_worker is not None:
                watcher = asyncio.create_task(_watch())

            while time.monotonic() - t0 < config.duration_s:
                cycle += 1
                for tool in ("file_rw", "net_local"):
                    req_id += 1
                    r, lat_ms = await client.rpc(
                        {"jsonrpc": "2.0", "id": req_id, "method": "tools/call", "params": {"name": tool, "arguments": {}}},
                        timeout_s=config.rpc_timeout_s,
                        write_timeout_s=config.write_timeout_s,
                    )
                    _record_call_result(r, lat_ms, tool)

                # 4-way concurrent burst: record individual RPC latencies
                burst_coros = []
                for _ in range(4):
                    req_id += 1
                    burst_coros.append(
                        client.rpc(
                            {"jsonrpc": "2.0", "id": req_id, "method": "tools/call", "params": {"name": "file_rw", "arguments": {}}},
                            timeout_s=config.rpc_timeout_s,
                            write_timeout_s=config.write_timeout_s,
                        )
                    )
                for r, lat_ms in await asyncio.gather(*burst_coros):
                    _record_call_result(r, lat_ms, "file_rw")

                if cycle == 1 or cycle % 20 == 0:
                    req_id += 1
                    r, lat_ms = await client.rpc(
                        {"jsonrpc": "2.0", "id": req_id, "method": "tools/call", "params": {"name": "delayed_worker", "arguments": {}}},
                        timeout_s=config.rpc_timeout_s,
                        write_timeout_s=config.write_timeout_s,
                    )
                    _record_call_result(r, lat_ms, "delayed_worker")

                if cycle % 5 == 0:
                    req_id += 1
                    r, lat_ms = await client.rpc(
                        {"jsonrpc": "2.0", "id": req_id, "method": "tools/call", "params": {"name": "subproc_true", "arguments": {}}},
                        timeout_s=config.rpc_timeout_s,
                        write_timeout_s=config.write_timeout_s,
                    )
                    _record_call_result(r, lat_ms, "subproc_true")
                    await asyncio.sleep(0.05)

                cpid = _check_collector_health()
                if watcher is not None and watcher.done():
                    watcher.result()

                now = time.monotonic()
                if now >= next_sample:
                    pm = _proc_stats(proc.pid)
                    cm = _proc_stats(cpid) if cpid else {"rss_kib": None, "pss_kib": None, "fds": None, "cpu_s": None}
                    win_lats.sort()
                    n = len(win_lats)
                    sample = {
                        "elapsed_s": round(now - t0, 3),
                        "ok_calls": ok_calls,
                        "err_calls": err_calls,
                        "collector_pid": cpid,
                        "collector_coverage_gap": collector_coverage_gap,
                        "proxy": pm,
                        "collector": cm,
                        "win_p50_ms": round(win_lats[n // 2], 3) if n else None,
                        "win_p95_ms": round(win_lats[min(n - 1, int(n * 0.95))], 3) if n else None,
                    }
                    samples.append(sample)
                    _log(
                        f"progress elapsed={sample['elapsed_s']}s ok={ok_calls} err={err_calls} "
                        f"p50={sample['win_p50_ms']}ms p95={sample['win_p95_ms']}ms "
                        f"collector_pid={cpid} gap={collector_coverage_gap}"
                    )
                    win_lats.clear()
                    next_sample = now + config.sample_interval_s

                await asyncio.sleep(0.01)

            actual_elapsed_s = time.monotonic() - t0
            workload_finished_at = time.time()
            if watcher is not None:
                watch_stop.set()
                await watcher
                watcher = None
                require(live_worker.unavailable_since is None, "live SQLite evidence unavailable at workload completion")
                await live_worker.close()

            # 4. Graceful shutdown with explicit deadline
            failure_stage = "shutdown"
            try:
                proc.stdin.close()
            except OSError:
                pass
            try:
                rc = await asyncio.wait_for(proc.wait(), timeout=config.shutdown_timeout_s)
            except asyncio.TimeoutError:
                failure_reasons.append(f"Proxy shutdown timed out after {config.shutdown_timeout_s}s")
                await _terminate_proc(proc)
                rc = proc.returncode

            if client._reader_task:
                try:
                    await asyncio.wait_for(client._reader_task, timeout=2.0)
                except (asyncio.TimeoutError, asyncio.CancelledError):
                    pass
            if client._stderr_task:
                try:
                    await asyncio.wait_for(client._stderr_task, timeout=2.0)
                except (asyncio.TimeoutError, asyncio.CancelledError):
                    pass

            if rc != 0:
                failure_reasons.append(f"Proxy exited with non-zero returncode={rc}")

            # 5. Final telemetry reconciliation
            failure_stage = "telemetry_reconciliation"
            if evidence is not None:
                snapshot = snapshot_database(Path(state_dir), evidence, move=large_capacity)
                seal = read_completion(evidence, nonce, expected_session, expected_identity,
                                       expected_sources=approved_sources,
                                       require_producers=config.proxy_cmd_builder is None)
                require(seal.get("preflight_fingerprint") == config.preflight_fingerprint,
                        "storage completion preflight fingerprint mismatch")
                assert client is not None
                events, total_events = collect_events(Path(state_dir), evidence, seal, client.observed_rpcs, snapshot)
            else:
                events, malformed_jsonl = _read_session_events(state_dir)
                total_events = len(events)
            if malformed_jsonl > 0:
                failure_reasons.append(f"Session JSONL contained {malformed_jsonl} malformed lines")

            end_evts = [e for e in events if e.get("kind") == "session_end"]
            os_tr = [e for e in events if e.get("kind") == "os_tracing"]
            blind_spots = [e for e in events if e.get("kind") == "blind_spot"]
            if blind_spots:
                failure_reasons.append(f"Session telemetry recorded {len(blind_spots)} blind_spot event(s)")

            sess_ids = {e.get("session_id") for e in events if isinstance(e.get("session_id"), str) and e.get("session_id")}
            if len(sess_ids) > 1:
                failure_reasons.append(f"Contradictory session_id values in telemetry: {sorted(sess_ids)}")

            if len(end_evts) != 1:
                failure_reasons.append(f"Expected exactly 1 session_end event, found {len(end_evts)}")
            else:
                end_p = end_evts[0].get("payload")
                if not isinstance(end_p, dict):
                    failure_reasons.append("session_end payload is not a JSON object")
                else:
                    if type(end_p.get("exit_code")) is not int or end_p["exit_code"] != 0:
                        failure_reasons.append(f"session_end exit_code={end_p.get('exit_code')} (expected 0)")
                    if end_p.get("os_tracing_final") != "active":
                        failure_reasons.append(f"session_end os_tracing_final={end_p.get('os_tracing_final')} (expected 'active')")
                    if type(end_p.get("dropped_records")) is not int or end_p["dropped_records"] != 0:
                        failure_reasons.append(f"session_end dropped_records={end_p.get('dropped_records')} (expected 0)")

            if not os_tr:
                failure_reasons.append("Missing os_tracing events in session telemetry")
            else:
                for idx, tr_evt in enumerate(os_tr):
                    tr_p = tr_evt.get("payload")
                    if not isinstance(tr_p, dict):
                        failure_reasons.append(f"os_tracing[{idx}] payload is not a JSON object")
                        continue
                    if tr_p.get("status") not in (None, "active"):
                        failure_reasons.append(f"os_tracing[{idx}] status={tr_p.get('status')} (expected 'active')")
                    if tr_p.get("historical_coverage_degraded") is True:
                        failure_reasons.append(f"os_tracing[{idx}] reports historical_coverage_degraded=True")
                    if "loss_status" in tr_p and tr_p["loss_status"] != "known_zero":
                        failure_reasons.append(f"os_tracing[{idx}] loss_status={tr_p['loss_status']}")

                indexed_closures = [
                    (i, e) for i, e in enumerate(events)
                    if e.get("kind") == "os_tracing"
                    and isinstance(e.get("payload"), dict)
                    and e["payload"].get("record_type") == "reconciled_collector_closure"
                ]
                if len(indexed_closures) != 1:
                    failure_reasons.append(
                        f"Expected exactly 1 reconciled_collector_closure event, found {len(indexed_closures)}"
                    )
                else:
                    closure_idx, closure_evt = indexed_closures[0]
                    final_tr = closure_evt["payload"]

                    workload_indices = [
                        i for i, e in enumerate(events)
                        if e.get("kind") in ("protocol_request", "protocol_response", "file_open", "file_write", "network_connect", "process_exec")
                        or e.get("event") in ("file_open", "file_write", "network_connect", "process_exec")
                    ]
                    end_indices = [i for i, e in enumerate(events) if e.get("kind") == "session_end"]
                    if not workload_indices:
                        failure_reasons.append("No workload events recorded before closure")
                    elif closure_idx <= max(workload_indices):
                        failure_reasons.append(
                            f"reconciled_collector_closure (idx={closure_idx}) occurred before final workload event (idx={max(workload_indices)})"
                        )
                    if end_indices and closure_idx >= end_indices[0]:
                        failure_reasons.append(
                            f"reconciled_collector_closure (idx={closure_idx}) did not precede session_end (idx={end_indices[0]})"
                        )

                    from mcp_behave.ebpf.wrap_monitor import has_clean_closure

                    starts = [i for i, e in enumerate(events) if e.get("kind") == "session_start"]
                    ready = [
                        i for i, e in enumerate(events)
                        if e.get("kind") == "os_tracing" and isinstance(e.get("payload"), dict)
                        and e["payload"].get("reason") == "ebpf_ready"
                        and e["payload"].get("backend") == "ebpf"
                    ]
                    active_sid = events[starts[0]].get("session_id") if len(starts) == 1 else None
                    if (not active_sid or sess_ids != {active_sid}
                            or closure_evt.get("session_id") != active_sid
                            or len(ready) != 1 or not starts[0] < ready[0] < closure_idx
                            or len(end_evts) != 1 or end_evts[0].get("session_id") != active_sid):
                        failure_reasons.append("Closure is not bound to a single started eBPF session")
                    if not has_clean_closure(final_tr, active_sid):
                        failure_reasons.append("Collector closure has invalid identity, evidence or counter conservation")
                    if seal is not None:
                        if (any(type(final_tr.get(key)) is not int or final_tr[key] != seal[key]
                                for key in IDENTITY_FIELDS)
                                or final_tr.get("native_artifacts") != seal.get("native_artifacts")):
                            failure_reasons.append("Storage completion and native closure identity or provenance mismatch")
                        ready_identity = events[ready[0]]["payload"] if len(ready) == 1 else {}
                        if any(type(ready_identity.get(key)) is not int or ready_identity[key] != seal[key]
                               for key in IDENTITY_FIELDS):
                            failure_reasons.append("Persisted readiness and storage completion target identity mismatch")
                    ts = closure_evt.get("timestamp")
                    end_ts = end_evts[0].get("timestamp") if len(end_evts) == 1 else None
                    if not (type(ts) in (float, int) and type(end_ts) in (float, int)
                            and workload_finished_at <= ts <= end_ts):
                        failure_reasons.append("Collector closure was not emitted after workload completion and before session_end")
                    if config.proxy_cmd_builder is None:
                        selected = final_tr.get("native_artifacts")
                        expected = provenance["native_artifacts"]
                        if (not isinstance(selected, dict) or set(expected) != {"collector", "barrier", "bpf_obj"}
                                or selected != expected):
                            failure_reasons.append("Executed native artifact hashes do not match qualification preflight")

            def observed(kind, target=None, ip=None, port=None):
                return any(
                    e.get("kind", e.get("event")) == kind
                    and (target is None or e.get("target") == target)
                    and (ip is None or e.get("destination_ip") == ip)
                    and (port is None or e.get("destination_port") == port)
                    for e in events
                )

            for kind, target, ip, port in (
                ("file_write", os.path.join(td, "work.txt"), None, None),
                ("file_open", os.path.join(td, "work.txt"), None, None),
                ("file_write", os.path.join(td, "delayed_worker.txt"), None, None),
                ("network_connect", None, "127.0.0.1", 19991),
                ("process_exec", "/bin/true", None, None),
            ):
                if not observed(kind, target, ip, port):
                    failure_reasons.append(f"Missing fixture observation {kind} {target or f'{ip}:{port}'}")

            if ok_calls <= 0:
                failure_reasons.append("No successful RPC tool calls recorded")
            if err_calls > 0:
                failure_reasons.append(f"Recorded {err_calls} failed RPC/tool calls")
            if client.malformed_stdout_count > 0:
                failure_reasons.append(f"Received {client.malformed_stdout_count} malformed JSON-RPC stdout messages")
            if collector_coverage_gap:
                failure_reasons.append("Collector coverage gap or disappearance detected during workload")

            if large_capacity:
                final_provenance = _collect_provenance()
                require(all(final_provenance[key] == provenance[key] for key in
                            ("git_commit", "git_tree", "git_dirty", "source_hashes", "native_artifacts")),
                        "source or native artifact provenance changed after startup")
            if not failure_reasons:
                failure_stage = None
                exit_code = 0

        except asyncio.CancelledError:
            if t0 is not None:
                actual_elapsed_s = time.monotonic() - t0
            if sig_received:
                failure_stage = "signal"
                failure_reasons.append(f"Terminated by signal {sig_received}")
                exit_code = 130 if sig_received == "SIGINT" else 143
            else:
                failure_stage = "cancelled"
                failure_reasons.append("Soak task cancelled")
                exit_code = 1
        except Exception as exc:
            if t0 is not None:
                actual_elapsed_s = time.monotonic() - t0
            failure_reasons.append(f"{failure_stage}: {exc!r}")
            exit_code = 1
        finally:
            if live_worker is not None:
                live_worker.stop()
            if watcher is not None:
                watch_stop.set()
                cancelled_watcher = watcher.cancel()
            for sig in registered_sigs:
                try:
                    loop.remove_signal_handler(sig)
                except Exception:
                    pass
            try:
                if client is not None:
                    await client.close_tasks()
                await _terminate_proc(proc)
            except BaseException:
                pass
            if watcher is not None:
                try:
                    await watcher
                except asyncio.CancelledError:
                    if not cancelled_watcher:
                        failure_reasons.append("Live storage evidence: watcher was cancelled")
                except Exception as exc:
                    failure_reasons.append(f"Live storage evidence: {exc}")
            if live_worker is not None:
                try:
                    await live_worker.close()
                except (Exception, asyncio.CancelledError) as exc:
                    failure_reasons.append(f"Live storage evidence cleanup failed: {exc}")
                    if failure_stage is None:
                        failure_stage = "live_evidence_cleanup"
                    exit_code = exit_code or 1
            if evidence is not None:
                if snapshot is None and not (evidence / "telemetry.db").exists() and Path(state_dir, "telemetry.db").exists():
                    try:
                        # A blocked reader still owns its descriptor. Preserve diagnostic
                        # bytes without relocating the database underneath that worker.
                        safe_to_move = live_worker is None or live_worker.worker_stopped
                        snapshot = snapshot_database(Path(state_dir), evidence, move=large_capacity and safe_to_move)
                    except (EvidenceError, OSError) as exc:
                        failure_reasons.append(f"Could not preserve SQLite evidence: {exc}")
            elif not events:
                try:
                    events, malformed_jsonl = _read_session_events(state_dir)
                    total_events = len(events)
                except Exception:
                    pass

            end_evts = [e for e in events if e.get("kind") == "session_end"]
            os_tr = [e for e in events if e.get("kind") == "os_tracing"]
            qualification_passed = len(failure_reasons) == 0 and exit_code == 0

            doc: dict[str, Any] = {
                "qualification_passed": qualification_passed,
                "failure_stage": failure_stage,
                "failure_reasons": failure_reasons,
                "preflight_fingerprint": config.preflight_fingerprint,
                "provenance": provenance,
                "environment": provenance["environment"],
                "requested_duration_s": config.duration_s,
                "duration_s": config.duration_s,
                "actual_elapsed_s": round(actual_elapsed_s, 3),
                "ok_calls": ok_calls,
                "err_calls": err_calls,
                "total_events": total_events,
                "storage_evidence": {
                    "path": str(evidence), "completion": seal, "sqlite_snapshot": snapshot,
                    "live_rows": live.rows, "live_queries": live.queries, "live_busy_polls": live.busy_polls,
                    "live_deadline_misses": live_worker.deadline_misses if live_worker is not None else 0,
                    "live_recoveries": live_worker.recoveries if live_worker is not None else 0,
                    "live_worker_stopped": live_worker is None or live_worker.worker_stopped,
                } if evidence is not None else None,
                "os_tracing_final": os_tr[-1]["payload"] if os_tr else None,
                "session_end": end_evts[-1]["payload"] if end_evts else None,
                "diagnostics": {
                    "proxy_returncode": proc.returncode if proc is not None else None,
                    **stderr_cap.summary(),
                    "malformed_stdout_count": client.malformed_stdout_count if client is not None else 0,
                    "malformed_stdout_samples": list(client.malformed_stdout_samples) if client is not None else [],
                    "malformed_jsonl_count": malformed_jsonl,
                    "rpc_errors": list(rpc_errors),
                    "collector_events": collector_events,
                },
                "samples": samples,
            }
            _write_report(config.json_out, doc)
            _log(
                f"Finished qualification_passed={qualification_passed} exit_code={exit_code} "
                f"actual_elapsed={doc['actual_elapsed_s']}s ok={ok_calls} err={err_calls} "
                f"reasons={failure_reasons}"
            )
            print(json.dumps({k: v for k, v in doc.items() if k != "samples"}, indent=2), flush=True)

    return exit_code


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="2-hour mixed-workload eBPF operational endurance soak harness")
    p.add_argument("--duration", type=float, default=7200.0)
    p.add_argument("--sample-interval", type=float, default=60.0)
    p.add_argument("--json-out", default="benchmarks/results/ebpf-experimental/linux_release_qual_soak_2h.json")
    p.add_argument("--init-timeout", type=float, default=15.0)
    p.add_argument("--write-timeout", type=float, default=5.0)
    p.add_argument("--rpc-timeout", type=float, default=10.0)
    p.add_argument("--shutdown-timeout", type=float, default=10.0)
    p.add_argument("--collector-ready-timeout", type=float, default=10.0)
    p.add_argument("--preflight-fingerprint", help="SHA-256 of the approved administrator preflight snapshot")
    a = p.parse_args(argv)
    cfg = SoakConfig(
        preflight_fingerprint=a.preflight_fingerprint,
        duration_s=a.duration,
        sample_interval_s=a.sample_interval,
        json_out=a.json_out,
        init_timeout_s=a.init_timeout,
        write_timeout_s=a.write_timeout,
        rpc_timeout_s=a.rpc_timeout,
        shutdown_timeout_s=a.shutdown_timeout,
        collector_ready_timeout_s=a.collector_ready_timeout,
    )
    try:
        return asyncio.run(run_mixed_soak(cfg))
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
