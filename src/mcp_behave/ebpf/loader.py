"""eBPF loader and event collector for mcp-behave (Linux kernel runtime observability).

Provides real-time tracing of MCP server process trees via Linux kernel tracepoints,
filtering by target PID and translating raw kernel ringbuffer events into normalized
BehavioralEvent records.
"""
from __future__ import annotations

import json
import os
import platform
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Callable

from ..events import (
    BehavioralEvent,
    EVENT_FILE_OPEN,
    EVENT_FILE_WRITE,
    EVENT_NETWORK_CONNECT,
    EVENT_PROCESS_EXEC,
    EVENT_PROCESS_FORK,
    EVENT_UNIX_CONNECT,
)

# Open flags on Linux
O_ACCMODE = 0o003
O_RDONLY = 0o000
O_WRONLY = 0o001
O_RDWR = 0o002
O_CREAT = 0o100
O_TRUNC = 0o1000
O_APPEND = 0o2000


def is_ebpf_supported() -> tuple[bool, str]:
    """Check whether the host environment supports Linux eBPF tracing."""
    if platform.system() != "Linux":
        return False, f"eBPF requires a Linux host (current system: {platform.system()})"

    # Check kernel version >= 5.11 (requires BPF_MAP_TYPE_RINGBUF >= 5.8 and bpf_get_current_task_btf >= 5.11)
    try:
        release = platform.release().split("-")[0]
        major, minor = [int(x) for x in release.split(".")[:2]]
        if (major, minor) < (5, 11):
            return False, f"eBPF collector requires Linux kernel >= 5.11 (found: {platform.release()})"
    except Exception:
        pass

    # Check privilege
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        has_priv = False
        # 1. Check current process effective capabilities (CAP_SYS_ADMIN=21, CAP_PERFMON=38, CAP_BPF=39)
        try:
            with open("/proc/self/status", encoding="utf-8") as sf:
                for line in sf:
                    if line.startswith("CapEff:"):
                        cap_eff = int(line.split()[1], 16)
                        if (cap_eff & (1 << 21)) or ((cap_eff & (1 << 39)) and (cap_eff & (1 << 38))):
                            has_priv = True
                        break
        except OSError:
            pass
        # 2. Check if installed collector binary carries effective CAP_BPF+CAP_PERFMON or CAP_SYS_ADMIN file caps
        if not has_priv:
            col_bin, _ = find_ebpf_artifacts()
            if col_bin and hasattr(os, "getxattr"):
                try:
                    raw_cap = os.getxattr(col_bin, "security.capability")
                    if len(raw_cap) >= 20:
                        magic_etc, perm0, _inh0, perm1, _inh1 = struct.unpack_from("<IIIII", raw_cap, 0)
                        ver = magic_etc & 0xFF000000
                        eff = (magic_etc & 0x1) != 0
                        permitted = perm0 | (perm1 << 32)
                        if ver in (0x02000000, 0x03000000) and eff:
                            if (permitted & (1 << 21)) or ((permitted & (1 << 39)) and (permitted & (1 << 38))):
                                has_priv = True
                except OSError:
                    pass
        if not has_priv:
            unpriv = "/proc/sys/kernel/unprivileged_bpf_disabled"
            if os.path.exists(unpriv):
                try:
                    with open(unpriv) as f:
                        if f.read().strip() in ("1", "2"):
                            return False, "eBPF tracing requires root or CAP_BPF / CAP_PERFMON capability"
                except Exception:
                    pass

    # Check BTF support
    btf_path = "/sys/kernel/btf/vmlinux"
    if not os.path.exists(btf_path):
        return False, "Kernel BTF type information not found (/sys/kernel/btf/vmlinux missing)"

    return True, "Linux eBPF CO-RE supported"


def decode_mcp_event(raw_bytes: bytes) -> BehavioralEvent | None:
    """Decode raw binary struct mcp_event from the BPF ringbuffer into a BehavioralEvent.

    Supports:
    - v1 (344 bytes, 8-byte aligned): schema_version=1, type, pid, tid, ppid, uid,
      timestamp_ns, comm[16], path[256], flags, af_family, port, daddr_ipv4,
      daddr_ipv6[16], return_code, attempt, truncated, _pad[6].
    - v0 legacy (324 bytes, packed): used by existing unit tests.
    """
    return_code: int | None = None
    attempt: bool | None = None
    truncated: bool = False
    tid: int | None = None
    daddr_ipv6_bytes = b"\x00" * 16

    if len(raw_bytes) >= 344 and struct.unpack_from("<I", raw_bytes, 0)[0] == 1:
        header = struct.unpack_from("<IIIIIIQ16s256sIHHI16siBB6s", raw_bytes, 0)
        (
            _schema_version,
            mcp_type,
            pid,
            tid,
            ppid,
            _uid,
            timestamp_ns,
            comm_bytes,
            path_bytes,
            flags,
            af_family,
            port,
            daddr_ipv4,
            daddr_ipv6_bytes,
            return_code,
            attempt_byte,
            truncated_byte,
            _pad,
        ) = header
        attempt = bool(attempt_byte)
        truncated = bool(truncated_byte)
    elif len(raw_bytes) >= 324:
        # Legacy v0 packed layout
        header = struct.unpack_from("<IIIIIQ16s256sIHHI16s", raw_bytes, 0)
        (
            mcp_type,
            pid,
            _tgid,
            ppid,
            _uid,
            timestamp_ns,
            comm_bytes,
            path_bytes,
            flags,
            af_family,
            port,
            daddr_ipv4,
            daddr_ipv6_bytes,
        ) = header
    else:
        return None

    comm = comm_bytes.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
    path = path_bytes.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
    ts_seconds = timestamp_ns / 1_000_000_000.0 if timestamp_ns else None
    extra: dict[str, Any] = {}
    if tid is not None:
        extra["tid"] = tid
    if attempt is not None:
        extra["attempt"] = attempt
    if truncated:
        extra["truncated"] = True

    # MCP_EVENT_EXEC = 1
    if mcp_type == 1:
        return BehavioralEvent(
            event=EVENT_PROCESS_EXEC,
            pid=pid,
            ppid=ppid,
            process=comm,
            target=path,
            timestamp=ts_seconds,
            source="ebpf",
            extra=extra,
        )
    # MCP_EVENT_FORK = 2
    elif mcp_type == 2:
        return BehavioralEvent(
            event=EVENT_PROCESS_FORK,
            pid=pid,
            ppid=ppid,
            process=comm,
            timestamp=ts_seconds,
            source="ebpf",
            extra=extra,
        )
    # MCP_EVENT_OPEN = 3
    elif mcp_type == 3:
        is_write = bool(flags & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND))
        evt_type = EVENT_FILE_WRITE if is_write else EVENT_FILE_OPEN
        return BehavioralEvent(
            event=evt_type,
            pid=pid,
            process=comm,
            target=path,
            flags=oct(flags),
            return_code=return_code,
            timestamp=ts_seconds,
            source="ebpf",
            extra=extra,
        )
    # MCP_EVENT_CONNECT = 4
    elif mcp_type == 4:
        ip_str = "0.0.0.0"
        try:
            if af_family in (10, socket.AF_INET6):
                ip_str = socket.inet_ntop(socket.AF_INET6, daddr_ipv6_bytes)
            else:
                ip_str = socket.inet_ntoa(struct.pack("<I", daddr_ipv4))
        except Exception:
            pass

        return BehavioralEvent(
            event=EVENT_NETWORK_CONNECT,
            pid=pid,
            process=comm,
            destination_ip=ip_str,
            destination_port=port,
            return_code=return_code,
            timestamp=ts_seconds,
            source="ebpf",
            extra=extra,
        )
    # MCP_EVENT_UNIX = 5
    elif mcp_type == 5:
        return BehavioralEvent(
            event=EVENT_UNIX_CONNECT,
            pid=pid,
            process=comm,
            target=path,
            return_code=return_code,
            timestamp=ts_seconds,
            source="ebpf",
            extra=extra,
        )
    # MCP_EVENT_EXIT = 6
    elif mcp_type == 6:
        return BehavioralEvent(
            event="process_exit",
            pid=pid,
            process=comm,
            timestamp=ts_seconds,
            source="ebpf",
            extra=extra,
        )

    return None


def find_ebpf_artifacts() -> tuple[str | None, str | None]:
    """Locate the compiled experimental eBPF collector binary and BPF object.

    Prefers administrator-managed system paths (/usr/local/libexec/mcp-behave +
    /etc/mcp-behave/ebpf) when present, falling back to package build/ for
    isolated root/dev-container environments.
    """
    sys_bpf_obj = "/etc/mcp-behave/ebpf/mcp_behave.bpf.o"
    for libexec_dir in ("/usr/local/libexec/mcp-behave", "/usr/libexec/mcp-behave"):
        sys_col = os.path.join(libexec_dir, "mcp-behave-ebpf-collector")
        if os.path.isfile(sys_col) and os.access(sys_col, os.X_OK) and os.path.isfile(sys_bpf_obj):
            return sys_col, sys_bpf_obj

    base_dir = os.path.dirname(os.path.abspath(__file__))
    build_dir = os.path.join(base_dir, "build")
    collector = os.path.join(build_dir, "mcp-behave-ebpf-collector")
    bpf_obj = os.path.join(build_dir, "mcp_behave.bpf.o")
    if os.path.isfile(collector) and os.access(collector, os.X_OK) and os.path.isfile(bpf_obj):
        return collector, bpf_obj
    return None, None


class EbpfCollector:
    """Manages lifecycle of the real native libbpf eBPF collector process."""

    HOOKED_SYSCALLS = (
        "sched/sched_process_fork",
        "sched/sched_process_exit",
        "sched/sched_process_exec",
        "syscalls/sys_enter_openat",
        "syscalls/sys_exit_openat",
        "syscalls/sys_enter_connect",
        "syscalls/sys_exit_connect",
    )

    def __init__(self, trace_file: str | None = None, raw_jsonl_path: str | None = None):
        self.trace_file = trace_file
        self.raw_jsonl_path = raw_jsonl_path
        self._owns_raw_file = False
        self.events: list[BehavioralEvent] = []
        self._running = False
        self._target_pid: int | None = None
        self._lock = threading.Lock()
        self._proc: subprocess.Popen[str] | None = None
        self._raw_lines: list[str] = []
        self._stdout_thread: threading.Thread | None = None
        self.health: dict[str, Any] = {
            "ready": False,
            "collector_rc": None,
            "shutdown_reconciled": False,
            "loss_status": "unknown",
            "events_received": 0,
            "ringbuf_drops": 0,
            "map_insert_fails": 0,
            "inflight_drops": 0,
            "invalid_records": 0,
            "hooked_syscalls": list(self.HOOKED_SYSCALLS),
        }

    def start(self, target_pid: int | None = None):
        """Start real kernel eBPF collection for target_pid and its descendants."""
        if target_pid is None or target_pid <= 0:
            raise RuntimeError("EbpfCollector requires a valid target_pid")

        supported, reason = is_ebpf_supported()
        if not supported:
            raise RuntimeError(f"Cannot start eBPF collector: {reason}")

        collector_bin, bpf_obj = find_ebpf_artifacts()
        if not collector_bin or not bpf_obj:
            raise RuntimeError(
                "Experimental eBPF collector artifacts not found in src/mcp_behave/ebpf/build/. "
                "Build them with 'make' inside the Linux eBPF environment."
            )

        if not self.raw_jsonl_path:
            fd, path = tempfile.mkstemp(prefix="mcpb_ebpf_", suffix=".jsonl")
            os.close(fd)
            self.raw_jsonl_path = path
            self._owns_raw_file = True
        else:
            open(self.raw_jsonl_path, "w", encoding="utf-8").close()

        self._target_pid = target_pid
        self._raw_lines = []
        t_spawn0 = time.monotonic_ns()
        cmd = [collector_bin]
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            cmd.extend(["--bpf-obj", bpf_obj])
        cmd.extend(["--pid", str(target_pid), "--out", "-", "--generation-id", "1"])
        try:
            with open(f"/proc/{target_pid}/stat", encoding="utf-8") as sf:
                stat_line = sf.read()
            rp = stat_line.rfind(")")
            if rp >= 0:
                st_ticks = int(stat_line[rp + 2 :].split()[19])
                cmd.extend(["--target-starttime", str(st_ticks)])
        except Exception:
            pass
        self._proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

        # Wait for explicit {"ready":true,...} line after load + attach + PID registration
        deadline = time.monotonic() + 5.0
        stderr_lines: list[str] = []
        ready = False
        assert self._proc.stderr is not None
        while time.monotonic() < deadline:
            line = self._proc.stderr.readline()
            if not line:
                if self._proc.poll() is not None:
                    break
                time.sleep(0.01)
                continue
            line = line.strip()
            stderr_lines.append(line)
            if line.startswith("{"):
                try:
                    msg = json.loads(line)
                    if msg.get("ready") is True and msg.get("pid") == target_pid:
                        ready = True
                        break
                except json.JSONDecodeError:
                    pass
        t_ready1 = time.monotonic_ns()
        self.health["py_collector_start_ms"] = round((t_ready1 - t_spawn0) / 1e6, 3)

        if not ready:
            rc = self._proc.poll()
            if rc is None:
                self._proc.terminate()
                try:
                    _, rest = self._proc.communicate(timeout=2)
                    if rest:
                        stderr_lines.append(rest.strip())
                except subprocess.TimeoutExpired:
                    self._proc.kill()
                    self._proc.communicate(timeout=2)
            for strm in (self._proc.stdout, self._proc.stderr):
                if strm is not None:
                    try:
                        strm.close()
                    except Exception:
                        pass
            self._proc = None
            if self._owns_raw_file and self.raw_jsonl_path and os.path.exists(self.raw_jsonl_path):
                try:
                    os.unlink(self.raw_jsonl_path)
                except OSError:
                    pass
            detail = " | ".join(stderr_lines) or f"exit code {rc}"
            raise RuntimeError(f"eBPF collector failed to become ready: {detail}")

        def _drain_stdout() -> None:
            assert self._proc is not None and self._proc.stdout is not None
            try:
                for raw in self._proc.stdout:
                    self._raw_lines.append(raw)
            except Exception:
                pass

        self._stdout_thread = threading.Thread(target=_drain_stdout, daemon=True)
        self._stdout_thread.start()

        self._running = True
        self.health["ready"] = True

    def add_event(self, event: BehavioralEvent):
        """Append a normalized BehavioralEvent."""
        with self._lock:
            self.events.append(event)
            if self.trace_file:
                try:
                    with open(self.trace_file, "a", encoding="utf-8") as f:
                        f.write(event.to_json() + "\n")
                except Exception:
                    pass

    def _parse_raw_jsonl(self) -> list[BehavioralEvent]:
        parsed: list[BehavioralEvent] = []
        if self._raw_lines:
            lines_iter = self._raw_lines
            if self.raw_jsonl_path and not self._owns_raw_file:
                try:
                    with open(self.raw_jsonl_path, "w", encoding="utf-8") as wf:
                        wf.writelines(self._raw_lines)
                except OSError:
                    pass
        elif self.raw_jsonl_path and os.path.exists(self.raw_jsonl_path):
            with open(self.raw_jsonl_path, encoding="utf-8", errors="replace") as f:
                lines_iter = f.readlines()
        else:
            return parsed
        for line in lines_iter:
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    self.health["invalid_records"] += 1
                    continue
                ev_type = rec.get("event")
                ts_ns = rec.get("timestamp_ns")
                ts_s = ts_ns / 1_000_000_000.0 if ts_ns else None
                extra = {
                    "tid": rec.get("tid"),
                    "attempt": bool(rec.get("attempt", 0)),
                    "truncated": bool(rec.get("truncated", 0)),
                    "schema_version": rec.get("schema_version"),
                }
                if ev_type == "file_open":
                    flags_int = int(rec.get("flags", 0))
                    is_write = bool(flags_int & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND))
                    parsed.append(BehavioralEvent(
                        event=EVENT_FILE_WRITE if is_write else EVENT_FILE_OPEN,
                        pid=rec.get("pid"),
                        process=rec.get("comm"),
                        target=rec.get("path"),
                        flags=oct(flags_int),
                        return_code=rec.get("return_code"),
                        timestamp=ts_s,
                        source="ebpf",
                        extra=extra,
                    ))
                elif ev_type == "network_connect":
                    parsed.append(BehavioralEvent(
                        event=EVENT_NETWORK_CONNECT,
                        pid=rec.get("pid"),
                        process=rec.get("comm"),
                        destination_ip=rec.get("ip") or None,
                        destination_port=rec.get("port"),
                        return_code=rec.get("return_code"),
                        timestamp=ts_s,
                        source="ebpf",
                        extra=extra,
                    ))
                elif ev_type == "unix_socket_connect":
                    parsed.append(BehavioralEvent(
                        event=EVENT_UNIX_CONNECT,
                        pid=rec.get("pid"),
                        process=rec.get("comm"),
                        target=rec.get("path"),
                        return_code=rec.get("return_code"),
                        timestamp=ts_s,
                        source="ebpf",
                        extra=extra,
                    ))
                elif ev_type == "process_exec":
                    parsed.append(BehavioralEvent(
                        event=EVENT_PROCESS_EXEC,
                        pid=rec.get("pid"),
                        process=rec.get("comm"),
                        target=rec.get("path"),
                        timestamp=ts_s,
                        source="ebpf",
                        extra=extra,
                    ))
                elif ev_type == "process_fork":
                    parsed.append(BehavioralEvent(
                        event=EVENT_PROCESS_FORK,
                        pid=rec.get("pid"),
                        ppid=rec.get("ppid"),
                        process=rec.get("comm"),
                        timestamp=ts_s,
                        source="ebpf",
                        extra=extra,
                    ))
                elif ev_type == "process_exit":
                    parsed.append(BehavioralEvent(
                        event="process_exit",
                        pid=rec.get("pid"),
                        process=rec.get("comm"),
                        timestamp=ts_s,
                        source="ebpf",
                        extra=extra,
                    ))
        return parsed

    def stop(self) -> list[BehavioralEvent]:
        """Stop tracing, drain ring buffer, reconcile loss counters, and return BehavioralEvents."""
        self._running = False
        t_stop0 = time.monotonic_ns()
        if self._proc is not None:
            if self._proc.poll() is None:
                self._proc.send_signal(signal.SIGTERM)
            try:
                self._proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self._proc.kill()
                self._proc.wait(timeout=2)
            if self._stdout_thread is not None:
                self._stdout_thread.join(timeout=2)
                self._stdout_thread = None
            cerr = ""
            if self._proc.stderr is not None:
                try:
                    cerr = self._proc.stderr.read() or ""
                except Exception:
                    cerr = ""
            for strm in (self._proc.stdout, self._proc.stderr):
                if strm is not None:
                    try:
                        strm.close()
                    except Exception:
                        pass
            t_proc_done = time.monotonic_ns()
            self.health["py_collector_stop_ms"] = round((t_proc_done - t_stop0) / 1e6, 3)
            self.health["collector_rc"] = self._proc.returncode
            reconciled = False
            for line in (cerr or "").splitlines():
                line = line.strip()
                if line.startswith("{"):
                    try:
                        msg = json.loads(line)
                    except json.JSONDecodeError:
                        self.health["invalid_records"] += 1
                        continue
                    if isinstance(msg, dict) and msg.get("shutdown") is True:
                        req_ints = (
                            "events_received",
                            "events_delivered",
                            "ringbuf_drops",
                            "map_insert_fails",
                            "inflight_drops",
                            "invalid_records",
                            "write_errors",
                        )
                        if (
                            msg.get("generation_id") == 1
                            and msg.get("stats_ok") is True
                            and msg.get("drain_ok") is True
                            and all(isinstance(msg.get(k), int) and not isinstance(msg.get(k), bool) and msg.get(k) >= 0 for k in req_ints)
                        ):
                            reconciled = True
                            for k in (*req_ints, "timings_us"):
                                if k in msg:
                                    self.health[k] = msg[k]
                            self.health["stats_ok"] = True
                            self.health["drain_ok"] = True
            self.health["shutdown_reconciled"] = reconciled
            t_parse0 = time.monotonic_ns()
            parsed = self._parse_raw_jsonl()
            self.health["py_jsonl_decode_ms"] = round((time.monotonic_ns() - t_parse0) / 1e6, 3)
            delivered_match = (
                reconciled
                and len(parsed) + self.health.get("invalid_records", 0) >= self.health.get("events_delivered", 0)
                and self.health.get("events_received", 0) == self.health.get("events_delivered", 0) + self.health.get("write_errors", 0)
            )
            drops = (
                self.health.get("ringbuf_drops", 0)
                + self.health.get("map_insert_fails", 0)
                + self.health.get("inflight_drops", 0)
                + self.health.get("invalid_records", 0)
                + self.health.get("write_errors", 0)
            )
            self.health["known_min_loss"] = drops
            self.health["total_loss_known"] = bool(reconciled and delivered_match and self.health["collector_rc"] == 0)
            if not self.health["total_loss_known"]:
                self.health["loss_status"] = "unknown"
            elif drops > 0:
                self.health["loss_status"] = "known_nonzero"
            else:
                self.health["loss_status"] = "known_zero"
            self._proc = None
        else:
            t_parse0 = time.monotonic_ns()
            parsed = self._parse_raw_jsonl()
            self.health["py_jsonl_decode_ms"] = round((time.monotonic_ns() - t_parse0) / 1e6, 3)
        with self._lock:
            self.events.extend(parsed)
            result = list(self.events)

        if self._owns_raw_file and self.raw_jsonl_path and os.path.exists(self.raw_jsonl_path):
            try:
                os.unlink(self.raw_jsonl_path)
            except OSError:
                pass
        return result


class MockEbpfCollector(EbpfCollector):
    """Mock eBPF collector for cross-platform unit testing only (never used in probe/audit)."""

    def start(self, target_pid: int | None = None):
        self._target_pid = target_pid
        self._running = True

    def stop(self) -> list[BehavioralEvent]:
        self._running = False
        with self._lock:
            return list(self.events)

    def emit_synthetic_event(self, event_type: str, **kwargs):
        evt = BehavioralEvent(event=event_type, source="ebpf", **kwargs)
        self.add_event(evt)
