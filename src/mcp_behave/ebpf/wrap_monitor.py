"""Continuous eBPF monitoring lifecycle manager for mcp-behave wrap (Milestone 5)."""
from __future__ import annotations

import asyncio
import json
import os
import shutil
import signal
import sys
import tempfile
import time
from typing import Any, Callable, Optional

from ..events import (
    BehavioralEvent,
    EVENT_FILE_OPEN,
    EVENT_FILE_WRITE,
    EVENT_NETWORK_CONNECT,
    EVENT_PROCESS_EXEC,
    EVENT_PROCESS_FORK,
    EVENT_UNIX_CONNECT,
)
from .loader import (
    O_APPEND,
    O_CREAT,
    O_RDWR,
    O_TRUNC,
    O_WRONLY,
    find_ebpf_artifacts,
    is_ebpf_supported,
)

# Explicit monitoring lifecycle states
STATE_INITIALIZING = "INITIALIZING"
STATE_ACTIVE = "ACTIVE"
STATE_DEGRADED = "DEGRADED"
STATE_RECOVERING = "RECOVERING"
STATE_STOPPING = "STOPPING"
STATE_STOPPED = "STOPPED"
STATE_FAILED = "FAILED"


def parse_ebpf_json_record(
    rec: dict[str, Any],
    *,
    session_id: Optional[str] = None,
    server_id: Optional[str] = None,
    mono_to_wall_offset: Optional[float] = None,
) -> Optional[BehavioralEvent]:
    """Convert a single NDJSON record from mcp-behave-ebpf-collector into a BehavioralEvent."""
    ev_type = rec.get("event")
    ts_ns = rec.get("timestamp_ns")
    mono_ts = ts_ns / 1_000_000_000.0 if ts_ns else time.monotonic()
    wall_ts = (mono_ts + mono_to_wall_offset) if (ts_ns and mono_to_wall_offset is not None) else time.time()
    extra = {
        "tid": rec.get("tid"),
        "attempt": bool(rec.get("attempt", 0)),
        "truncated": bool(rec.get("truncated", 0)),
        "schema_version": rec.get("schema_version"),
        "monotonic_ts": mono_ts,
    }

    if ev_type == "file_open":
        flags_int = int(rec.get("flags", 0))
        is_write = bool(flags_int & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND))
        return BehavioralEvent(
            event=EVENT_FILE_WRITE if is_write else EVENT_FILE_OPEN,
            pid=rec.get("pid"),
            process=rec.get("comm"),
            target=rec.get("path"),
            flags=oct(flags_int),
            return_code=rec.get("return_code"),
            timestamp=wall_ts,
            source="ebpf",
            session_id=session_id,
            server_id=server_id,
            extra=extra,
        )
    if ev_type == "network_connect":
        return BehavioralEvent(
            event=EVENT_NETWORK_CONNECT,
            pid=rec.get("pid"),
            process=rec.get("comm"),
            destination_ip=rec.get("ip") or None,
            destination_port=rec.get("port"),
            return_code=rec.get("return_code"),
            timestamp=wall_ts,
            source="ebpf",
            session_id=session_id,
            server_id=server_id,
            extra=extra,
        )
    if ev_type == "unix_socket_connect":
        return BehavioralEvent(
            event=EVENT_UNIX_CONNECT,
            pid=rec.get("pid"),
            process=rec.get("comm"),
            target=rec.get("path"),
            return_code=rec.get("return_code"),
            timestamp=wall_ts,
            source="ebpf",
            session_id=session_id,
            server_id=server_id,
            extra=extra,
        )
    if ev_type == "process_exec":
        return BehavioralEvent(
            event=EVENT_PROCESS_EXEC,
            pid=rec.get("pid"),
            process=rec.get("comm"),
            target=rec.get("path"),
            timestamp=wall_ts,
            source="ebpf",
            session_id=session_id,
            server_id=server_id,
            extra=extra,
        )
    if ev_type == "process_fork":
        return BehavioralEvent(
            event=EVENT_PROCESS_FORK,
            pid=rec.get("pid"),
            ppid=rec.get("ppid"),
            process=rec.get("comm"),
            timestamp=wall_ts,
            source="ebpf",
            session_id=session_id,
            server_id=server_id,
            extra=extra,
        )
    if ev_type == "process_exit":
        return BehavioralEvent(
            event="process_exit",
            pid=rec.get("pid"),
            process=rec.get("comm"),
            timestamp=wall_ts,
            source="ebpf",
            session_id=session_id,
            server_id=server_id,
            extra=extra,
        )
    return None


def _read_proc_identity(pid: int) -> Optional[tuple[int, int]]:
    """Return (starttime_ticks, uid) for pid from /proc, or None if unavailable."""
    try:
        with open(f"/proc/{pid}/stat", encoding="utf-8") as f:
            stat_line = f.read()
        rparen = stat_line.rfind(")")
        if rparen < 0:
            return None
        fields = stat_line[rparen + 2 :].split()
        # field 22 in /proc/<pid>/stat is index 19 after ') ' (field 3 is index 0)
        starttime = int(fields[19])
        uid = -1
        with open(f"/proc/{pid}/status", encoding="utf-8") as sf:
            for line in sf:
                if line.startswith("Uid:"):
                    uid = int(line.split()[1])
                    break
        return (starttime, uid)
    except (OSError, ValueError, IndexError):
        return None


def _discover_descendant_pids(root_pid: int, root_identity: Optional[tuple[int, int]] = None) -> list[int]:
    """Discover live descendant PIDs via /proc, filtering out improbable PID-reused entries."""
    pids = [root_pid]
    seen = {root_pid}
    queue = [root_pid]
    while queue and len(pids) < 256:
        cur = queue.pop(0)
        task_dir = f"/proc/{cur}/task"
        try:
            tids = os.listdir(task_dir)
        except OSError:
            continue
        for tid in tids:
            children_path = os.path.join(task_dir, tid, "children")
            try:
                with open(children_path, encoding="utf-8") as f:
                    for tok in f.read().split():
                        cpid = int(tok)
                        if cpid > 0 and cpid not in seen:
                            if root_identity is not None:
                                c_id = _read_proc_identity(cpid)
                                if c_id is None or c_id[0] < root_identity[0] or c_id[1] != root_identity[1]:
                                    continue
                            seen.add(cpid)
                            pids.append(cpid)
                            queue.append(cpid)
            except (OSError, ValueError):
                continue
    return pids


class EbpfWrapMonitor:
    """Manages persistent streaming eBPF collection for a single wrap session."""

    def __init__(
        self,
        session_id: str,
        server_id: str,
        on_event_fn: Callable[[BehavioralEvent], None],
        on_degraded_fn: Optional[Callable[[str, str], None]] = None,
        on_recovered_fn: Optional[Callable[[int], None]] = None,
        max_recoveries: int = 2,
    ):
        self.session_id = session_id
        self.server_id = server_id
        self.on_event_fn = on_event_fn
        self.on_degraded_fn = on_degraded_fn
        self.on_recovered_fn = on_recovered_fn
        self.max_recoveries = max(0, max_recoveries)

        self.state: str = STATE_INITIALIZING
        self.historical_coverage_degraded: bool = False
        self.recovered_scope_uncertain: bool = False
        self.observation_gaps: list[dict[str, Any]] = []
        self.loss_status: str = "unknown"
        self.recovery_attempts: int = 0
        self._mono_to_wall_offset: float = time.time() - time.monotonic()
        self._target_identity: Optional[tuple[int, int]] = None

        self.events_received: int = 0
        self.ringbuf_drops: int = 0
        self.map_insert_fails: int = 0
        self.inflight_drops: int = 0
        self.invalid_records: int = 0
        self.collector_rc: Optional[int] = None
        self.shutdown_reconciled: bool = False

        self._sync_dir: Optional[str] = None
        self._pid_fifo: Optional[str] = None
        self._go_fifo: Optional[str] = None
        self._pid_rd_fd: Optional[int] = None
        self._go_rd_fd: Optional[int] = None

        self._target_pid: Optional[int] = None
        self._collector_bin: Optional[str] = None
        self._bpf_obj: Optional[str] = None
        self._proc: Optional[asyncio.subprocess.Process] = None
        self._reader_task: Optional[asyncio.Task[None]] = None
        self._stderr_task: Optional[asyncio.Task[None]] = None
        self._stopping: bool = False

    def validate_prerequisites(self) -> None:
        supported, reason = is_ebpf_supported()
        if not supported:
            self.state = STATE_FAILED
            raise RuntimeError(f"Requested tracer 'ebpf' is unavailable: {reason}")
        col_bin, bpf_obj = find_ebpf_artifacts()
        if not col_bin or not bpf_obj:
            self.state = STATE_FAILED
            raise RuntimeError(
                "Requested tracer 'ebpf' is unavailable: experimental eBPF collector artifacts "
                "are not built in src/mcp_behave/ebpf/build/."
            )
        self._collector_bin = col_bin
        self._bpf_obj = bpf_obj

    def prepare_barrier_command(self, server_cmd: list[str]) -> list[str]:
        """Prepare pre-exec barrier command and FIFOs so target cannot exec before collector is ACTIVE."""
        self.validate_prerequisites()
        assert self._collector_bin is not None
        self._sync_dir = tempfile.mkdtemp(prefix="mcpb_ebpf_wrap_")
        self._pid_fifo = os.path.join(self._sync_dir, "pid.fifo")
        self._go_fifo = os.path.join(self._sync_dir, "go.fifo")
        os.mkfifo(self._pid_fifo, 0o600)
        os.mkfifo(self._go_fifo, 0o600)
        self._pid_rd_fd = os.open(self._pid_fifo, os.O_RDONLY | os.O_NONBLOCK)
        self._go_rd_fd = os.open(self._go_fifo, os.O_RDONLY | os.O_NONBLOCK)

        barrier_bin = os.path.join(os.path.dirname(self._collector_bin), "mcp-behave-ebpf-barrier")
        if os.path.isfile(barrier_bin) and os.access(barrier_bin, os.X_OK):
            return [barrier_bin, self._pid_fifo, self._go_fifo, "--", *server_cmd]
        return [sys.executable, "-m", "mcp_behave.ebpf.barrier", self._pid_fifo, self._go_fifo, "--", *server_cmd]

    async def _spawn_collector(self, pids: list[int]) -> None:
        assert self._collector_bin and self._bpf_obj
        pid_arg = ",".join(str(p) for p in pids)
        proc = await asyncio.create_subprocess_exec(
            self._collector_bin,
            "--bpf-obj", self._bpf_obj,
            "--pid", pid_arg,
            "--out", "-",
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            limit=1024 * 1024,
        )
        assert proc.stderr is not None
        ready = False
        err_lines: list[str] = []
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            rem = max(0.05, deadline - time.monotonic())
            try:
                raw_line = await asyncio.wait_for(proc.stderr.readline(), timeout=rem)
            except asyncio.TimeoutError:
                break
            if not raw_line:
                break
            line = raw_line.decode("utf-8", errors="replace").strip()
            err_lines.append(line)
            if line.startswith("{"):
                try:
                    msg = json.loads(line)
                    if msg.get("ready") is True:
                        ready = True
                        break
                except json.JSONDecodeError:
                    pass

        if not ready:
            if proc.returncode is None:
                proc.terminate()
                try:
                    await asyncio.wait_for(proc.wait(), timeout=2.0)
                except asyncio.TimeoutError:
                    proc.kill()
                    await proc.wait()
            raise RuntimeError(f"eBPF collector failed readiness: {' | '.join(err_lines)}")

        self._proc = proc
        self._reader_task = asyncio.create_task(self._consume_stdout(proc))
        self._stderr_task = asyncio.create_task(self._consume_stderr(proc))

    async def start_and_release(self, timeout: float = 5.0) -> int:
        """Wait for barrier PID, start collector until ACTIVE, then release target."""
        if self._pid_rd_fd is None or self._go_fifo is None:
            self.state = STATE_FAILED
            raise RuntimeError("prepare_barrier_command() must be called before start_and_release()")

        loop = asyncio.get_running_loop()
        pid_future: asyncio.Future[bytes] = loop.create_future()
        rd_fd = self._pid_rd_fd

        def _on_pid() -> None:
            try:
                data = os.read(rd_fd, 64)
                if data and not pid_future.done():
                    pid_future.set_result(data)
            except BlockingIOError:
                pass
            except Exception as exc:
                if not pid_future.done():
                    pid_future.set_exception(exc)

        loop.add_reader(rd_fd, _on_pid)
        try:
            pid_bytes = await asyncio.wait_for(pid_future, timeout=timeout)
        except Exception as exc:
            self.state = STATE_FAILED
            raise RuntimeError(f"eBPF barrier failed to report target PID: {exc}") from exc
        finally:
            loop.remove_reader(rd_fd)
            try:
                os.close(rd_fd)
            except OSError:
                pass
            self._pid_rd_fd = None

        target_pid = int(pid_bytes.decode("utf-8").strip())
        self._target_pid = target_pid
        self._target_identity = _read_proc_identity(target_pid)

        try:
            await self._spawn_collector([target_pid])
        except Exception:
            self.state = STATE_FAILED
            raise

        self.state = STATE_ACTIVE
        self.loss_status = "known_zero"

        # Release target via go.fifo
        go_wfd = os.open(self._go_fifo, os.O_WRONLY)
        try:
            os.write(go_wfd, b"1")
        finally:
            os.close(go_wfd)
            if self._go_rd_fd is not None:
                try:
                    os.close(self._go_rd_fd)
                except OSError:
                    pass
                self._go_rd_fd = None

        return target_pid

    async def _consume_stdout(self, proc: asyncio.subprocess.Process) -> None:
        assert proc.stdout is not None
        try:
            while True:
                raw_line = await proc.stdout.readline()
                if not raw_line:
                    break
                line = raw_line.decode("utf-8", errors="replace").strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    self.invalid_records += 1
                    continue
                evt = parse_ebpf_json_record(
                    rec,
                    session_id=self.session_id,
                    server_id=self.server_id,
                    mono_to_wall_offset=self._mono_to_wall_offset,
                )
                if evt is not None:
                    self.on_event_fn(evt)
        except asyncio.CancelledError:
            raise
        except Exception:
            pass

        # Unexpected EOF while not stopping -> runtime collector crash!
        if not self._stopping and self.state == STATE_ACTIVE:
            await self._handle_runtime_crash(proc)

    async def _consume_stderr(self, proc: asyncio.subprocess.Process) -> None:
        assert proc.stderr is not None
        try:
            while True:
                raw_line = await proc.stderr.readline()
                if not raw_line:
                    break
                line = raw_line.decode("utf-8", errors="replace").strip()
                if line.startswith("{"):
                    try:
                        msg = json.loads(line)
                        if msg.get("shutdown") is True:
                            self.shutdown_reconciled = True
                            self.events_received += int(msg.get("events_received", 0))
                            self.ringbuf_drops += int(msg.get("ringbuf_drops", 0))
                            self.map_insert_fails += int(msg.get("map_insert_fails", 0))
                            self.inflight_drops += int(msg.get("inflight_drops", 0))
                            self.invalid_records += int(msg.get("invalid_records", 0))
                    except json.JSONDecodeError:
                        pass
        except asyncio.CancelledError:
            raise
        except Exception:
            pass

    async def _handle_runtime_crash(self, proc: asyncio.subprocess.Process) -> None:
        try:
            rc = await asyncio.wait_for(proc.wait(), timeout=1.0)
        except asyncio.TimeoutError:
            rc = proc.returncode
        self.collector_rc = rc
        self.state = STATE_DEGRADED
        self.historical_coverage_degraded = True
        self.loss_status = "unknown"
        gap = {"start_ts": time.time(), "end_ts": None, "reason": f"collector_exited_unexpectedly_rc_{rc}"}
        self.observation_gaps.append(gap)

        if self.on_degraded_fn:
            try:
                self.on_degraded_fn(gap["reason"], self.loss_status)
            except Exception:
                pass

        # Bounded recovery if target identity is verified intact
        if self._target_pid and self.recovery_attempts < self.max_recoveries:
            cur_id = _read_proc_identity(self._target_pid)
            identity_ok = (
                cur_id is not None
                and self._target_identity is not None
                and cur_id == self._target_identity
            )
            if identity_ok:
                self.state = STATE_RECOVERING
                self.recovery_attempts += 1
                self.recovered_scope_uncertain = True
                try:
                    pids = _discover_descendant_pids(self._target_pid, self._target_identity)
                    await self._spawn_collector(pids)
                    gap["end_ts"] = time.time()
                    self.state = STATE_ACTIVE
                    # historical_coverage_degraded & recovered_scope_uncertain remain True permanently!
                    if self.on_recovered_fn:
                        self.on_recovered_fn(self.recovery_attempts)
                    return
                except Exception:
                    self.state = STATE_FAILED
                    return
            else:
                self.recovered_scope_uncertain = True
                self.state = STATE_FAILED
        else:
            self.state = STATE_FAILED

    async def stop(self) -> dict[str, Any]:
        """Gracefully stop collector, drain remaining events, and reconcile loss counters."""
        self._stopping = True
        if self.state not in (STATE_FAILED, STATE_STOPPED):
            self.state = STATE_STOPPING

        if self._proc is not None:
            if self._proc.returncode is None:
                try:
                    self._proc.send_signal(signal.SIGTERM)
                except ProcessLookupError:
                    pass
            try:
                await asyncio.wait_for(self._proc.wait(), timeout=5.0)
            except asyncio.TimeoutError:
                try:
                    self._proc.kill()
                except ProcessLookupError:
                    pass
                await self._proc.wait()
            self.collector_rc = self._proc.returncode

        for task in (self._reader_task, self._stderr_task):
            if task is not None:
                try:
                    await asyncio.wait_for(task, timeout=2.0)
                except (asyncio.TimeoutError, asyncio.CancelledError):
                    task.cancel()

        self._cleanup_sync_files()

        if self.state != STATE_FAILED:
            self.state = STATE_STOPPED

        drops = self.ringbuf_drops + self.map_insert_fails + self.inflight_drops + self.invalid_records
        if self.historical_coverage_degraded or not self.shutdown_reconciled or self.collector_rc not in (0, None):
            self.loss_status = "unknown"
        elif drops > 0:
            self.loss_status = "known_nonzero"
        else:
            self.loss_status = "known_zero"

        return self.get_health()

    def _cleanup_sync_files(self) -> None:
        for fd_attr in ("_pid_rd_fd", "_go_rd_fd"):
            fd = getattr(self, fd_attr, None)
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
                setattr(self, fd_attr, None)
        if self._sync_dir and os.path.exists(self._sync_dir):
            shutil.rmtree(self._sync_dir, ignore_errors=True)
            self._sync_dir = None

    def get_health(self) -> dict[str, Any]:
        return {
            "backend": "ebpf",
            "state": self.state,
            "historical_coverage_degraded": self.historical_coverage_degraded,
            "recovered_scope_uncertain": self.recovered_scope_uncertain,
            "observation_gaps": list(self.observation_gaps),
            "loss_status": self.loss_status,
            "shutdown_reconciled": self.shutdown_reconciled,
            "collector_rc": self.collector_rc,
            "recovery_attempts": self.recovery_attempts,
            "events_received": self.events_received,
            "ringbuf_drops": self.ringbuf_drops,
            "map_insert_fails": self.map_insert_fails,
            "inflight_drops": self.inflight_drops,
            "invalid_records": self.invalid_records,
        }
