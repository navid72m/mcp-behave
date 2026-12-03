"""Continuous eBPF monitoring lifecycle manager for mcp-behave wrap (Design A)."""
from __future__ import annotations

import asyncio
import hashlib
import select
import stat
import json
import os
import secrets
import shutil
import signal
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
STATE_STOPPING = "STOPPING"
STATE_STOPPED = "STOPPED"
STATE_FAILED = "FAILED"

def positive_int(value: Any) -> bool:
    return type(value) is int and value > 0


_LOSS_FIELDS = (
    "ringbuf_drops", "map_insert_fails", "inflight_drops", "invalid_records",
    "write_errors", "py_json_parse_errors", "py_unknown_records", "transport_gap_events",
)


def has_clean_closure(record: dict[str, Any], session_id: str) -> bool:
    """Validate the projected closure used to qualify measured zero loss."""
    return (
        record.get("record_type") == "reconciled_collector_closure"
        and record.get("phase") == "closed"
        and record.get("backend") == "ebpf"
        and record.get("session_id") == session_id
        and type(record.get("schema_version")) is int and record["schema_version"] == 1
        and type(record.get("generation_id")) is int and record["generation_id"] == 1
        and type(record.get("collector_rc")) is int and record["collector_rc"] == 0
        and positive_int(record.get("target_pid")) and positive_int(record.get("target_start_ns"))
        and all(record.get(key) is True for key in (
            "release_confirmed", "cleanup_complete", "control_reconciled", "shutdown_reconciled",
            "producer_quiesced", "stdout_eof", "stderr_eof", "stats_ok", "drain_ok", "total_loss_known",
        ))
        and record.get("collector_error", False) is None
        and record.get("historical_coverage_degraded") is False
        and record.get("observation_gaps") == []
        and record.get("verdict") == record.get("loss_status") == "known_zero"
        and all(type(record.get(key)) is int and record[key] == 0 for key in (*_LOSS_FIELDS, "known_min_loss"))
        and all(type(record.get(key)) is int and record[key] == 1 for key in (
            "native_control_events_delivered", "py_control_events_accepted",
        ))
        and positive_int(record.get("events_received"))
        and all(type(record.get(key)) is int and record[key] == record["events_received"] for key in (
            "events_delivered", "py_events_accepted",
        ))
    )


def _protected_artifact(path: str) -> bool:
    from pathlib import Path

    artifact = Path(path)
    if not artifact.is_absolute():
        return False
    try:
        for component in (*artifact.parents, artifact):
            st = component.lstat()
            if st.st_uid != 0 or st.st_mode & 0o022:
                return False
            if not (stat.S_ISREG(st.st_mode) if component == artifact else stat.S_ISDIR(st.st_mode)):
                return False
    except OSError:
        return False
    return True


def parse_ebpf_json_record(
    rec: dict[str, Any],
    *,
    session_id: Optional[str] = None,
    server_id: Optional[str] = None,
    mono_to_wall_offset: Optional[float] = None,
) -> Optional[BehavioralEvent]:
    """Convert a single behavioral NDJSON record from mcp-behave-ebpf-collector into a BehavioralEvent."""
    ev_type = rec.get("event")
    ts_ns = rec.get("timestamp_ns")
    has_ts = isinstance(ts_ns, int) and not isinstance(ts_ns, bool) and ts_ns > 0
    mono_ts = (ts_ns / 1_000_000_000.0) if has_ts else None
    wall_ts = (mono_ts + mono_to_wall_offset) if (mono_ts is not None and mono_to_wall_offset is not None) else time.time()
    rc = rec.get("return_code")
    is_pending = (ev_type in ("network_connect", "unix_socket_connect") and rc == -115)
    is_failed = isinstance(rc, int) and not isinstance(rc, bool) and rc < 0 and not is_pending
    is_attempt = bool(rec.get("attempt", 0)) or is_pending or is_failed
    extra: dict[str, Any] = {
        "tid": rec.get("tid"),
        "attempt": is_attempt,
        "pending": is_pending,
        "failed": is_failed,
        "truncated": bool(rec.get("truncated", 0)),
        "schema_version": rec.get("schema_version"),
    }
    if mono_ts is not None:
        extra["monotonic_ts"] = mono_ts

    if ev_type == "file_open":
        flags_int = int(rec.get("flags", 0))
        is_write = bool(flags_int & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND))
        extra["write_intent"] = is_write
        evt_kind = EVENT_FILE_WRITE if (is_write and not is_failed) else EVENT_FILE_OPEN
        return BehavioralEvent(
            event=evt_kind,
            pid=rec.get("pid"),
            process=rec.get("comm"),
            target=rec.get("path"),
            flags=oct(flags_int),
            return_code=rc,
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
            return_code=rc,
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
            return_code=rc,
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


class EbpfWrapMonitor:
    """Manages persistent streaming eBPF collection for a single wrap session (Design A)."""

    def __init__(
        self,
        session_id: str,
        server_id: str,
        on_event_fn: Callable[[BehavioralEvent], None],
        on_degraded_fn: Optional[Callable[[str, str], None]] = None,
        on_recovered_fn: Optional[Callable[[int], None]] = None,
        max_recoveries: int = 0,
    ):
        self.session_id = session_id
        self.server_id = server_id
        self.on_event_fn = on_event_fn
        self.on_degraded_fn = on_degraded_fn
        self.on_recovered_fn = on_recovered_fn
        # Automatic recovery is disabled in the approved experimental scope
        self.max_recoveries = 0

        self.state: str = STATE_INITIALIZING
        self.historical_coverage_degraded: bool = False
        self.recovered_scope_uncertain: bool = False
        self.observation_gaps: list[dict[str, Any]] = []
        self.loss_status: str = "unknown"
        self.recovery_attempts: int = 0
        self._mono_to_wall_offset: float = time.time() - time.monotonic()

        # Authoritative disjoint counters
        self.events_received: int = 0
        self.events_delivered: int = 0
        self.ringbuf_drops: int = 0
        self.map_insert_fails: int = 0
        self.inflight_drops: int = 0
        self.invalid_records: int = 0
        self.write_errors: int = 0
        self.unknown_records: int = 0
        self.py_events_accepted: int = 0
        self.py_json_parse_errors: int = 0
        self.py_unknown_records: int = 0
        self.transport_gap_events: int = 0
        self.known_min_loss: int = 0
        self.total_loss_known: bool = False
        self.stats_ok: bool = False
        self.drain_ok: bool = False
        self.collector_rc: Optional[int] = None
        self.shutdown_reconciled: bool = False
        self._generation_id: int = 0
        self._gen_behavioral_lines: int = 0
        self._gen_control_lines: int = 0
        self._gen_enrolled_valid: int = 0
        self._gen_enrolled_invalid: int = 0
        self._gen_control_invalid: bool = False
        self.control_events_delivered: int = 0
        self._startup_phase: str = "INIT"
        self._startup_error: Optional[str] = None
        self._gen_closure_msg: Optional[dict[str, Any]] = None
        self._gen_closure_seen: bool = False
        self._gen_closure_invalid: bool = False
        self._stdout_eof: bool = False
        self._stderr_eof: bool = False
        self._release_sent = False
        self._barrier_proc = None
        self._barrier_pidfd: Optional[int] = None
        self._collector_pidfd: Optional[int] = None
        self._spawn_task: Optional[asyncio.Task] = None
        self._stop_task: Optional[asyncio.Task] = None
        self.cleanup_complete = True
        self._shutdown_cancelled = False
        self.control_reconciled = False
        self.producer_quiesced = False
        self.collector_error: Optional[str] = None
        self._target_start_ns: Optional[int] = None
        self.native_artifacts: dict[str, Any] = {}

        self._sync_dir: Optional[str] = None
        self._pid_fifo: Optional[str] = None
        self._go_fifo: Optional[str] = None
        self._ack_fifo: Optional[str] = None
        self._pid_rd_fd: Optional[int] = None
        self._go_rd_fd: Optional[int] = None

        self._target_pid: Optional[int] = None
        self._enrolled_event: Optional[asyncio.Event] = None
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
                "are not built or installed."
            )
        self._collector_bin = col_bin
        self._bpf_obj = bpf_obj

    def prepare_barrier_command(self, server_cmd: list[str]) -> list[str]:
        """Prepare two-stage native pre-exec barrier command and private FIFOs."""
        self.validate_prerequisites()
        assert self._collector_bin is not None
        barrier_bin = os.path.join(os.path.dirname(self._collector_bin), "mcp-behave-ebpf-barrier")
        if not (os.path.isfile(barrier_bin) and os.access(barrier_bin, os.X_OK)):
            self.state = STATE_FAILED
            raise RuntimeError(
                "Requested tracer 'ebpf' is unavailable: native pre-exec barrier "
                "'mcp-behave-ebpf-barrier' is missing or not executable."
            )

        if os.geteuid() != 0 and (
            os.path.dirname(self._collector_bin) not in (
                "/usr/local/libexec/mcp-behave", "/usr/libexec/mcp-behave",
            )
            or self._bpf_obj != "/etc/mcp-behave/ebpf/mcp_behave.bpf.o"
            or not all(_protected_artifact(p) for p in (self._collector_bin, barrier_bin, self._bpf_obj))
            or stat.S_IMODE(os.stat(self._collector_bin).st_mode) != 0o750
        ):
            self.state = STATE_FAILED
            raise RuntimeError("eBPF requires the protected administrator-managed collector, barrier and BPF object")

        for name, path in (("collector", self._collector_bin), ("barrier", barrier_bin), ("bpf_obj", self._bpf_obj)):
            assert path is not None
            with open(path, "rb") as artifact:
                digest = hashlib.sha256()
                for chunk in iter(lambda: artifact.read(65536), b""):
                    digest.update(chunk)
            self.native_artifacts[name] = {"path": path, "sha256": digest.hexdigest()}

        self._sync_dir = tempfile.mkdtemp(prefix="mcpb_ebpf_wrap_")
        os.chmod(self._sync_dir, 0o700)
        self._pid_fifo = os.path.join(self._sync_dir, "pid.fifo")
        self._go_fifo = os.path.join(self._sync_dir, "go.fifo")
        self._ack_fifo = os.path.join(self._sync_dir, "ack.fifo")
        os.mkfifo(self._pid_fifo, 0o600)
        os.mkfifo(self._go_fifo, 0o600)
        os.mkfifo(self._ack_fifo, 0o600)
        self._pid_rd_fd = os.open(self._pid_fifo, os.O_RDONLY | os.O_NONBLOCK)
        self._go_rd_fd = os.open(self._go_fifo, os.O_RDONLY | os.O_NONBLOCK)

        return [barrier_bin, self._pid_fifo, self._go_fifo, self._ack_fifo, "--", *server_cmd]

    @staticmethod
    def _close_process_transport(proc) -> None:
        transport = getattr(proc, "_transport", None)
        if transport is not None:
            transport.close()

    async def _reap_proc(self, proc, grace: float = 2.0) -> Optional[int]:
        if proc.returncode is None:
            try:
                proc.send_signal(signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                await asyncio.wait_for(proc.wait(), timeout=grace)
            except asyncio.TimeoutError:
                # asyncio wait() may remain pending after waitpid has reaped
                # the child, if an inherited writer is still holding a pipe.
                # Leave stream ownership to the readers' separate deadline.
                if proc is self._proc:
                    self._gen_closure_invalid = True
                if proc.returncode is not None:
                    return proc.returncode
                try:
                    proc.kill()
                except ProcessLookupError:
                    pass
                try:
                    await asyncio.wait_for(proc.wait(), timeout=2.0)
                except asyncio.TimeoutError:
                    if proc.returncode is None:
                        self.cleanup_complete = False
        return proc.returncode

    async def _create_collector(self, cmd: list[str]):
        self._proc = await asyncio.create_subprocess_exec(
            *cmd, stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE, limit=1024 * 1024,
        )
        return self._proc

    async def _spawn_collector(self, pids: list[int], enroll_nonce_path: Optional[str] = None) -> None:
        assert self._collector_bin and self._bpf_obj
        self._generation_id += 1
        nonce = enroll_nonce_path or f"/mcpb_enroll_{secrets.token_hex(16)}"
        cmd = [self._collector_bin]
        if os.geteuid() == 0:
            cmd.extend(["--bpf-obj", self._bpf_obj])
        cmd.extend(["--pid", str(pids[0]), "--out", "-", "--generation-id",
                    str(self._generation_id), "--session-id", self.session_id])
        self._enrolled_event = asyncio.Event()
        self._spawn_task = asyncio.create_task(self._create_collector(cmd))
        try:
            proc = await asyncio.wait_for(asyncio.shield(self._spawn_task), timeout=5.0)
            if hasattr(os, "pidfd_open"):
                try:
                    self._collector_pidfd = os.pidfd_open(proc.pid)
                except ProcessLookupError:
                    pass  # Still read the child's startup diagnostic from its pipe.
            assert proc.stdin is not None and proc.stderr is not None
            self._startup_phase = "SEND_NONCE_TO_COLLECTOR"
            proc.stdin.write((nonce + "\n").encode("ascii"))
            await asyncio.wait_for(proc.stdin.drain(), timeout=2.0)
            proc.stdin.close()
            self._startup_phase = "WAIT_COLLECTOR_READY"
            deadline = asyncio.get_running_loop().time() + 5.0
            diagnostics = []
            while asyncio.get_running_loop().time() < deadline:
                if self._stopping or not self._is_barrier_alive():
                    raise RuntimeError("eBPF barrier exited while collector was starting")
                try:
                    raw = await asyncio.wait_for(proc.stderr.readline(), timeout=.1)
                except asyncio.TimeoutError:
                    continue
                if not raw:
                    break
                line = raw.decode("utf-8", errors="replace").strip()
                if line.startswith("{"):
                    msg = json.loads(line)
                    if (isinstance(msg, dict) and msg.get("ready") is True
                            and type(msg.get("pid")) is int and msg["pid"] == pids[0]
                            and type(msg.get("programs")) is int and msg["programs"] == 7):
                        self._reader_task = asyncio.create_task(self._consume_stdout(proc))
                        self._stderr_task = asyncio.create_task(self._consume_stderr(proc, self._generation_id))
                        return
                    raise RuntimeError("Invalid eBPF collector readiness record")
                diagnostics.append(line)
            raise RuntimeError(f"eBPF collector failed readiness: {' | '.join(diagnostics[-8:])}")
        except BaseException:
            self.state = STATE_FAILED
            await self.stop()
            raise

    @staticmethod
    def _pidfd_alive(fd: Optional[int]) -> bool:
        if fd is None:
            return True
        poller = select.poll()
        poller.register(fd, select.POLLIN)
        return not poller.poll(0)

    def _is_barrier_alive(self) -> bool:
        return (self._barrier_proc is None or
                (self._barrier_proc.returncode is None and self._pidfd_alive(self._barrier_pidfd)))

    def _is_collector_alive(self) -> bool:
        return (self._proc is not None and self._proc.returncode is None
                and self._pidfd_alive(self._collector_pidfd)
                and not (self._stdout_eof or self._stderr_eof))

    def _validate_enrolled_control(self, rec: dict[str, Any]) -> bool:
        expected = {
            "schema_version": 1, "pid": self._target_pid, "tid": self._target_pid,
            "uid": os.getuid(), "generation_id": self._generation_id,
            "timestamp_ns": rec.get("target_start_ns"),
        }
        return (
            rec.get("event") == "enrolled" and rec.get("enrolled") is True
            and rec.get("session_id") == self.session_id
            and rec.get("phase") == "registered"
            and positive_int(rec.get("target_start_ns"))
            and all(type(rec.get(key)) is int and rec[key] == val for key, val in expected.items())
        )

    async def _read_barrier_line(self, timeout: float, *, reading_receipt: bool = False) -> bytes:
        assert self._pid_rd_fd is not None
        deadline = asyncio.get_running_loop().time() + timeout
        data = bytearray()
        while asyncio.get_running_loop().time() < deadline:
            try:
                data.extend(os.read(self._pid_rd_fd, 64 - len(data)))
            except BlockingIOError:
                pass
            if data.endswith(b"\n") and data.count(b"\n") == 1:
                return bytes(data[:-1])
            if len(data) >= 64 or (not reading_receipt and not self._is_barrier_alive()):
                raise RuntimeError("eBPF barrier exited or sent an invalid handshake frame")
            if reading_receipt and not self._is_barrier_alive():
                raise RuntimeError("eBPF barrier exited without confirming release")
            await asyncio.sleep(.01)
        raise RuntimeError("eBPF barrier handshake deadline expired")

    @staticmethod
    def _write_fifo(path: str, data: bytes) -> None:
        fd = os.open(path, os.O_WRONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        try:
            if os.write(fd, data) != len(data):
                raise RuntimeError("Incomplete eBPF barrier handshake write")
        finally:
            os.close(fd)

    async def start_and_release(self, timeout: float = 5.0, *, barrier_proc) -> int:
        """Authorize release only after kernel registration and confirm the barrier read it."""
        self._barrier_proc = barrier_proc
        try:
            if self._pid_rd_fd is None or self._go_fifo is None or self._ack_fifo is None:
                raise RuntimeError("eBPF barrier was not prepared")
            if hasattr(os, "pidfd_open"):
                self._barrier_pidfd = os.pidfd_open(barrier_proc.pid)
            self._startup_phase = "WAIT_BARRIER_PID"
            pid = barrier_proc.pid
            if await self._read_barrier_line(timeout) != str(pid).encode() or not self._is_barrier_alive():
                raise RuntimeError("eBPF barrier PID does not match the live spawned process")
            self._target_pid = pid

            nonce = f"/mcpb_enroll_{secrets.token_hex(16)}"
            await self._spawn_collector([pid], enroll_nonce_path=nonce)
            if not self._is_collector_alive() or not self._is_barrier_alive():
                raise RuntimeError("eBPF collector or barrier exited before enrollment")
            self._startup_phase = "WAIT_ENROLLED"
            self._write_fifo(self._go_fifo, (nonce + "\n").encode())
            assert self._enrolled_event is not None
            deadline = asyncio.get_running_loop().time() + timeout
            while not self._enrolled_event.is_set():
                if not self._is_collector_alive() or not self._is_barrier_alive() or self._stopping:
                    raise RuntimeError("eBPF collector or barrier exited during enrollment")
                if asyncio.get_running_loop().time() >= deadline:
                    raise RuntimeError("eBPF enrollment deadline expired")
                await asyncio.sleep(.01)

            if (self._startup_error or self._gen_control_invalid or self._gen_enrolled_valid != 1
                    or not self._is_collector_alive() or not self._is_barrier_alive() or self._stopping):
                raise RuntimeError(self._startup_error or "eBPF enrollment invalid before release")

            # This synchronous write is the authorization boundary. Exits already
            # observed above abort startup; a concurrent exit after the final
            # liveness check is a runtime gap once authorization was sent.
            self._startup_phase = "RELEASE_PENDING"
            self._write_fifo(self._ack_fifo, b"1\n")
            self._release_sent = True
            if await self._read_barrier_line(timeout, reading_receipt=True) != f"released {pid}".encode():
                raise RuntimeError("Invalid eBPF barrier release receipt")
            self._startup_phase = "RELEASE_CONFIRMED"
            if not self._is_collector_alive():
                await self._handle_runtime_crash(self._proc)
            self.state = STATE_DEGRADED if self.historical_coverage_degraded else STATE_ACTIVE
            self._cleanup_sync_files()
            # Wrap owns the server process group after the barrier confirms exec authorization.
            self._barrier_proc = None
            return pid
        except BaseException:
            self.state = STATE_FAILED
            self._startup_phase = "FAILED"
            await self.stop()
            raise

    async def _consume_stdout(self, proc: asyncio.subprocess.Process) -> None:
        assert proc.stdout is not None
        try:
            while True:
                raw_line = await proc.stdout.readline()
                if not raw_line:
                    self._stdout_eof = True
                    break
                line = raw_line.decode("utf-8", errors="replace").strip()
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    self._gen_behavioral_lines += 1
                    self.py_json_parse_errors += 1
                    continue
                if not isinstance(rec, dict):
                    self._gen_behavioral_lines += 1
                    self.py_json_parse_errors += 1
                    continue

                if rec.get("event") == "enrolled":
                    self._gen_control_lines += 1
                    if (self._validate_enrolled_control(rec) and self._gen_enrolled_valid == 0
                            and self._startup_phase == "WAIT_ENROLLED"):
                        self._gen_enrolled_valid += 1
                        self._target_start_ns = rec["target_start_ns"]
                    else:
                        self._gen_enrolled_invalid += 1
                        self._gen_control_invalid = True
                        if self._startup_error is None:
                            self._startup_error = "invalid_or_duplicate_enrollment_control"
                    if self._enrolled_event is not None:
                        self._enrolled_event.set()
                    continue

                self._gen_behavioral_lines += 1
                if (type(rec.get("schema_version")) is not int or rec["schema_version"] != 1
                        or not all(positive_int(rec.get(key)) for key in ("pid", "tid", "timestamp_ns"))
                        or type(rec.get("return_code")) is not int
                        or (rec.get("event") == "file_open" and not self._is_valid_nonneg_int(rec.get("flags")))):
                    self.py_json_parse_errors += 1
                    continue
                evt = parse_ebpf_json_record(
                    rec,
                    session_id=self.session_id,
                    server_id=self.server_id,
                    mono_to_wall_offset=self._mono_to_wall_offset,
                )
                if evt is not None:
                    self.py_events_accepted += 1
                    self.on_event_fn(evt)
                else:
                    self.py_unknown_records += 1
        except asyncio.CancelledError:
            raise
        except Exception:
            self.py_json_parse_errors += 1

        await self._stream_ended(proc)

    async def _stream_ended(self, proc) -> None:
        if self._stopping:
            return
        if self._release_sent or self.state == STATE_ACTIVE:
            await self._handle_runtime_crash(proc)
        else:
            if self._startup_error is None:
                self._startup_error = "collector_exited_during_startup"
            if self._enrolled_event is not None:
                self._enrolled_event.set()

    @staticmethod
    def _is_valid_nonneg_int(val: Any) -> bool:
        return type(val) is int and val >= 0

    async def _consume_stderr(self, proc: asyncio.subprocess.Process, expected_gen_id: int = 1) -> None:
        assert proc.stderr is not None
        try:
            while True:
                raw_line = await proc.stderr.readline()
                if not raw_line:
                    self._stderr_eof = True
                    break
                line = raw_line.decode("utf-8", errors="replace").strip()
                if not line:
                    continue
                if line.startswith("{"):
                    try:
                        msg = json.loads(line)
                    except json.JSONDecodeError:
                        self._gen_closure_invalid = True
                        continue
                    if not isinstance(msg, dict):
                        self._gen_closure_invalid = True
                        continue
                    if msg.get("record_type") == "collector_closure":
                        if self._gen_closure_seen:
                            self._gen_closure_invalid = True
                            continue
                        self._gen_closure_seen = True
                        req_ints = (
                            "native_events_received",
                            "native_events_delivered",
                            "native_control_events_delivered",
                            "native_ringbuf_drops",
                            "native_map_insert_fails",
                            "native_inflight_drops",
                            "native_invalid_records",
                            "native_write_errors",
                        )
                        if (
                            type(msg.get("schema_version")) is int
                            and msg.get("schema_version") == 1
                            and msg.get("session_id") == self.session_id
                            and type(msg.get("generation_id")) is int
                            and msg.get("generation_id") == expected_gen_id
                            and msg.get("phase") == "closed"
                            and positive_int(msg.get("target_pid"))
                            and self._is_valid_nonneg_int(msg.get("target_start_ns"))
                            and all(type(msg.get(k)) is bool for k in (
                                "enrolled", "producer_quiesced", "drain_ok", "stats_ok",
                            ))
                            and "collector_error" in msg
                            and (msg["collector_error"] is None or isinstance(msg["collector_error"], str))
                            and all(self._is_valid_nonneg_int(msg.get(k)) for k in req_ints)
                        ):
                            self._gen_closure_msg = msg
                        else:
                            self._gen_closure_invalid = True
        except asyncio.CancelledError:
            raise
        except Exception:
            self._gen_closure_invalid = True
        await self._stream_ended(proc)

    def _reconcile_generation_shutdown(self) -> None:
        """Authoritative two-layer closure reconciliation after stdout EOF + stderr EOF + exit."""
        msg = self._gen_closure_msg
        if msg is None:
            self.known_min_loss = self.py_json_parse_errors + self.py_unknown_records
            return

        self.stats_ok = msg["stats_ok"]
        self.drain_ok = msg["drain_ok"]
        self.producer_quiesced = msg["producer_quiesced"]
        self.collector_error = msg["collector_error"]
        self.events_received = msg["native_events_received"]
        self.events_delivered = msg["native_events_delivered"]
        self.control_events_delivered = msg["native_control_events_delivered"]
        self.ringbuf_drops = msg["native_ringbuf_drops"]
        self.map_insert_fails = msg["native_map_insert_fails"]
        self.inflight_drops = msg["native_inflight_drops"]
        self.invalid_records = msg["native_invalid_records"]
        self.write_errors = msg["native_write_errors"]

        control_conserved = (
            not self._gen_control_invalid
            and self._gen_enrolled_valid == 1
            and self._gen_enrolled_invalid == 0
            and self._gen_control_lines == 1
            and self.control_events_delivered == 1
        )
        native_conserved = (self.events_received == self.events_delivered + self.write_errors)
        self.transport_gap_events = max(0, self.events_delivered - self._gen_behavioral_lines)
        py_matched = (
            self.events_delivered == self._gen_behavioral_lines
            and self._gen_behavioral_lines == (self.py_events_accepted + self.py_json_parse_errors + self.py_unknown_records)
        )

        self.control_reconciled = bool(
            control_conserved and msg["enrolled"]
            and msg["target_pid"] == self._target_pid
            and msg["target_start_ns"] == self._target_start_ns
            and self._startup_phase == "RELEASE_CONFIRMED"
        )
        self.shutdown_reconciled = bool(
            self.control_reconciled and native_conserved and py_matched
            and self._stdout_eof and self._stderr_eof and not self._gen_closure_invalid
            and self.producer_quiesced and self.stats_ok and self.drain_ok
            and self.collector_error is None and type(self.collector_rc) is int
            and self.collector_rc == 0 and self.cleanup_complete and not self._shutdown_cancelled
        )
        # Reserve failures count dropped ring records. The remaining terms are
        # disjoint stages of behavioral delivery. Map failures, incomplete
        # syscall correlation, and malformed native records have unknown coverage.
        self.known_min_loss = (
            (self.ringbuf_drops if self.control_reconciled and self.stats_ok else 0)
            + self.write_errors + self.py_json_parse_errors + self.py_unknown_records
            + self.transport_gap_events
        )
        if self.map_insert_fails or self.inflight_drops or self.invalid_records:
            self.historical_coverage_degraded = True
        self.total_loss_known = self.shutdown_reconciled and not self.historical_coverage_degraded
        if not self.total_loss_known:
            self.loss_status = "unknown"
        elif self.known_min_loss > 0:
            self.loss_status = "known_nonzero"
        else:
            self.loss_status = "known_zero"

    async def _handle_runtime_crash(self, proc: Optional[asyncio.subprocess.Process]) -> None:
        """Record permanent monitoring degradation without re-attachment."""
        if self._stopping or self.historical_coverage_degraded:
            return
        self.collector_rc = proc.returncode if proc is not None else None
        self.state = STATE_DEGRADED
        self.historical_coverage_degraded = True
        self.loss_status = "unknown"
        reason = f"collector_exited_unexpectedly_rc_{self.collector_rc}"
        self.observation_gaps.append({"start_ts": time.time(), "end_ts": None, "reason": reason})
        if self.on_degraded_fn:
            try:
                self.on_degraded_fn(reason, self.loss_status)
            except Exception:
                pass

    async def stop(self) -> dict[str, Any]:
        """Wait for one bounded shutdown operation, even under repeated cancellation."""
        self._stopping = True
        if self._stop_task is None:
            self._stop_task = asyncio.create_task(self._stop_owned())
        cancelled = False
        while not self._stop_task.done():
            try:
                await asyncio.shield(self._stop_task)
            except asyncio.CancelledError:
                cancelled = True
                self._shutdown_cancelled = True
        self._stop_task.result()
        if cancelled:
            self._reconcile_generation_shutdown()
            raise asyncio.CancelledError
        return self.get_health()

    async def _stop_owned(self) -> dict[str, Any]:
        try:
            if self.state != STATE_FAILED:
                self.state = STATE_STOPPING
            if self._spawn_task is not None and not self._spawn_task.done():
                done, _ = await asyncio.wait([self._spawn_task], timeout=2.0)
                if not done:
                    self.cleanup_complete = False
                    self._spawn_task.cancel()
            if self._barrier_proc is not None:
                rc = await self._reap_proc(self._barrier_proc)
                self._close_process_transport(self._barrier_proc)
                if rc is not None:
                    self._barrier_proc = None
            if self._proc is not None:
                self.collector_rc = await self._reap_proc(self._proc, grace=5.0)

            readers = [task for task in (self._reader_task, self._stderr_task) if task is not None]
            if readers:
                done, pending = await asyncio.wait(readers, timeout=2.0)
                for task in done:
                    if task.cancelled() or task.exception() is not None:
                        self._gen_closure_invalid = True
                if pending:
                    self._gen_closure_invalid = True
                    for task in pending:
                        task.cancel()
                    _, still_pending = await asyncio.wait(pending, timeout=.5)
                    self.cleanup_complete &= not still_pending
            if self._proc is not None:
                self._close_process_transport(self._proc)
                if self.collector_rc is not None:
                    self._proc = None
            if self._spawn_task is not None and self._spawn_task.done() and not self._spawn_task.cancelled():
                self._spawn_task.exception()
            self._reader_task = None
            self._stderr_task = None
        finally:
            self._cleanup_sync_files()
        if self.state != STATE_FAILED:
            self.state = STATE_STOPPED
        self._reconcile_generation_shutdown()
        return self.get_health()

    def _cleanup_sync_files(self) -> None:
        for fd_attr in ("_pid_rd_fd", "_go_rd_fd", "_barrier_pidfd", "_collector_pidfd"):
            fd = getattr(self, fd_attr, None)
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    self.cleanup_complete = False
                setattr(self, fd_attr, None)
        if self._sync_dir:
            try:
                shutil.rmtree(self._sync_dir)
            except FileNotFoundError:
                pass
            except OSError:
                self.cleanup_complete = False
                return
            self._sync_dir = None

    def get_health(self) -> dict[str, Any]:
        return {
            "record_type": "reconciled_collector_closure",
            "schema_version": 1,
            "phase": "closed" if self._stopping else "running",
            "backend": "ebpf",
            "target_pid": self._target_pid,
            "target_start_ns": self._target_start_ns,
            "release_confirmed": self._startup_phase == "RELEASE_CONFIRMED",
            "cleanup_complete": self.cleanup_complete,
            "control_reconciled": self.control_reconciled,
            "native_control_events_delivered": self.control_events_delivered,
            "py_control_events_accepted": self._gen_enrolled_valid,
            "producer_quiesced": self.producer_quiesced,
            "collector_error": self.collector_error,
            "native_artifacts": self.native_artifacts,
            "session_id": self.session_id,
            "generation_id": self._generation_id,
            "state": self.state,
            "historical_coverage_degraded": self.historical_coverage_degraded,
            "recovered_scope_uncertain": self.recovered_scope_uncertain,
            "observation_gaps": list(self.observation_gaps),
            "verdict": self.loss_status,
            "loss_status": self.loss_status,
            "known_min_loss": self.known_min_loss,
            "total_loss_known": self.total_loss_known,
            "shutdown_reconciled": self.shutdown_reconciled,
            "stdout_eof": self._stdout_eof,
            "stderr_eof": self._stderr_eof,
            "stats_ok": self.stats_ok,
            "drain_ok": self.drain_ok,
            "collector_rc": self.collector_rc,
            "recovery_attempts": self.recovery_attempts,
            "events_received": self.events_received,
            "events_delivered": self.events_delivered,
            "py_events_accepted": self.py_events_accepted,
            "py_json_parse_errors": self.py_json_parse_errors,
            "py_unknown_records": self.py_unknown_records,
            "transport_gap_events": self.transport_gap_events,
            "ringbuf_drops": self.ringbuf_drops,
            "map_insert_fails": self.map_insert_fails,
            "inflight_drops": self.inflight_drops,
            "invalid_records": self.invalid_records,
            "write_errors": self.write_errors,
        }
