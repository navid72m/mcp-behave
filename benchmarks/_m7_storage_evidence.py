"""Incremental and final session checks for the mixed eBPF qualification."""
from __future__ import annotations

import asyncio
from asyncio import CancelledError, current_task, sleep
from collections import Counter
from collections.abc import Mapping, Sequence
from concurrent.futures import Future
from contextlib import contextmanager, closing
from dataclasses import dataclass, field
import hashlib
import json
import math
import os
from pathlib import Path
from queue import SimpleQueue
import re
import sqlite3
import stat
import threading
from threading import Lock
import time
from types import MappingProxyType

from mcp_behave.qualification_storage import (
    COMPLETION_NAME, DB_MAX_BYTES, EVIDENCE_BUDGET, complete_storage, producers_complete, source_hashes,
)
from mcp_behave.telemetry import DEFAULT_MAX_JSONL_BACKUPS, hash_content

POLL_INTERVAL = 0.20
BUSY_TIMEOUT = 0.05
POLL_DEADLINE = 0.40
# Qualification observation budget measured from the first affected submission.
UNAVAILABLE_LIMIT = 2.0
BATCH_SIZE = 1024
MAX_LINE = 1024 * 1024
METADATA_LIMIT = 128 * 1024
DB_EVIDENCE_BUDGET = DB_MAX_BYTES + 32 * 1024 * 1024
IDENTITY_FIELDS = ("generation_id", "target_pid", "target_start_ns")
WORKLOAD_KINDS = {"protocol_request", "protocol_response", "file_open", "file_write", "network_connect", "process_exec"}
NATIVE_WORKLOAD_KINDS = WORKLOAD_KINDS - {"protocol_request", "protocol_response"}


class EvidenceError(RuntimeError):
    pass


def require(condition, reason):
    if not condition:
        raise EvidenceError(reason)


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON key in evidence")
        result[key] = value
    return result


def _invalid_constant(value):
    raise EvidenceError(f"non-finite JSON evidence value: {value}")


def decode(line):
    try:
        require(line.endswith(b"\n"), "truncated evidence record")
        value = json.loads(line.decode("utf-8"), object_pairs_hook=_unique_pairs, parse_constant=_invalid_constant)
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise EvidenceError(f"malformed JSON evidence: {exc}") from exc
    require(type(value) is dict, "evidence record must be a JSON object")
    return value


def file_identity(info):
    return info.st_dev, info.st_ino


def file_revision(info):
    return *file_identity(info), info.st_size, info.st_mtime_ns, info.st_ctime_ns


@contextmanager
def stable_file(path: Path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                and stat.S_IMODE(info.st_mode) == 0o600, f"unprotected evidence file: {path.name}")
        yield stream
        require(file_revision(os.fstat(fd)) == file_revision(info) == file_revision(path.lstat()),
                f"evidence file was replaced or changed: {path.name}")


def _read_only(path: Path, *, immutable=False):
    uri = path.absolute().as_uri() + "?mode=ro"
    return sqlite3.connect(uri + ("&immutable=1" if immutable else ""), uri=True, timeout=BUSY_TIMEOUT)


class RpcLedger:
    """Fixed-width in-memory ledger for the known mixed qualification workload."""
    METHODS = ("initialize", "tools/list", "tools/call")
    TOOLS = (None, "file_rw", "net_local", "delayed_worker", "subproc_true")
    STRIDE = 68
    MAX_ID = 2_000_000

    def __init__(self):
        self.data = bytearray()
        self.calls = self.checked = self.last_id = 0

    @staticmethod
    def digest(value):
        digest = hash_content(value)["sha256"]
        require(type(digest) is str and len(digest) == 64, "missing RPC content digest")
        return bytes.fromhex(digest)

    def capture(self, rid, request, response):
        # The four concurrent requests can complete in a different order.
        require(type(rid) is int and 0 < rid <= self.MAX_ID, "RPC ledger ID exceeded its budget")
        pos = rid * self.STRIDE
        if pos + self.STRIDE > len(self.data):
            self.data.extend(bytes(pos + self.STRIDE - len(self.data)))
        require(self.data[pos] == 0, "duplicate client RPC ID")
        method = self.METHODS.index(request["method"])
        tool = self.TOOLS.index(request.get("params", {}).get("name"))
        is_error = "error" in response
        self.data[pos:pos + self.STRIDE] = (
            bytes((1, method, tool, int(is_error))) + self.digest(request.get("params"))
            + self.digest(response.get("error" if is_error else "result"))
        )
        self.calls += 1

    def check(self, kind, rid, payload):
        require(type(rid) is int and 0 < rid <= self.MAX_ID and type(payload) is dict,
                "invalid persisted RPC identity")
        pos = rid * self.STRIDE
        require(pos + self.STRIDE <= len(self.data) and self.data[pos] != 0,
                "unexpected persisted RPC ID")
        status, method, tool, error = self.data[pos:pos + 4]
        require((payload.get("method"), payload.get("tool_name")) == (self.METHODS[method], self.TOOLS[tool]),
                "persisted protocol RPC identity mismatch")
        if kind == "protocol_request":
            require(status == 1, "duplicate persisted RPC request")
            digest_key, start = "params_hash", pos + 4
        else:
            require(status == 2, "duplicate or out-of-order persisted RPC response")
            require(payload.get("is_error") is bool(error), "persisted RPC response status differs from client")
            digest_key, start = "content_hash", pos + 36
        value = payload.get(digest_key)
        require(type(value) is dict and value.get("sha256") == self.data[start:start + 32].hex(),
                "persisted RPC content digest differs from client")
        self.data[pos] += 1
        self.checked += 1


@dataclass(frozen=True)
class LiveBatch:
    start: int
    high: int
    records: list[dict]
    queries: int = 0
    _order: tuple = field(init=False, repr=False)

    def __post_init__(self):
        object.__setattr__(self, "_order", tuple(self.records) if type(self.records) is list else ())


@dataclass(frozen=True)
class _UnavailableRead:
    queries: int
    busy: bool


class _ReadOnlyValue:
    """Read-only evidence for trusted inspectors in the same interpreter.

    Slots prevent ordinary accessor overrides and writable instance aliases.
    This contract provides no process isolation from arbitrary Python code.
    """
    __slots__ = ("_data", "_mutation_attempt")

    def __new__(cls, data, mutation_attempt):
        view = super().__new__(cls)
        object.__setattr__(view, "_data", data)
        object.__setattr__(view, "_mutation_attempt", mutation_attempt)
        return view

    def __getitem__(self, key):
        return self._data[key]

    def __len__(self):
        return len(self._data)

    def __iter__(self):
        return iter(self._data)

    def __repr__(self):
        return repr(self._data)

    def _write(self, *args, **kwargs):
        # A queued write may raise outside the polling task. Latch the attempt
        # so acknowledgment still fails after that callback has run.
        self._mutation_attempt.set()
        raise EvidenceError("invalid or noncontiguous live SQLite batch mutation: inspection is read-only")

    __setattr__ = __delattr__ = _write
    __setitem__ = __delitem__ = clear = pop = _write


class _ReadOnlyObject(_ReadOnlyValue, Mapping):
    __slots__ = ()
    __ior__ = popitem = setdefault = update = _ReadOnlyValue._write


class _ReadOnlyArray(_ReadOnlyValue, Sequence):
    __slots__ = ()
    __iadd__ = __imul__ = append = extend = insert = remove = reverse = sort = _ReadOnlyValue._write


def copy_live_value(value):
    """Materialize an independent JSON value for returned rows or diagnostics."""
    if isinstance(value, _ReadOnlyObject):
        return {key: copy_live_value(item) for key, item in value.items()}
    if isinstance(value, _ReadOnlyArray):
        return [copy_live_value(item) for item in value]
    return value


def _freeze_live_value(value, mutation_attempt):
    if type(value) is dict:
        require(all(type(key) is str for key in value), "invalid live SQLite object key")
        data = MappingProxyType({key: _freeze_live_value(item, mutation_attempt) for key, item in value.items()})
        return _ReadOnlyObject(data, mutation_attempt)
    if type(value) is list:
        return _ReadOnlyArray(tuple(_freeze_live_value(item, mutation_attempt) for item in value), mutation_attempt)
    require(value is None or type(value) in (str, bool, int) or type(value) is float and math.isfinite(value),
            "invalid live SQLite evidence value")
    return value


def _matches_live_value(raw, frozen):
    if isinstance(frozen, _ReadOnlyObject):
        return type(raw) is dict and len(raw) == len(frozen) and all(
            type(key) is str and key == saved_key and _matches_live_value(item, saved_item)
            for (key, item), (saved_key, saved_item) in zip(raw.items(), frozen._data.items())
        )
    if isinstance(frozen, _ReadOnlyArray):
        return type(raw) is list and len(raw) == len(frozen) and all(
            _matches_live_value(item, saved_item) for item, saved_item in zip(raw, frozen._data)
        )
    if type(frozen) is float:
        return type(raw) is float and raw.hex() == frozen.hex()
    return type(raw) is type(frozen) and raw == frozen


class _LiveInspection:
    def __init__(self, records):
        self._mutation_attempt = threading.Event()
        self.records = _freeze_live_value(records, self._mutation_attempt)

    def validate(self, records):
        require(not self._mutation_attempt.is_set() and _matches_live_value(records, self.records),
                "live SQLite evidence changed before acknowledgment")


class LiveEvidence:
    """One bounded read snapshot per poll, with no transaction between polls."""
    def __init__(self, path: Path):
        self.path = path
        self.fd = None
        self.cursor = self.watermark = 0
        self.unavailable_since = None
        self.queries = self.rows = 0
        self.busy_polls = 0
        self._issued = None

    def close(self):
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None

    def _verify_identity(self):
        require(file_identity(self.path.lstat()) == file_identity(os.fstat(self.fd)),
                "live SQLite database was replaced")

    def poll(self):
        batch = self.read_batch()
        if batch is not None:
            return self.accept(batch)
        return None

    def read_batch(self, stopped=None):
        def check_stop():
            require(stopped is None or not stopped.is_set(), "live SQLite poll stopped")

        queries = 0

        def unavailable(reason, busy=False):
            check_stop()
            if stopped is not None:
                return _UnavailableRead(queries, busy)
            self.queries += queries
            self.busy_polls += busy
            return self._unavailable(reason)

        check_stop()
        try:
            if self.fd is None:
                self.fd = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                info = os.fstat(self.fd)
                require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                        and stat.S_IMODE(info.st_mode) == 0o600, "unprotected live SQLite database")
            self._verify_identity()
            with closing(_read_only(self.path)) as conn:
                # The VM checks elapsed time between instructions. It cannot
                # interrupt a blocked file operation.
                deadline = time.monotonic() + BUSY_TIMEOUT
                conn.set_progress_handler(
                    lambda: int(time.monotonic() > deadline or stopped is not None and stopped.is_set()), 1000,
                )
                conn.execute("BEGIN")
                queries += 3
                seq = conn.execute("SELECT seq FROM sqlite_sequence WHERE name='events'").fetchone()
                endpoints = conn.execute(
                    "SELECT (SELECT id FROM events ORDER BY id LIMIT 1), "
                    "(SELECT id FROM events ORDER BY id DESC LIMIT 1)"
                ).fetchone()
                batch = conn.execute(
                    "SELECT id, session_id, kind, payload_json FROM events "
                    "WHERE id > ? ORDER BY id LIMIT ?", (self.cursor, BATCH_SIZE)
                ).fetchall()
                if self.cursor:
                    queries += 1
                    require(conn.execute("SELECT id FROM events WHERE id=?", (self.cursor,)).fetchone() is not None,
                            "live SQLite cursor anchor disappeared")
            self._verify_identity()
        except FileNotFoundError as exc:
            if self.fd is not None:
                raise EvidenceError("live SQLite database disappeared") from exc
            return unavailable("database creation")
        except sqlite3.OperationalError as exc:
            text = str(exc).lower()
            if "locked" in text or "busy" in text or "interrupted" in text:
                return unavailable(str(exc), busy=True)
            if self.cursor == 0 and "no such table" in text:
                return unavailable("schema creation")
            raise EvidenceError(f"live SQLite read failed: {exc}") from exc

        check_stop()
        high = seq[0] if seq else 0
        require(type(high) is int and high >= self.watermark and
                endpoints == ((1, high) if high else (None, None)), "live SQLite allocation or retention gap")
        require(high - self.cursor <= BATCH_SIZE, "live SQLite evidence backlog exceeded one poll")
        require(len(batch) == high - self.cursor, "live SQLite row sequence is incomplete")
        result = []
        for expected_id, (ident, session, kind, payload) in enumerate(batch, self.cursor + 1):
            check_stop()
            require(ident == expected_id, "live SQLite event ID gap")
            result.append({"id": ident, "session_id": session, "kind": kind,
                           "payload": decode(payload.encode() + b"\n")})
        batch = LiveBatch(self.cursor, high, result, queries)
        if stopped is None:
            self._issue(batch)
        return batch

    def _validate_batch(self, batch):
        require(type(batch) is LiveBatch, "invalid live SQLite batch")
        require(type(batch.start) is int and batch.start == self.cursor and type(batch.high) is int
                and self.watermark <= batch.high and 0 <= batch.high - batch.start <= BATCH_SIZE
                and type(batch.queries) is int and 0 <= batch.queries <= 4,
                "invalid live SQLite batch watermarks")
        require(type(batch.records) is list and len(batch.records) == len(batch._order) == batch.high - batch.start,
                "invalid live SQLite record collection")
        for ident, (record, original) in enumerate(zip(batch.records, batch._order), batch.start + 1):
            require(type(record) is dict and record is original and type(record.get("id")) is int
                    and record["id"] == ident and type(record.get("session_id")) is str
                    and "kind" in record and (record["kind"] is None or type(record["kind"]) is str)
                    and type(record.get("payload")) is dict, "invalid or noncontiguous live SQLite batch record")

    def _issue(self, batch):
        self._validate_batch(batch)
        inspection = _LiveInspection(batch.records)
        self._issued = (batch, inspection)
        return inspection.records

    def accept(self, batch, *, before_commit=None, commit_inspection=None):
        require(self._issued is not None and batch is self._issued[0],
                "unissued or already acknowledged live SQLite batch")
        self._validate_batch(batch)
        inspection = self._issued[1]
        inspection.validate(batch.records)
        records = copy_live_value(inspection.records)
        if before_commit is not None:
            before_commit()
        if commit_inspection is not None:
            commit_inspection()
        self._issued = None
        self.cursor = self.watermark = batch.high
        self.rows += len(records)
        self.queries += batch.queries
        if records:
            self.unavailable_since = None
        return records

    def _unavailable(self, reason):
        now = time.monotonic()
        if self.unavailable_since is None:
            self.unavailable_since = now
        require(now - self.unavailable_since < UNAVAILABLE_LIMIT, f"live SQLite evidence unavailable: {reason}")
        return None



class AsyncLiveEvidence:
    """Own one worker and acknowledge a snapshot only after caller inspection."""
    def __init__(self, live: LiveEvidence):
        self.live = live
        self.deadline_misses = self.recoveries = 0
        self.unavailable_since = None
        self.failed = False
        self._pending = None
        self._close_deadline = None
        self._closed = False
        self._commit_lock = Lock()
        self._requests = SimpleQueue()
        self._stop = threading.Event()
        stopped = Future()
        self._stopped = asyncio.wrap_future(stopped)
        self._stopped.add_done_callback(self._observe_result)
        # A blocked OS read cannot be killed from Python. Keep it out of the
        # default executor, whose shutdown would wait on it after our deadline.
        self._thread = threading.Thread(target=self._run, args=(stopped,), daemon=True, name="m7-live-sqlite")
        self._thread.start()

    def _run(self, stopped):
        try:
            while (result := self._requests.get()) is not None:
                try:
                    result.set_result(self.live.read_batch(self._stop))
                except BaseException as exc:
                    result.set_exception(exc)
        finally:
            try:
                self.live.close()
            except BaseException as exc:
                stopped.set_exception(exc)
            else:
                stopped.set_result(None)

    def stop(self):
        with self._commit_lock:
            if not self._stop.is_set():
                self._stop.set()
                self._requests.put(None)

    @property
    def worker_stopped(self):
        return not self._thread.is_alive() and self._stopped.done() and self._stopped.exception() is None

    async def close(self):
        self.stop()
        if self._closed:
            return
        now = asyncio.get_running_loop().time
        if self._close_deadline is None:
            self._close_deadline = now() + POLL_DEADLINE
        deadline = self._close_deadline
        await asyncio.wait({self._stopped}, timeout=max(0, deadline - now()))
        # Publication occurs in the worker, before its thread actually exits.
        while self._stopped.done() and self._thread.is_alive() and now() < deadline:
            await sleep(max(0, min(.001, deadline - now())))
        if not self._stopped.done() or self._thread.is_alive() or now() >= deadline:
            self.failed = True
            raise EvidenceError("live SQLite polling worker did not stop before cleanup deadline")
        self._stopped.result()
        self._closed = True

    @staticmethod
    def _observe_result(result):
        # A timed-out or cancelled waiter may leave a worker exception behind.
        if not result.cancelled():
            result.exception()

    def next_poll_delay(self):
        if self.unavailable_since is None:
            return POLL_INTERVAL
        remaining = self.unavailable_since + UNAVAILABLE_LIMIT - asyncio.get_running_loop().time()
        return max(0, min(POLL_INTERVAL, remaining))

    async def poll(self, inspect):
        require(not self.failed and not self._stop.is_set(), "live SQLite polling is terminal")
        require(self._pending is None, "live SQLite poll already in flight")
        now = asyncio.get_running_loop().time
        started = now()
        origin = started if self.unavailable_since is None else self.unavailable_since
        hard = origin + UNAVAILABLE_LIMIT
        soft = started + POLL_DEADLINE

        def check_available():
            require(now() < hard, "live SQLite evidence unavailable: polling deadline exceeded")

        try:
            check_available()
            with self._commit_lock:
                require(not self._stop.is_set(), "live SQLite polling stopped before submission")
                result = Future()
                self._pending = asyncio.wrap_future(result)
                self._pending.add_done_callback(self._observe_result)
                self._requests.put(result)
            await asyncio.wait({self._pending}, timeout=max(0, min(soft, hard) - now()))
            if not self._pending.done() or now() >= soft:
                if now() >= soft or soft < hard and not self._pending.done():
                    self.deadline_misses += 1
                self.unavailable_since = origin
                check_available()
                await asyncio.wait({self._pending}, timeout=max(0, hard - now()))
            check_available()
            require(self._pending.done(), "live SQLite evidence unavailable: polling deadline exceeded")
            pending = self._pending
            batch = pending.result()
            require(not self._stop.is_set(), "live SQLite polling stopped before inspection")

            def check_commit():
                task = current_task()
                if task is not None and getattr(task, "cancelling", lambda: 0)():
                    raise CancelledError
                require(not self.failed and not self._stop.is_set() and self._pending is pending,
                        "live SQLite polling stopped before inspection acknowledgment")
                check_available()

            if batch is None or type(batch) is _UnavailableRead:
                with self._commit_lock:
                    check_commit()
                    self.unavailable_since = origin
                    if batch is not None:
                        self.live.queries += batch.queries
                        self.live.busy_polls += batch.busy
                return None
            records = self.live._issue(batch)
            commit_inspection = inspect(records)
            require(commit_inspection is None or callable(commit_inspection), "invalid staged live SQLite inspection")
            # Deliver queued cancellation before competing with stop at the commit lock.
            await sleep(0)
            with self._commit_lock:
                accepted = self.live.accept(batch, before_commit=check_commit, commit_inspection=commit_inspection)
                if accepted and self.unavailable_since is not None:
                    self.recoveries += 1
                    self.unavailable_since = None
            return accepted
        except BaseException:
            self.failed = True
            self.stop()
            raise
        finally:
            self.live._issued = None
            if self._pending is not None and self._pending.done():
                self._pending = None


def snapshot_database(state: Path, evidence: Path, *, move=False):
    """Preserve the closed, checkpointed database without a live read transaction."""
    db = state / "telemetry.db"
    sidecars = [state / f"telemetry.db-{suffix}" for suffix in ("wal", "shm")]
    # Preserve a surviving WAL for diagnosis, but qualification requires a completed checkpoint.
    pending_wal = False
    total_bytes = 0
    captured = []
    for path in (db, *sidecars):
        if path != db and not path.exists():
            continue
        dest = evidence / path.name
        if move and path == db:
            require(not sidecars[0].exists() or sidecars[0].stat().st_size == 0,
                    "uncheckpointed SQLite WAL after writer drain")
            size, digest = _digest(path)
            before = path.lstat()
            require(size <= DB_EVIDENCE_BUDGET and size == before.st_size, "SQLite diagnostic snapshot budget exhausted")
            os.link(path, dest, follow_symlinks=False)
            require(file_identity(dest.lstat()) == file_identity(before)
                    and path.lstat().st_mtime_ns == before.st_mtime_ns, "SQLite replaced during snapshot")
            path.unlink()
            captured.append({"name": path.name, "bytes": size, "sha256": digest})
            continue
        digest = hashlib.sha256()
        size = 0
        with stable_file(path) as source:
            fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "wb") as target:
                for chunk in iter(lambda: source.read(1024 * 1024), b""):
                    total_bytes += len(chunk)
                    require(total_bytes <= DB_EVIDENCE_BUDGET, "SQLite diagnostic snapshot budget exhausted")
                    require(target.write(chunk) == len(chunk), "short SQLite diagnostic snapshot write")
                    digest.update(chunk)
                    size += len(chunk)
        captured.append({"name": path.name, "bytes": size, "sha256": digest.hexdigest()})
        pending_wal |= path == sidecars[0] and size > 0
    require(not pending_wal, "uncheckpointed SQLite WAL after writer drain")
    return captured


def _canonical_payload(value):
    try:
        # Project to the same serialization emitted by the writer, including
        # key order and types. JSONL decoding rejects duplicate keys.
        return json.dumps(value, allow_nan=False)
    except (ValueError, RecursionError) as exc:
        raise EvidenceError("invalid SQLite projection payload") from exc


def _projection(record):
    timestamp = record.get("timestamp")
    require(type(timestamp) in (int, float) and math.isfinite(timestamp), "invalid persisted event timestamp")
    for field in ("pid", "ppid"):
        require(record.get(field) is None or type(record[field]) is int, "invalid persisted PID")
    request_id = record.get("request_id")
    require(request_id is None or type(request_id) in (int, str), "invalid persisted request ID type")
    return (timestamp, record.get("session_id"), record.get("server_id"), record.get("kind"),
            record.get("pid"), record.get("ppid"), str(request_id) if request_id is not None else None,
            record.get("evidence_tier"), _canonical_payload(record.get("payload") or record.get("extra") or {}))


def _digest(path):
    digest = hashlib.sha256()
    size = 0
    with stable_file(path) as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            size += len(chunk)
            check_budget(size)
            digest.update(chunk)
    return size, digest.hexdigest()


def check_budget(size):
    require(type(size) is int and 0 < size <= EVIDENCE_BUDGET, "invalid qualification evidence byte count")


def read_completion(evidence: Path, nonce: str, expected_session: str, expected_identity: dict,
                    *, expected_sources=None, require_producers=False):
    try:
        with stable_file(evidence / COMPLETION_NAME) as stream:
            raw = stream.read(METADATA_LIMIT + 1)
    except FileNotFoundError as exc:
        raise EvidenceError("missing storage completion record") from exc
    require(0 < len(raw) <= METADATA_LIMIT and raw.count(b"\n") == 1, "invalid or duplicate storage completion record")
    seal = decode(raw)
    require(seal.get("record_type") == "storage_completion" and type(seal.get("schema_version")) is int
            and seal["schema_version"] == 1 and seal.get("backend") == "ebpf"
            and seal.get("producers_closed") is True, "invalid storage completion schema or producer state")
    require(seal.get("nonce") == nonce and seal.get("session_id") == expected_session
            and all(type(seal.get(key)) is int and seal[key] > 0 and seal[key] == expected_identity.get(key)
                    for key in IDENTITY_FIELDS), "storage completion identity mismatch")
    require(seal.get("source_hashes") == source_hashes()
            and (expected_sources is None or seal["source_hashes"] == expected_sources),
            "storage completion source provenance mismatch")
    if require_producers or seal.get("producers") is not None:
        require(producers_complete(seal.get("producers")), "producer completion is missing or records a fault")
    health = seal.get("storage")
    require(type(health) is dict, "invalid storage accounting")
    if seal.get("producers") is not None:
        require(type(health.get("emission_attempts")) is int
                and health["emission_attempts"] == health.get("admission_attempts"),
                "producer emission and storage admission counts differ")
    require(seal.get("complete") is True and seal.get("archive_error", False) is None and complete_storage(health),
            f"storage completion is incomplete: {seal.get('archive_error') or health}")
    return seal


def collect_events(state: Path, evidence: Path, seal: dict, rpc_calls: dict,
                   expected_snapshot: list[dict] | None = None) -> tuple[list[dict], int]:
    sid = seal["session_id"]
    require(re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", sid), "invalid evidence session name")
    segments = seal.get("segments")
    health = seal["storage"]
    rotations = health.get("rotated_jsonl_files")
    require(type(rotations) is int and rotations >= 0 and type(segments) is list
            and len(segments) == rotations + 1, "missing or extra preserved evidence segment")
    budget = seal.get("archive_budget")
    check_budget(budget)
    expected_names = []
    archived_bytes = 0
    for index, info in enumerate(segments):
        name = f"{sid}.jsonl.{index:06d}"
        require(type(info) is dict and info.get("name") == name, "duplicate or reordered preserved evidence segment")
        expected_names.append(name)
        check_budget(info.get("bytes"))
        archived_bytes += info["bytes"]
        require(type(info.get("records")) is int and info["records"] > 0
                and type(info.get("sha256")) is str and re.fullmatch(r"[a-f0-9]{64}", info["sha256"]),
                "invalid segment manifest")
    require(type(seal.get("archive_bytes")) is int and archived_bytes == seal["archive_bytes"] <= budget,
            "preserved archive byte conservation failed")
    names = {path.name for path in evidence.iterdir()}
    require(names <= set(expected_names) | {COMPLETION_NAME, "telemetry.db", "telemetry.db-shm", "telemetry.db-wal"}
            and set(expected_names) <= names, "missing, duplicate or unrecognized qualification evidence files")

    # The archived stream also has to agree with the live writer's remaining files.
    sessions = state / "sessions"
    active = f"{sid}.jsonl"
    retained = [active] + [f"{active}.{idx}" for idx in range(1, min(rotations, DEFAULT_MAX_JSONL_BACKUPS) + 1)]
    require({path.name for path in sessions.iterdir()} == set(retained), "missing or unexpected retained JSONL segment")
    retained_start = [file_revision((sessions / name).lstat()) for name in retained]
    require(len({item[:2] for item in retained_start}) == len(retained), "duplicate retained segment inode")
    for name, info in zip(retained, reversed(segments)):
        require(_digest(sessions / name) == (info["bytes"], info["sha256"]), f"retained JSONL segment differs: {name}")

    evidence_start = {name: file_revision((evidence / name).lstat()) for name in names}
    require(len({evidence_start[name][:2] for name in expected_names}) == len(expected_names),
            "duplicate preserved segment inode")
    counts = Counter()
    rpcs = Counter()
    notifications = 0
    independent_calls = isinstance(rpc_calls, RpcLedger)
    native = total = 0
    summary = {}
    last_work = None
    workload_paths = {str(state.parent / "work.txt"), str(state.parent / "delayed_worker.txt"), "/bin/true"}

    db_path = evidence / "telemetry.db"
    wal = evidence / "telemetry.db-wal"
    require(not wal.exists() or wal.stat().st_size == 0, "unexpected uncheckpointed SQLite evidence WAL")
    if expected_snapshot is not None:
        for info in expected_snapshot:
            path = evidence / info["name"]
            if info["bytes"] == 0:
                with stable_file(path) as stream:
                    require(not stream.read(1), "SQLite evidence snapshot changed")
            else:
                require(_digest(path) == (info["bytes"], info["sha256"]), "SQLite evidence snapshot changed")
    with stable_file(db_path), closing(_read_only(db_path, immutable=True)) as db:
        seq = db.execute("SELECT seq FROM sqlite_sequence WHERE name='events'").fetchone()
        require(seq is not None and type(seq[0]) is int and seq[0] == health["sqlite_committed"],
                "SQLite allocation watermark disagrees with writer")
        rows = db.execute("SELECT id, ts, session_id, server_id, kind, pid, ppid, request_id, evidence_tier, payload_json "
                          "FROM events ORDER BY id")
        for info in segments:
            digest = hashlib.sha256()
            records = size = 0
            with stable_file(evidence / info["name"]) as stream:
                while line := stream.readline(MAX_LINE + 1):
                    require(len(line) <= MAX_LINE, "oversize JSONL evidence record")
                    digest.update(line)
                    records += 1
                    size += len(line)
                    require(size <= info["bytes"], "preserved segment exceeds its byte manifest")
                    total += 1
                    event = decode(line)
                    row = rows.fetchone()
                    require(row is not None and row[0] == total, "missing or out-of-order SQLite event ID")
                    require(event.get("session_id") == sid, "unexpected persisted session identity")
                    require(_projection(event) == (*row[1:-1], row[-1]),
                            f"JSONL/SQLite row projection mismatch at ID {total}")
                    kind, name = event.get("kind"), event.get("event")
                    payload = event.get("payload")
                    if counts["session_end"]:
                        raise EvidenceError("duplicate session_end" if kind == "session_end"
                                            else "record persisted after terminal session_end")
                    if event.get("source") == "ebpf":
                        require(not counts["closure"], "primary native record persisted after collector closure")
                        if seal.get("producers") is not None:
                            stamp = (event.get("extra") or {}).get("qualification_lifetime")
                            require(type(stamp) is list and all(type(value) is int for value in stamp)
                                    and stamp == [seal[field] for field in IDENTITY_FIELDS],
                                    "primary native record has wrong qualification lifetime")
                        native += 1
                    if kind in ("protocol_request", "protocol_response"):
                        require(counts["ebpf_ready"] == 1 and not counts["closure"], "RPC outside the ready workload interval")
                        rid = event.get("request_id")
                        if independent_calls:
                            rpc_calls.check(kind, rid, payload)
                        else:
                            require(type(rid) is int and rid in rpc_calls and type(payload) is dict
                                    and (payload.get("method"), payload.get("tool_name")) == rpc_calls[rid],
                                    "persisted protocol RPC identity mismatch")
                            rpcs[kind, rid] += 1
                            require(rpcs[kind, rid] == 1, "duplicate persisted RPC request or response")
                            require(kind != "protocol_response" or rpcs["protocol_request", rid] == 1,
                                    "persisted RPC response precedes its request")
                    elif kind == "protocol_notification":
                        require(type(payload) is dict and payload.get("method") == "notifications/initialized",
                                "unexpected persisted protocol notification")
                        notifications += 1
                    if kind in {"session_start", "session_end", "os_tracing", "blind_spot", "telemetry_drop"}:
                        label = kind
                        if kind == "os_tracing" and isinstance(payload, dict):
                            if payload.get("reason") == "ebpf_ready":
                                label = "ebpf_ready"
                            if payload.get("record_type") == "reconciled_collector_closure":
                                label = "closure"
                        counts[label] += 1
                        require(label not in {"session_start", "session_end", "ebpf_ready", "closure"}
                                or counts[label] == 1, f"duplicate {label}")
                        require(label not in {"blind_spot", "telemetry_drop"}, f"persisted {label}")
                        require(len(summary) < 64, "too many lifecycle or tracing evidence records")
                        summary[total] = event
                    if kind in WORKLOAD_KINDS or name in NATIVE_WORKLOAD_KINDS:
                        last_work = (total, event)
                    observed = kind or name
                    if (observed in NATIVE_WORKLOAD_KINDS and event.get("target") in workload_paths
                            or observed == "network_connect" and event.get("destination_ip") == "127.0.0.1"
                            and event.get("destination_port") == 19991):
                        # Only one affirmative observation per required operation is needed.
                        key = (observed, None if observed == "network_connect" else event.get("target"))
                        if key not in counts:
                            counts[key] = 1
                            summary[total] = event
            require((size, records, digest.hexdigest()) == (info["bytes"], info["records"], info["sha256"]),
                    f"preserved segment manifest mismatch: {info['name']}")
        require(rows.fetchone() is None and total == health["sqlite_committed"],
                "JSONL/SQLite event conservation failed")

    require(retained_start == [file_revision((sessions / name).lstat()) for name in retained]
            and {path.name for path in sessions.iterdir()} == set(retained),
            "retained segments changed during final evidence collection")
    require(evidence_start == {path.name: file_revision(path.lstat()) for path in evidence.iterdir()},
            "qualification evidence changed during final collection")
    for label in ("session_start", "ebpf_ready", "closure", "session_end"):
        require(counts[label] == 1, f"missing {label}")
    conserved = (rpc_calls.checked == 2 * rpc_calls.calls if independent_calls
                 else len(rpcs) == 2 * len(rpc_calls))
    require(notifications == 1 and conserved, "persisted protocol RPC conservation failed")
    if last_work:
        summary[last_work[0]] = last_work[1]
    events = [event for _, event in sorted(summary.items())]
    closure = next(event["payload"] for event in events if event.get("kind") == "os_tracing"
                   and isinstance(event.get("payload"), dict)
                   and event["payload"].get("record_type") == "reconciled_collector_closure")
    require(type(closure.get("py_events_accepted")) is int and native == closure["py_events_accepted"],
            "persisted primary native behavioral record conservation failed")
    return events, total
