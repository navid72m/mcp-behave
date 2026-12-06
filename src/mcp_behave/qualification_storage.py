"""Private, opt-in evidence sink for the protected wrap qualification."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import stat
from contextlib import contextmanager
import threading

MIB = 1024 * 1024
EVIDENCE_BUDGET = 4096 * MIB
DEFAULT_ARCHIVE_BUDGET = 512 * MIB
DB_MAX_BYTES = 2560 * MIB
WAL_RESET_BYTES = 16 * MIB
MAX_WRITE_BATCH_BYTES = 8 * MIB
# Budget one entire dirty-page set, WAL headers and the WAL-index. A
# transaction starts only with the WAL inside the reset window.
SQLITE_RESERVE_BYTES = 2 * DB_MAX_BYTES + 128 * MIB
QUAL_DISK_RESERVE_BYTES = EVIDENCE_BUDGET + SQLITE_RESERVE_BYTES + 4 * (50 * MIB + MAX_WRITE_BATCH_BYTES)
COMPLETION_NAME = "storage-completion.json"
SOURCE_FILES = ("telemetry.py", "wrap.py", "qualification_storage.py", "manifest.py", "protocol.py")
ZERO_STORAGE_COUNTS = (
    "dropped_queue_events", "rejected_closed", "dropped_flush_events",
    "jsonl_write_failures", "sqlite_write_failures", "sqlite_transaction_failures",
    "outstanding", "generated", "intentional_pruned_rows", "jsonl_outstanding", "sqlite_outstanding",
    "unaccounted_emissions",
)


def complete_storage(health: dict) -> bool:
    """Check measured drain and per-sink conservation, not crash durability."""
    admitted = health.get("admitted")
    return (
        all(health.get(key) is True for key in
            ("admission_closed", "writer_terminated", "final_drain_finished", "complete_observation"))
        and health.get("storage_degraded") is False
        and health.get("last_storage_error", False) is None
        and all(type(health.get(key)) is int and health[key] == 0 for key in ZERO_STORAGE_COUNTS)
        and all(type(health.get(key)) is int and health[key] >= 0 for key in
                ("wal_checkpoints", "wal_checkpoint_busy", "rotated_jsonl_files"))
        and type(admitted) is int and admitted > 0
        and all(type(health.get(key)) is int and health[key] == admitted for key in
                ("admission_attempts", "consumed", "jsonl_written", "jsonl_flushed", "sqlite_committed"))
    )


def source_hashes() -> dict[str, str]:
    directory = Path(__file__).parent
    return {name: hashlib.sha256((directory / name).read_bytes()).hexdigest() for name in SOURCE_FILES}


PRODUCERS = ("native", "protocol", "manifest", "runtime", "lifecycle")


class ProducerEvidence:
    """Track emission-capable operations before they enter producer code."""

    def __init__(self):
        self.lock = threading.Lock()
        self.producers = {
            name: dict(attempts=0, finished=0, outstanding=0, faults=0, late=0, closed=False)
            for name in PRODUCERS
        }

    @contextmanager
    def operation(self, name):
        with self.lock:
            if name not in self.producers:
                self.producers["runtime"]["faults"] += 1
                raise RuntimeError(f"unregistered qualification producer: {name}")
            entry = self.producers[name]
            entry["attempts"] += 1
            if entry["closed"]:
                entry["late"] += 1
                raise RuntimeError(f"qualification activity after {name} producer closure")
            entry["outstanding"] += 1
        try:
            yield
        except BaseException:
            with self.lock:
                entry["faults"] += 1
            raise
        finally:
            with self.lock:
                entry["finished"] += 1
                entry["outstanding"] -= 1

    def close(self, name):
        with self.lock:
            entry = self.producers[name]
            if entry["outstanding"]:
                entry["faults"] += 1
            entry["closed"] = True

    def snapshot(self):
        with self.lock:
            return {name: counts.copy() for name, counts in self.producers.items()}


def producers_complete(producers):
    return (
        type(producers) is dict and set(producers) == set(PRODUCERS)
        and all(type(entry) is dict
                and entry.get("closed") is True
                and all(type(entry.get(key)) is int and entry[key] == 0
                        for key in ("outstanding", "faults", "late"))
                and type(entry.get("attempts")) is int and entry["attempts"] >= 0
                and type(entry.get("finished")) is int and entry["finished"] == entry["attempts"]
                for entry in producers.values())
    )


class EvidenceArchive:
    """Mirror successfully flushed JSONL bytes, independent of production renames.

    The writer is the sole segment writer. The proxy publishes the seal after
    joining it. All path lookups inside the private directory are descriptor relative.
    """

    def __init__(self, path: str | Path, session_id: str, *, budget: int = DEFAULT_ARCHIVE_BUDGET,
                 capacity: bool = False, enforce_terminal: bool = False, fingerprint: str | None = None):
        if not re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", session_id) or not 0 < budget <= EVIDENCE_BUDGET:
            raise ValueError("invalid qualification archive configuration")
        self.path = Path(path)
        self.fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            info = os.fstat(self.fd)
            if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700 or os.listdir(self.fd):
                raise ValueError("qualification evidence directory must be empty, owned by the proxy and mode 0700")
            self.identity = (info.st_dev, info.st_ino)
        except BaseException:
            os.close(self.fd)
            raise
        self.session_id = session_id
        self.initial_source_hashes = source_hashes()
        self.budget = budget
        self.capacity = capacity
        self.enforce_terminal = enforce_terminal
        if fingerprint is not None and not re.fullmatch(r"[a-f0-9]{64}", fingerprint):
            os.close(self.fd)
            raise ValueError("invalid preflight fingerprint")
        self.fingerprint = fingerprint
        self.sqlite_lock = threading.Lock()
        self.bytes = 0
        self.segments: list[dict] = []
        self.failure: str | None = None
        self.stream = None

    def _open_new(self, name):
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=self.fd)
        return os.fdopen(fd, "wb")

    def append(self, index: int, data: bytes, records: int) -> None:
        if self.failure is not None:
            return
        try:
            if len(data) > self.budget - self.bytes:
                raise OSError("qualification archive disk budget exhausted")
            if self.stream is not None and index != len(self.segments):
                self.finish_segment()
            if self.stream is None:
                if index != len(self.segments):
                    raise OSError("qualification archive missed a JSONL segment")
                self.name = f"{self.session_id}.jsonl.{index:06d}"
                self.stream = self._open_new(self.name)
                self.digest = hashlib.sha256()
                self.segment_bytes = self.segment_records = 0
            if self.stream.write(data) != len(data):
                raise OSError("short qualification archive write")
            self.stream.flush()
            self.digest.update(data)
            self.bytes += len(data)
            self.segment_bytes += len(data)
            self.segment_records += records
        except OSError as exc:
            self.failure = str(exc)
            raise

    def finish_segment(self) -> None:
        if self.stream is not None:
            stream, self.stream = self.stream, None
            try:
                stream.close()
            except OSError as exc:
                self.failure = str(exc)
                raise
            if self.failure is None:
                self.segments.append({
                    "name": self.name, "bytes": self.segment_bytes,
                    "records": self.segment_records, "sha256": self.digest.hexdigest(),
                })

    def publish(self, nonce: str, native: dict, health: dict, producers=None) -> None:
        from .ebpf.wrap_monitor import has_clean_closure

        info = self.path.lstat()
        if (info.st_dev, info.st_ino) != self.identity or stat.S_IMODE(info.st_mode) != 0o700:
            raise OSError("qualification evidence directory was replaced")
        if not source_hashes() == self.initial_source_hashes:
            raise OSError("qualification source provenance changed after startup")
        document = {
            "record_type": "storage_completion", "schema_version": 1,
            "nonce": nonce, "session_id": self.session_id, "backend": "ebpf",
            "preflight_fingerprint": self.fingerprint,
            "generation_id": native["generation_id"], "target_pid": native["target_pid"],
            "target_start_ns": native["target_start_ns"], "native_artifacts": native["native_artifacts"],
            "source_hashes": self.initial_source_hashes, "storage": health,
            "producers_closed": True, "producers": producers,
            "complete": (has_clean_closure(native, self.session_id) and complete_storage(health)
                         and self.failure is None and bool(self.segments)
                         and (producers is None or producers_complete(producers))),
            "archive_error": self.failure, "archive_bytes": self.bytes,
            "archive_budget": self.budget, "segments": self.segments,
        }
        temp = f".{COMPLETION_NAME}.tmp"
        with self._open_new(temp) as stream:
            payload = (json.dumps(document, allow_nan=False) + "\n").encode()
            if stream.write(payload) != len(payload):
                raise OSError("short storage completion write")
        try:
            # Linking does not replace an existing seal. The link becomes visible
            # only once the complete record has been written and closed.
            os.link(temp, COMPLETION_NAME, src_dir_fd=self.fd, dst_dir_fd=self.fd, follow_symlinks=False)
        finally:
            os.unlink(temp, dir_fd=self.fd)

    def close(self) -> None:
        try:
            self.finish_segment()
        finally:
            os.close(self.fd)
