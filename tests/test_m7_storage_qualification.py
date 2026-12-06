"""Deterministic tests of the optional evidence path using the real writer."""
from __future__ import annotations

import hashlib
from contextlib import closing
import json
import os
from pathlib import Path
import queue
import sqlite3
import threading
import time

import pytest

from benchmarks import _m7_storage_evidence as reader
from mcp_behave.ebpf.wrap_monitor import _LOSS_FIELDS, has_clean_closure
from mcp_behave.events import BehavioralEvent
from mcp_behave.qualification_storage import COMPLETION_NAME, EvidenceArchive, complete_storage
from mcp_behave.telemetry import TelemetryStore

SID = "fixture_session"
NONCE = "7" * 64
IDENTITY = {"generation_id": 1, "target_pid": 123, "target_start_ns": 123456}
RPC_CALLS = {41: ("tools/call", "file_rw")}


def closure(native_count=1):
    return {
        "record_type": "reconciled_collector_closure", "phase": "closed", "schema_version": 1,
        **IDENTITY, "backend": "ebpf", "session_id": SID, "collector_rc": 0, "native_artifacts": {},
        "collector_error": None, "observation_gaps": [], "historical_coverage_degraded": False,
        "loss_status": "known_zero", "verdict": "known_zero",
        "events_received": native_count, "events_delivered": native_count, "py_events_accepted": native_count,
        "native_control_events_delivered": 1, "py_control_events_accepted": 1,
        **dict.fromkeys((*_LOSS_FIELDS, "known_min_loss"), 0),
        **dict.fromkeys(("release_confirmed", "cleanup_complete", "control_reconciled", "shutdown_reconciled",
                         "producer_quiesced", "stdout_eof", "stderr_eof", "stats_ok", "drain_ok", "total_loss_known"), True),
    }


def evt(kind, payload=None, **kwargs):
    return BehavioralEvent(event=kind, kind=kind, timestamp=1796374238, payload=payload or {},
                           source=kwargs.pop("source", "monitor"), **kwargs)


def submit_start(store):
    assert store.record(evt("session_start"))
    assert store.record(evt("os_tracing", {
        "backend": "ebpf", "status": "active", "reason": "ebpf_ready", **IDENTITY,
    }))


def submit_work(store):
    assert store.record(evt("protocol_notification", {"method": "notifications/initialized"}))
    assert store.record(evt("protocol_request", {"method": "tools/call", "tool_name": "file_rw"}, request_id=41))
    assert store.record(evt("file_open", source="ebpf"))
    assert store.record(evt("protocol_response", {"method": "tools/call", "tool_name": "file_rw"}, request_id=41))


def submit_end(store):
    assert store.record(evt("os_tracing", closure()))
    assert store.record(evt("session_end", {"exit_code": 0, "os_tracing_final": "active", "dropped_records": 0}))


def new_store(tmp, *, budget=None, queue_size=10_000):
    output = tmp / "evidence"
    output.mkdir(mode=0o700)
    archive = EvidenceArchive(output, SID, **({} if budget is None else {"budget": budget}))
    store = TelemetryStore(SID, "fixture", tmp / "state", evidence_archive=archive, queue_size=queue_size)
    return store, archive, output


def finish(store, archive):
    store.close(timeout=15)
    health = store.get_storage_health()
    assert health["writer_terminated"]
    try:
        archive.publish(NONCE, closure(), health)
    finally:
        archive.close()
    return health


def read_all(store, output):
    if not (output / "telemetry.db").exists():
        reader.snapshot_database(store.state_dir, output)
    seal = reader.read_completion(output, NONCE, SID, IDENTITY)
    return reader.collect_events(store.state_dir, output, seal, RPC_CALLS)


def await_true(test, timeout=4):
    end = time.monotonic() + timeout
    while not test():
        assert time.monotonic() < end, "fixture deadline exceeded"
        time.sleep(0.005)


class PausedQueue(queue.Queue):
    """Provide the exact frozen interleaving without replacing writer logic."""
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.arm = threading.Event()
        self.paused = threading.Event()
        self.resume = threading.Event()

    def get(self, *args, **kwargs):
        if self.arm.is_set() and threading.current_thread().name.startswith("telemetry-writer-"):
            self.arm.clear()
            self.paused.set()
            assert self.resume.wait(8)
        return super().get(*args, **kwargs)


@pytest.mark.parametrize("drop", [False, True])
def test_shutdown_after_last_drop_sample(tmp_path, monkeypatch, drop):
    monkeypatch.setattr(queue, "Queue", PausedQueue)
    store, archive, output = new_store(tmp_path, queue_size=1)
    records = [
        evt("session_start"), evt("os_tracing", {"backend": "ebpf", "reason": "ebpf_ready", **IDENTITY}),
        evt("protocol_notification", {"method": "notifications/initialized"}),
        evt("protocol_request", {"method": "tools/call", "tool_name": "file_rw"}, request_id=41),
        evt("file_open", source="ebpf"),
        evt("protocol_response", {"method": "tools/call", "tool_name": "file_rw"}, request_id=41),
        evt("os_tracing", closure()),
    ]
    for record in records:
        await_true(store._queue.empty)
        assert store.record(record)
    await_true(store._queue.empty)
    store._queue.arm.set()
    assert store._queue.paused.wait(4)
    try:
        assert store.record(evt("session_end"))
        if drop:
            assert not store.record(evt("policy_violation"))
        closer = threading.Thread(target=store.close, kwargs={"timeout": 5})
        closer.start()
        await_true(store._stop_event.is_set)
    finally:
        store._queue.resume.set()
    closer.join(6)
    health = finish(store, archive)
    assert health["dropped_queue_events"] == int(drop)
    assert health["admission_attempts"] == 8 + int(drop)
    assert health["admitted"] == health["consumed"] == 8
    assert health["generated"] == int(drop)
    assert has_clean_closure(closure(), SID)
    if drop:
        assert '"kind": "telemetry_drop"' in store.jsonl_file.read_text()
        with pytest.raises(reader.EvidenceError, match="storage completion is incomplete"):
            read_all(store, output)
    else:
        assert read_all(store, output)[1] == 8


@pytest.mark.parametrize("blocks,rotations", [(0, 0), (1, 1), (2, 2), (3, 3), (4, 4)])
def test_actual_rotation_and_retention(tmp_path, blocks, rotations):
    # 100 records cross 50 MiB, and the next batch triggers rotation.
    # Large JSONL-only fields keep the SQLite projection small.
    root = tmp_path / "rotation"
    root.mkdir()
    store, archive, output = new_store(root)
    live = reader.LiveEvidence(store.db_file)
    try:
        submit_start(store)
        payload = "x" * 560_000
        for index in range(blocks):
            for _ in range(100):
                assert store.record(evt("fixture_padding", target=payload))
            await_true(lambda: (
                live.poll() is not None and live.cursor >= (index + 1) * 100
            ), timeout=12)
        submit_work(store)
        submit_end(store)
        health = finish(store, archive)
        assert live.poll() is not None
        assert live.rows == live.cursor == health["sqlite_committed"]
        assert health["rotated_jsonl_files"] == rotations
        result, total = read_all(store, output)
        assert total == blocks * 100 + 8
        assert len(archive.segments) == rotations + 1
        assert any(e.get("kind") == "session_start" for e in result)
        if rotations >= 2:
            # The prior false-pass shape retained the oldest archive and closure
            # while dropping the complete intervening production archive.
            (store.sessions_dir / f"{SID}.jsonl.1").unlink()
            with pytest.raises(reader.EvidenceError, match="missing or unexpected retained JSONL"):
                read_all(store, output)
        if rotations == 4:
            assert not (store.sessions_dir / f"{SID}.jsonl.4").exists()
            assert (output / f"{SID}.jsonl.000000").exists()
    finally:
        live.close()
        # Avoid accumulating hundreds of MiB of synthetic files across test runs.
        import shutil
        shutil.rmtree(root)


@pytest.mark.parametrize("mutation,reason", [
    ("missing_completion", "missing storage completion"),
    ("duplicate_completion", "duplicate storage completion"),
    ("stale_nonce", "storage completion identity"),
    ("wrong_pid", "storage completion identity"),
    ("wrong_generation", "storage completion identity"),
    ("wrong_session", "storage completion identity"),
    ("boolean_counter", "storage completion is incomplete"),
    ("count_mismatch", "storage completion is incomplete"),
    ("missing_preserved", "missing, duplicate or unrecognized"),
    ("duplicate_segment", "missing or extra preserved"),
    ("wrong_order", "duplicate or reordered"),
    ("missing_active", "missing or unexpected retained"),
    ("replace_active", "retained JSONL segment differs"),
    ("invalid_jsonl", "malformed JSON evidence"),
    ("truncated_jsonl", "truncated evidence record"),
    ("db_divergence", "row projection mismatch"),
    ("db_deletion", "missing or out-of-order SQLite event ID"),
    ("wrong_native_count", "native behavioral record conservation"),
])
def test_final_evidence_rejects_mutation(tmp_path, mutation, reason):
    store, archive, output = new_store(tmp_path)
    submit_start(store)
    submit_work(store)
    if mutation == "wrong_native_count":
        assert store.record(evt("os_tracing", closure(2)))
        assert store.record(evt("session_end"))
    else:
        submit_end(store)
    finish(store, archive)
    reader.snapshot_database(store.state_dir, output)
    path = output / COMPLETION_NAME
    seal = json.loads(path.read_text())
    index_zero = output / f"{SID}.jsonl.000000"
    if mutation == "missing_completion":
        path.unlink()
    elif mutation == "duplicate_completion":
        path.write_text(path.read_text() * 2)
    elif mutation in ("stale_nonce", "wrong_pid", "wrong_generation", "wrong_session"):
        key, value = {"stale_nonce": ("nonce", "old"), "wrong_pid": ("target_pid", 444),
                      "wrong_generation": ("generation_id", 2), "wrong_session": ("session_id", "other")}[mutation]
        seal[key] = value
        path.write_text(json.dumps(seal) + "\n")
    elif mutation in ("boolean_counter", "count_mismatch"):
        seal["storage"]["jsonl_flushed"] = True if mutation == "boolean_counter" else 7
        path.write_text(json.dumps(seal) + "\n")
    elif mutation == "missing_preserved":
        index_zero.unlink()
    elif mutation in ("duplicate_segment", "wrong_order"):
        if mutation == "duplicate_segment":
            seal["segments"].append(seal["segments"][0])
        else:
            seal["segments"][0]["name"] = f"{SID}.jsonl.000001"
        path.write_text(json.dumps(seal) + "\n")
    elif mutation == "missing_active":
        store.jsonl_file.unlink()
    elif mutation == "replace_active":
        replacement = store.jsonl_file.with_suffix(".replace")
        replacement.write_text("changed\n")
        replacement.chmod(0o600)
        replacement.replace(store.jsonl_file)
    elif mutation in ("invalid_jsonl", "truncated_jsonl"):
        data = index_zero.read_bytes()
        bad = b"{broken" if mutation == "truncated_jsonl" else b"{broken\n"
        data = data[:data.rindex(b"\n", 0, -1) + 1] + bad
        for item in (store.jsonl_file, index_zero):
            item.write_bytes(data)
        seal["segments"][0].update(bytes=len(data), sha256=hashlib.sha256(data).hexdigest())
        seal["archive_bytes"] = len(data)
        path.write_text(json.dumps(seal) + "\n")
    elif mutation in ("db_divergence", "db_deletion"):
        with closing(sqlite3.connect(output / "telemetry.db")) as db:
            if mutation == "db_deletion":
                db.execute("DELETE FROM events WHERE id=2")
            else:
                db.execute("UPDATE events SET payload_json='{}' WHERE id=2")
            db.commit()
    with pytest.raises(reader.EvidenceError, match=reason):
        read_all(store, output)


@pytest.mark.parametrize("mode,reason", [
    ("limit", "disk budget exhausted"), ("write", "archive fixture I/O failure"),
])
def test_archive_failure_is_sticky(tmp_path, monkeypatch, mode, reason):
    store, archive, output = new_store(tmp_path, budget=100 if mode == "limit" else None)
    if mode == "write":
        def failing_open(_):
            raise OSError("archive fixture I/O failure")
        monkeypatch.setattr(archive, "_open_new", failing_open)
    submit_start(store)
    submit_work(store)
    submit_end(store)
    store.close()
    if mode == "write":
        monkeypatch.undo()
    health = finish(store, archive)
    assert health["jsonl_flushed"] == health["sqlite_committed"] == 8
    assert not complete_storage(health)
    with pytest.raises(reader.EvidenceError, match=reason):
        read_all(store, output)


@pytest.mark.parametrize("mutate,reason", [
    ("replace", "replaced"), ("anchor", "anchor disappeared"), ("sequence", "allocation or retention gap"),
])
def test_live_cursor_rejects_database_damage(tmp_path, mutate, reason):
    store = TelemetryStore(SID, "fixture", tmp_path)
    submit_start(store)
    submit_work(store)
    submit_end(store)
    store.close()
    live = reader.LiveEvidence(store.db_file)
    try:
        assert len(live.poll()) == 8
        assert live.poll() == []
        if mutate == "replace":
            replaced = store.db_file.with_suffix(".replacement")
            replaced.write_bytes(store.db_file.read_bytes())
            replaced.chmod(0o600)
            os.replace(replaced, store.db_file)
        else:
            with sqlite3.connect(store.db_file) as db:
                if mutate == "sequence":
                    db.execute("UPDATE sqlite_sequence SET seq=4 WHERE name='events'")
                else:
                    # Keep min/max and watermark intact so the anchor check is challenged.
                    db.execute("DELETE FROM events WHERE id=8")
        with pytest.raises(reader.EvidenceError, match=reason if mutate != "anchor" else "anchor|retention gap"):
            live.poll()
    finally:
        live.close()


def test_producer_racing_closure_is_accounted(tmp_path, monkeypatch):
    import threading as th

    store = TelemetryStore(SID, "fixture", tmp_path)
    paused, resume = th.Event(), th.Event()
    put = store._queue.put_nowait

    def blocking_put(item):
        if item is not None:
            paused.set()
            assert resume.wait(3)
        return put(item)

    monkeypatch.setattr(store._queue, "put_nowait", blocking_put)
    result = []
    thread = th.Thread(target=lambda: result.append(store.record(evt("first"))))
    thread.start()
    try:
        assert paused.wait(3)
        closer = th.Thread(target=store.close)
        closer.start()
    finally:
        resume.set()
    thread.join(4)
    closer.join(4)
    assert result == [True]
    assert not store.record(evt("too_late"))
    health = store.get_storage_health()
    assert health["admission_attempts"] == 2 and health["rejected_closed"] == 1
    assert health["consumed"] == health["jsonl_flushed"] == health["sqlite_committed"] == 1
    assert not complete_storage(health)


def test_close_timeout_is_incomplete(tmp_path, monkeypatch):
    monkeypatch.setattr(queue, "Queue", PausedQueue)
    store = TelemetryStore(SID, "fixture", tmp_path)
    store._queue.arm.set()
    assert store._queue.paused.wait(4)
    try:
        assert store.record(evt("queued"))
        store.close(timeout=0.01)
        health = store.get_storage_health()
        assert health["outstanding"] == 1 and health["writer_terminated"] is False
        assert not complete_storage(health)
    finally:
        store._queue.resume.set()
        store.close()
    assert store.get_storage_health()["final_drain_finished"] is True


@pytest.mark.parametrize("failure", ["short_write", "flush", "commit"])
def test_failed_sink_cannot_seal_clean(tmp_path, monkeypatch, failure):
    store, archive, output = new_store(tmp_path)
    real_flush = store._flush_batch

    class BadFile:
        def __init__(self, stream):
            self.stream = stream

        def write(self, text):
            if failure == "short_write":
                return self.stream.write(text[:8])
            return self.stream.write(text)

        def flush(self):
            raise OSError("fixture flush failure")

        def close(self):
            self.stream.close()

    class BadCommit:
        def __init__(self, db):
            self.db = db

        def __getattr__(self, name):
            return getattr(self.db, name)

        def commit(self):
            assert self.in_transaction
            raise sqlite3.OperationalError("fixture commit failure")

    def inject(batch, jsonl, db):
        if failure != "commit":
            jsonl = BadFile(jsonl if jsonl is not None else store._open_jsonl())
        if failure == "commit":
            db = BadCommit(db)
        return real_flush(batch, jsonl, db)

    with monkeypatch.context() as patch:
        patch.setattr(store, "_flush_batch", inject)
        submit_start(store)
        submit_work(store)
        submit_end(store)
        store.close()
    health = finish(store, archive)
    assert not complete_storage(health)
    if failure == "commit":
        assert health["sqlite_transaction_failures"] > 0
        assert health["sqlite_committed"] == 0
        with sqlite3.connect(store.db_file) as db:
            assert db.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 0
    else:
        assert health["jsonl_write_failures"] > 0
        assert health["jsonl_flushed"] == 0
        assert (health["jsonl_written"] > 0) == (failure == "flush")
    with pytest.raises(reader.EvidenceError, match="storage completion is incomplete"):
        read_all(store, output)


def test_completion_publication_never_replaces_record(tmp_path):
    store, archive, output = new_store(tmp_path)
    try:
        submit_start(store)
        submit_work(store)
        submit_end(store)
        store.close()
        health = store.get_storage_health()
        archive.publish(NONCE, closure(), health)
        path = output / COMPLETION_NAME
        first = path.read_bytes()
        with pytest.raises(FileExistsError):
            archive.publish("0" * 64, closure(), health)
        assert path.read_bytes() == first
    finally:
        archive.close()


def test_completion_export_fails_for_replaced_directory(tmp_path):
    store, archive, output = new_store(tmp_path)
    try:
        submit_start(store)
        submit_work(store)
        submit_end(store)
        store.close()
        output.rename(tmp_path / "hidden")
        output.mkdir(mode=0o700)
        with pytest.raises(OSError, match="directory was replaced"):
            archive.publish(NONCE, closure(), store.get_storage_health())
        assert not (output / COMPLETION_NAME).exists()
        assert not (tmp_path / "hidden" / COMPLETION_NAME).exists()
    finally:
        archive.close()


def make_proxy(tmp, mode):
    from tests.test_harness_closure import BASE_FAKE_PROXY

    original = BASE_FAKE_PROXY
    start = original.index("def emit_event")
    stop = original.index('emit_event("session_start"')
    driver = f"""
import signal
from mcp_behave.events import BehavioralEvent
from mcp_behave.qualification_storage import EvidenceArchive
from mcp_behave.telemetry import TelemetryStore, hash_content

storage_mode = {mode!r}
identity = {IDENTITY!r}
archive = EvidenceArchive(os.environ["MCPB_FIXTURE_EVIDENCE"], "s1")
store = TelemetryStore("s1", "fixture", state_dir, evidence_archive=archive)
native_count = 0
sealed_native = None

def emit_event(kind, payload):
    global native_count, sealed_native
    if payload.get("record_type") == "reconciled_collector_closure":
        sealed_native = payload
    source = "monitor"
    if kind in ("file_write", "file_open", "network_connect", "process_exec"):
        source = "ebpf"
        native_count += 1
    if payload.get("reason") == "ebpf_ready":
        payload.update(identity)
    if kind == "protocol_response" and payload.get("method") == "initialize" and storage_mode == "omit_rpc":
        return
    assert store.record(BehavioralEvent(event=kind, kind=kind, source=source, payload=payload,
                       request_id=payload.get("rpc_id"), target=payload.get("target"),
                       destination_ip=payload.get("destination_ip"),
                       destination_port=payload.get("destination_port")))
"""
    code = original[:start] + driver + original[stop:]
    code = code.replace('    mid = req.get("id")\n    m = req.get("method")\n', '''    mid = req.get("id")
    m = req.get("method")
    expected = {"method": m, "tool_name": req.get("params", {}).get("name"), "rpc_id": mid,
                "params_hash": hash_content(req.get("params"))}
    if mid is not None:
        emit_event("protocol_request", expected)
    elif m == "notifications/initialized":
        emit_event("protocol_notification", {"method": m})
''', 1)
    code = code.replace('    sys.stdout.write(json.dumps(resp) + "\\n")', '''    is_error = "error" in resp
    emit_event("protocol_response", dict(expected, is_error=is_error,
                                        content_hash=hash_content(resp.get("error" if is_error else "result"))))
    if storage_mode == "degraded_after_rotation" and calls_seen == 1:
        for index in range(120):
            assert store.record(BehavioralEvent(event="padding", kind="padding", target="x" * 560000))
        deadline = time.monotonic() + 4
        while store.get_storage_health()["rotated_jsonl_files"] == 0:
            assert time.monotonic() < deadline
            time.sleep(.005)
        emit_event("blind_spot", {"status": "degraded"})
    sys.stdout.write(json.dumps(resp) + "\\n")''')
    code = code.replace("max(1, calls_seen)", "max(1, native_count)")
    code = code.replace('"target_start_ns": 10,', '"target_start_ns": identity["target_start_ns"],\n        "native_artifacts": {},')
    code += """
store.close()
if storage_mode == "terminated":
    os.kill(os.getpid(), signal.SIGKILL)
health = store.get_storage_health()
if storage_mode != "missing":
    archive.publish(os.environ["MCPB_FIXTURE_NONCE"], sealed_native, health)
archive.close()
"""
    path = tmp / "proxy_fixture.py"
    path.write_text(code)
    return path


@pytest.mark.parametrize("mode,reason", [
    ("complete", None),
    ("omit_rpc", "protocol RPC conservation"),
    ("missing", "missing storage completion"),
    ("terminated", "missing storage completion"),
    ("degraded_after_rotation", "live telemetry degradation"),
])
def test_harness_uses_new_evidence_contract(tmp_path, mode, reason):
    import asyncio
    import sys

    from benchmarks.soak_ebpf_m7_2h_mixed import SoakConfig, run_mixed_soak
    proxy = make_proxy(tmp_path, mode)
    dest = tmp_path / "report.json"
    cfg = SoakConfig(
        duration_s=2.8 if mode == "degraded_after_rotation" else 0.6,
        sample_interval_s=.2, json_out=str(dest), require_collector_pid=False,
        proxy_cmd_builder=lambda state, target: [sys.executable, "-B", str(proxy), state, target],
        storage_evidence_for_fixture=True,
    )
    rc = asyncio.run(run_mixed_soak(cfg))
    doc = json.loads(dest.read_text())
    if reason is None:
        assert rc == 0, doc["failure_reasons"]
        assert doc["qualification_passed"]
        evidence = Path(doc["storage_evidence"]["path"])
        assert (evidence / COMPLETION_NAME).stat().st_mode & 0o777 == 0o600
        assert (evidence / "telemetry.db").exists()
        assert evidence.stat().st_mode & 0o777 == 0o700
    else:
        assert rc == 1 and not doc["qualification_passed"]
        assert any(reason in detail for detail in doc["failure_reasons"]), doc["failure_reasons"]


@pytest.mark.parametrize("lifecycle,mode,reason", [
    ("session_start", "omit", "missing session_start"),
    ("session_start", "double", "duplicate session_start"),
    ("ebpf_ready", "omit", "RPC outside the ready workload interval"),
    ("ebpf_ready", "double", "duplicate ebpf_ready"),
    ("closure", "double", "duplicate closure"),
    ("closure", "early", "RPC outside the ready workload interval"),
    ("session_end", "omit", "missing session_end"),
    ("session_end", "double", "duplicate session_end"),
])
def test_persisted_lifecycle_rejects_missing_or_ordered_twice(tmp_path, lifecycle, mode, reason):
    store, archive, output = new_store(tmp_path)
    if (lifecycle, mode) != ("session_start", "omit"):
        assert store.record(evt("session_start"))
    if (lifecycle, mode) == ("session_start", "double"):
        assert store.record(evt("session_start"))
    ready = evt("os_tracing", {"backend": "ebpf", "reason": "ebpf_ready", **IDENTITY})
    if (lifecycle, mode) != ("ebpf_ready", "omit"):
        assert store.record(ready)
    if (lifecycle, mode) == ("ebpf_ready", "double"):
        assert store.record(ready)
    if (lifecycle, mode) == ("closure", "early"):
        assert store.record(evt("os_tracing", closure()))
    submit_work(store)
    if (lifecycle, mode) != ("closure", "early"):
        assert store.record(evt("os_tracing", closure()))
    if (lifecycle, mode) == ("closure", "double"):
        assert store.record(evt("os_tracing", closure()))
    if (lifecycle, mode) != ("session_end", "omit"):
        assert store.record(evt("session_end"))
    if (lifecycle, mode) == ("session_end", "double"):
        assert store.record(evt("session_end"))
    finish(store, archive)
    with pytest.raises(reader.EvidenceError, match=reason):
        read_all(store, output)


def test_real_proxy_publishes_seal_after_writer_shutdown(tmp_path, monkeypatch):
    """Actual proxy and workload; substitute the eBPF monitor at its Python boundary."""
    import asyncio
    import sys

    from mcp_behave import ebpf, wrap
    from tests.test_protocol_ordering import Output, line

    class SyntheticMonitor:
        historical_coverage_degraded = False

        def __init__(self, session_id, server_id, on_event_fn, **_callbacks):
            self.sid, self.server_id, self.emit = session_id, server_id, on_event_fn

        def prepare_barrier_command(self, command):
            return command

        async def start_and_release(self, *, barrier_proc, timeout):
            self.pid = barrier_proc.pid
            self.emit(BehavioralEvent(event="file_open", source="ebpf", pid=self.pid))

        def get_health(self):
            return dict(closure(), session_id=self.sid, target_pid=self.pid)

        async def stop(self):
            return self.get_health()

    monkeypatch.setattr(ebpf, "EbpfWrapMonitor", SyntheticMonitor)
    target = tmp_path / "reply.py"
    target.write_text(
        "import json, sys\n"
        "for raw in sys.stdin:\n"
        "  msg = json.loads(raw)\n"
        "  if 'id' in msg:\n"
        "    print(json.dumps({'jsonrpc':'2.0','id':msg['id'],'result':{}}), flush=True)\n"
    )
    out_dir = tmp_path / "evidence"
    out_dir.mkdir(mode=0o700)

    async def run():
        inp = asyncio.StreamReader()
        out = Output()
        task = asyncio.create_task(wrap.run_proxy(
            [sys.executable, str(target)], tracer="ebpf", enable_reverify=False,
            state_dir=str(tmp_path / "state"), stdin_reader_override=inp, stdout_writer_override=out,
            qualification_evidence=(str(out_dir), NONCE),
        ))
        try:
            inp.feed_data(line({"id": 41, "method": "tools/call", "params": {"name": "file_rw", "arguments": {}}}))
            assert (await asyncio.wait_for(out.responses.get(), 3))["id"] == 41
            assert not (out_dir / COMPLETION_NAME).exists()
        finally:
            inp.feed_eof()
            assert await asyncio.wait_for(task, 6) == 0

    asyncio.run(run())
    document = json.loads((out_dir / COMPLETION_NAME).read_text())
    identity = {key: document[key] for key in reader.IDENTITY_FIELDS}
    seal = reader.read_completion(out_dir, NONCE, document["session_id"], identity)
    assert seal["producers_closed"] and seal["storage"]["final_drain_finished"]
    records = [json.loads(row) for row in (out_dir / seal["segments"][0]["name"]).read_text().splitlines()]
    assert [row.get("kind") for row in records][-2:] == ["os_tracing", "session_end"]
    assert seal["storage"]["sqlite_committed"] == len(records)


def test_writer_termination_without_drain_is_incomplete(tmp_path, monkeypatch):
    finish_early = threading.Event()

    def early_exit(_):
        assert finish_early.wait(4)

    monkeypatch.setattr(TelemetryStore, "_writer_loop", early_exit)
    store, archive, output = new_store(tmp_path)
    try:
        assert store.record(evt("queued"))
    finally:
        finish_early.set()
    health = finish(store, archive)
    assert health["writer_terminated"] is True and health["outstanding"] == 1
    assert health["final_drain_finished"] is False
    with pytest.raises(reader.EvidenceError, match="storage completion is incomplete"):
        reader.read_completion(output, NONCE, SID, IDENTITY)


def test_live_reader_retries_transient_contention(tmp_path, monkeypatch):
    store = TelemetryStore(SID, "fixture", tmp_path)
    submit_start(store)
    submit_work(store)
    submit_end(store)
    store.close()
    live = reader.LiveEvidence(store.db_file)
    open_db = reader._read_only
    calls = 0

    def sometimes_busy(path):
        nonlocal calls
        calls += 1
        if calls < 3:
            raise sqlite3.OperationalError("database is locked")
        return open_db(path)

    monkeypatch.setattr(reader, "_read_only", sometimes_busy)
    try:
        assert live.poll() is None
        assert live.poll() is None
        assert live.cursor == 0
        assert len(live.poll()) == 8
        assert live.cursor == 8 and live.busy_polls == 2
        assert live.poll() == []
        with closing(sqlite3.connect(store.db_file, timeout=.1)) as db:
            assert db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0] == 0
    finally:
        live.close()
