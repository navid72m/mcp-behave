"""Reproduce the storage qualification review failures with isolated telemetry."""
import asyncio
from contextlib import closing
import json
from pathlib import Path
import sqlite3
import threading

import pytest

from benchmarks import _m7_storage_evidence as reader
from mcp_behave.bus import EventBus
from mcp_behave.protocol import ProtocolMonitor
from mcp_behave.qualification_storage import EvidenceArchive, PRODUCERS, ProducerEvidence, producers_complete
from mcp_behave.telemetry import TelemetryStore, hash_content
from tests import test_m7_storage_qualification as fixture


@pytest.mark.parametrize("stage", ["callback", "construction"])
def test_actual_pagination_callback_fault_survives_without_record(tmp_path, monkeypatch, stage):
    store = TelemetryStore(fixture.SID, "fixture", tmp_path)
    audit = ProducerEvidence()
    original = store.record
    triggered = []

    def fail_before_admission(event):
        if event.kind == "manifest_baseline" and event.payload["is_partial"]:
            triggered.append(True)
            raise OSError("review pagination fault before admission")
        return original(event)

    if stage == "callback":
        monkeypatch.setattr(store, "record", fail_before_admission)
    else:
        from mcp_behave import manifest

        def faulty_event(*args, **kwargs):
            triggered.append(True)
            raise OSError("review pagination construction fault")

        monkeypatch.setattr(manifest, "BehavioralEvent", faulty_event)

    async def run():
        loop = asyncio.get_running_loop()
        errors = []
        loop.set_exception_handler(lambda _, details: errors.append(details["exception"]))
        monitor = ProtocolMonitor(fixture.SID, "fixture", EventBus(), store, loop=loop,
                                  enable_reverify=False, producer_evidence=audit)
        try:
            tracker = monitor.manifest_tracker
            tracker.pagination_timeout = 0.005
            tracker.handle_tools_list_response(2, {"tools": [{"name": "sample", "inputSchema": {}}],
                                                   "nextCursor": "partial"})
            await asyncio.sleep(.025)
            assert triggered == [True] and len(errors) == 1
        finally:
            monitor.close()
            store.close()
        for name in PRODUCERS:
            audit.close(name)
        proof = audit.snapshot()
        assert proof["manifest"]["faults"] == 1 and proof["manifest"]["outstanding"] == 0
        assert not producers_complete(proof)
        assert store.get_storage_health()["admission_attempts"] == 0

    asyncio.run(run())


def test_late_monitor_record_is_rejected_after_terminal_admission(tmp_path):
    evidence = tmp_path / "evidence"
    evidence.mkdir(mode=0o700)
    archive = EvidenceArchive(evidence, fixture.SID, enforce_terminal=True)
    store = TelemetryStore(fixture.SID, "fixture", tmp_path / "state", evidence_archive=archive)
    fixture.submit_start(store)
    fixture.submit_work(store)
    fixture.submit_end(store)
    assert not store.record(fixture.evt("policy_violation"))
    health = fixture.finish(store, archive)
    assert health["rejected_closed"] == 1
    assert json.loads(store.jsonl_file.read_bytes().splitlines()[-1])["kind"] == "session_end"
    with pytest.raises(reader.EvidenceError, match="storage completion is incomplete"):
        reader.read_completion(evidence, fixture.NONCE, fixture.SID, fixture.IDENTITY)


@pytest.mark.parametrize("event", ["policy_violation", "file_open"])
def test_full_ordered_reader_rejects_late_persisted_record(tmp_path, event):
    store, archive, evidence = fixture.new_store(tmp_path)
    fixture.submit_start(store)
    fixture.submit_work(store)
    fixture.submit_end(store)
    assert store.record(fixture.evt(event, source="ebpf" if event == "file_open" else "monitor"))
    fixture.finish(store, archive)
    with pytest.raises(reader.EvidenceError, match="record persisted after terminal session_end"):
        fixture.read_all(store, evidence)


def test_native_record_between_collector_closure_and_session_end_fails(tmp_path):
    store, archive, evidence = fixture.new_store(tmp_path)
    fixture.submit_start(store)
    fixture.submit_work(store)
    assert store.record(fixture.evt("os_tracing", fixture.closure(2)))
    assert store.record(fixture.evt("file_open", source="ebpf"))
    assert store.record(fixture.evt("session_end"))
    fixture.finish(store, archive)
    with pytest.raises(reader.EvidenceError, match="primary native record persisted after collector closure"):
        fixture.read_all(store, evidence)


@pytest.mark.parametrize("changed,reason", [
    ("status", "response status differs"),
    ("request", "content digest differs"),
    ("response", "content digest differs"),
    ("duplicate", "duplicate or out-of-order"),
    ("reuse", "duplicate client RPC ID"),
])
def test_independent_rpc_transcript_rejects_drift(changed, reason):
    ledger = reader.RpcLedger()
    request = {"method": "tools/call", "params": {"name": "file_rw", "arguments": {}}}
    response = {"result": {"content": [{"text": "success"}]}}
    ledger.capture(41, request, response)
    if changed == "reuse":
        with pytest.raises(reader.EvidenceError, match=reason):
            ledger.capture(41, request, response)
        return
    params = request["params"] if changed != "request" else {"name": "other"}
    req = dict(method="tools/call", tool_name="file_rw", params_hash=hash_content(params))
    res = dict(method="tools/call", tool_name="file_rw", is_error=changed == "status",
               content_hash=hash_content(response["result"] if changed != "response" else {}))
    if changed == "request":
        with pytest.raises(reader.EvidenceError, match=reason):
            ledger.check("protocol_request", 41, req)
        return
    ledger.check("protocol_request", 41, req)
    if changed == "duplicate":
        ledger.check("protocol_response", 41, res)
    with pytest.raises(reader.EvidenceError, match=reason):
        ledger.check("protocol_response", 41, res)


def test_publisher_rejects_source_change_since_archive_start(tmp_path, monkeypatch):
    from mcp_behave import qualification_storage
    store, archive, output = fixture.new_store(tmp_path)
    fixture.submit_start(store)
    fixture.submit_work(store)
    fixture.submit_end(store)
    store.close()
    monkeypatch.setattr(qualification_storage, "source_hashes", lambda: {})
    try:
        with pytest.raises(OSError, match="source provenance changed"):
            archive.publish(fixture.NONCE, fixture.closure(), store.get_storage_health())
    finally:
        archive.close()
    assert not (output / qualification_storage.COMPLETION_NAME).exists()


def test_qualification_database_page_limit_is_enforced(tmp_path, monkeypatch):
    from mcp_behave import qualification_storage
    monkeypatch.setattr(qualification_storage, "DB_MAX_BYTES", 512 * 1024)
    output = tmp_path / "evidence"
    output.mkdir(mode=0o700)
    archive = EvidenceArchive(output, fixture.SID, capacity=True)
    store = TelemetryStore(fixture.SID, "fixture", tmp_path / "state", evidence_archive=archive)
    assert store.record(fixture.evt("large_fixture", {"text": "x" * 800000}))
    health = fixture.finish(store, archive)
    assert health["sqlite_write_failures"] > 0
    assert health["sqlite_committed"] == 0 and health["jsonl_flushed"] == 1
    assert store.db_file.stat().st_size <= 512 * 1024


def test_pinned_reader_cannot_grow_qualification_wal_without_bound(tmp_path, monkeypatch):
    from mcp_behave import qualification_storage
    output = tmp_path / "evidence"
    output.mkdir(mode=0o700)
    archive = EvidenceArchive(output, fixture.SID, capacity=True)
    store = TelemetryStore(fixture.SID, "fixture", tmp_path / "state", evidence_archive=archive)
    assert store.record(fixture.evt("first"))
    fixture.await_true(lambda: store.get_storage_health()["sqlite_committed"] == 1)
    with closing(sqlite3.connect(store.db_file)) as db:
        db.execute("BEGIN")
        db.execute("SELECT id FROM events").fetchall()
        assert store.record(fixture.evt("growth", {"text": "x" * 100000}))
        fixture.await_true(lambda: store.get_storage_health()["sqlite_committed"] == 2)
        wal = Path(str(store.db_file) + "-wal")
        worst = wal.stat().st_size
        assert worst > 4096
        monkeypatch.setattr(qualification_storage, "WAL_RESET_BYTES", 4096)
        assert store.record(fixture.evt("refused"))
        fixture.await_true(lambda: store.get_storage_health()["sqlite_write_failures"] > 0)
        assert wal.stat().st_size == worst
        assert store.get_storage_health()["sqlite_committed"] == 2
    fixture.finish(store, archive)


def test_silent_preadmission_hook_refusal_has_no_receipt(tmp_path, monkeypatch):
    store, archive, _ = fixture.new_store(tmp_path)
    monkeypatch.setattr(store, "record", lambda _: True)
    assert store.record_qualified(fixture.evt("manifest_baseline"))
    health = fixture.finish(store, archive)
    assert health["emission_attempts"] == 1
    assert health["admission_attempts"] == 0
    assert health["unaccounted_emissions"] == 1


def test_closing_producer_while_emission_is_in_flight_is_sticky():
    audit = ProducerEvidence()
    started, release = threading.Event(), threading.Event()

    def emit():
        with audit.operation("manifest"):
            started.set()
            release.wait(5)

    worker = threading.Thread(target=emit)
    worker.start()
    try:
        assert started.wait(5)
        for name in PRODUCERS:
            audit.close(name)
    finally:
        release.set()
        worker.join(timeout=5)
    proof = audit.snapshot()
    assert not worker.is_alive()
    assert proof["manifest"]["outstanding"] == 0
    assert not producers_complete(proof)


def test_rejected_unregistered_producer_cannot_be_hidden():
    audit = ProducerEvidence()
    assert not producers_complete(audit.snapshot())
    with pytest.raises(RuntimeError, match="unregistered qualification producer"):
        with audit.operation("unknown"):
            pytest.fail("unexpected producer operation")
    for name in PRODUCERS:
        audit.close(name)
    assert not producers_complete(audit.snapshot())


def test_pagination_callback_without_affirmative_admission_is_a_fault(tmp_path):
    store = TelemetryStore(fixture.SID, "fixture", tmp_path)
    audit = ProducerEvidence()
    monitor = ProtocolMonitor(fixture.SID, "fixture", EventBus(), store,
                              enable_reverify=False, producer_evidence=audit)
    try:
        tracker = monitor.manifest_tracker
        tracker.on_event_fn = lambda event: None
        tracker._client_pending_tools = [{"name": "fixture", "inputSchema": {}}]
        with pytest.raises(RuntimeError, match="manifest callback did not confirm admission"):
            tracker._finalize_client_partial_manifest()
        assert audit.snapshot()["manifest"]["faults"] == 1
    finally:
        monitor.close()
        store.close()
