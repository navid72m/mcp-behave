"""Deterministic ownership tests for the qualification-only SQLite reader."""
import asyncio
from contextlib import closing
from functools import wraps
import json
import sqlite3
import sys
import threading
import time
from types import SimpleNamespace

import pytest

from benchmarks import _m7_storage_evidence as reader


def async_case(function):
    @wraps(function)
    def run(*args, **kwargs):
        asyncio.run(function(*args, **kwargs))
    return run


@pytest.fixture
def database(tmp_path):
    path = tmp_path / "telemetry.db"
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("PRAGMA journal_mode=WAL")
        db.execute(
            "CREATE TABLE events(id INTEGER PRIMARY KEY AUTOINCREMENT, "
            "session_id TEXT, kind TEXT, payload_json TEXT)"
        )
        append(db, 1, 2)
    path.chmod(0o600)
    return path


def append(db, *values):
    db.executemany("INSERT INTO events(session_id, kind, payload_json) VALUES ('sid', 'event', ?)",
                   [(json.dumps({"number": value}),) for value in values])


def numbers(records):
    return [row["payload"]["number"] for row in records]


async def until(condition):
    async def wait():
        while not condition():
            await asyncio.sleep(.001)

    await asyncio.wait_for(wait(), 3)


class Gate:
    def __init__(self):
        self.entered = threading.Event()
        self.release = threading.Event()
        self.calls = 0

    def hold(self):
        self.calls += 1
        if not self.entered.is_set():
            self.entered.set()
            assert self.release.wait(5)


@async_case
async def test_normal_poll_commits_only_after_inspection(database):
    live = reader.LiveEvidence(database)
    worker = reader.AsyncLiveEvidence(live)
    received = []

    def inspect(rows):
        received.extend(numbers(rows))
        assert live.cursor == 0 and live.rows == 0

    loop = asyncio.get_running_loop()
    started = loop.time()
    try:
        assert numbers(await worker.poll(inspect)) == [1, 2]
        assert loop.time() - started < reader.POLL_DEADLINE
        assert received == [1, 2] and live.cursor == live.rows == 2
        assert worker.deadline_misses == worker.recoveries == 0
        assert await worker.poll(lambda rows: received.extend(numbers(rows))) == []
        assert received == [1, 2]
    finally:
        await worker.close()
    assert worker.worker_stopped and live.fd is None


@pytest.mark.parametrize("completion", [.816198, 1.999999, 2.0, 2.000001])
@async_case
async def test_observed_empty_poll_recovers_only_before_absolute_deadline(database, monkeypatch, completion):
    live = reader.LiveEvidence(database)
    assert numbers(live.poll()) == [1, 2]
    worker = reader.AsyncLiveEvidence(live)
    now = 0.0
    steps = iter([(0.4, False), (.566596, True)])

    async def wait(futures, *, timeout):
        nonlocal now
        now, deliver = next(steps)
        if deliver:
            return await asyncio.wait(futures, timeout=1)
        return set(), futures

    with monkeypatch.context() as simulation:
        simulation.setattr(reader, "asyncio", SimpleNamespace(
            get_running_loop=lambda: SimpleNamespace(time=lambda: now),
            wait=wait, wrap_future=asyncio.wrap_future,
        ))
        try:
            assert await worker.poll(lambda rows: None) == []
            assert worker.unavailable_since == 0.0 and worker.deadline_misses == 1
            assert worker.recoveries == 0 and live.cursor == 2
            with closing(sqlite3.connect(database)) as writer, writer:
                append(writer, *range(3, 303))
            now += worker.next_poll_delay()
            assert now == pytest.approx(.766596)
            steps = iter([(completion, True)] if completion < now + .4 else
                         [(now + .4, False), (completion, True)])
            inspection = []
            if completion < 2.0:
                result = await worker.poll(lambda rows: inspection.extend(numbers(rows)))
                assert numbers(result) == inspection == list(range(3, 303))
                assert live.cursor == live.rows == 302
                assert worker.unavailable_since is None and worker.recoveries == 1
            else:
                with pytest.raises(reader.EvidenceError, match="polling deadline exceeded"):
                    await worker.poll(lambda rows: inspection.extend(numbers(rows)))
                assert worker.failed and worker.recoveries == 0
                assert live.cursor == live.rows == 2 and inspection == []
        finally:
            simulation.undo()
            await worker.close()


@pytest.mark.parametrize("batch_size", [1024, 1025])
@async_case
async def test_recovery_keeps_existing_backlog_limit(database, batch_size):
    live = reader.LiveEvidence(database)
    assert numbers(live.poll()) == [1, 2]
    worker = reader.AsyncLiveEvidence(live)
    with closing(sqlite3.connect(database)) as writer, writer:
        append(writer, *range(3, 3 + batch_size))
    # Enter the same recovery state without delaying a real writer or reader.
    worker.unavailable_since = asyncio.get_running_loop().time()
    inspected = []
    try:
        if batch_size == 1024:
            assert len(await worker.poll(inspected.extend)) == len(inspected) == 1024
            assert worker.recoveries == 1
        else:
            with pytest.raises(reader.EvidenceError, match="backlog exceeded one poll"):
                await worker.poll(inspected.extend)
            assert worker.failed and worker.recoveries == 0
            assert live.cursor == live.rows == 2 and inspected == []
    finally:
        await worker.close()


@async_case
@pytest.mark.parametrize("stage", ["scheduled", "decoding"])
async def test_delayed_poll_recovers_without_overlap_or_uninspected_rows(database, monkeypatch, stage):
    gate = Gate()
    live = reader.LiveEvidence(database)
    worker = reader.AsyncLiveEvidence(live)
    received = []
    fd_at_commit = []
    if stage == "scheduled":
        original = live.read_batch

        def read(stop):
            gate.hold()
            return original(stop)

        monkeypatch.setattr(live, "read_batch", read)
    else:
        original = reader.decode

        def decode(line):
            gate.hold()
            return original(line)

        monkeypatch.setattr(reader, "decode", decode)

    def inspect(records):
        fd_at_commit.append(live.cursor)
        received.extend(numbers(records))

    poll = asyncio.create_task(worker.poll(inspect))
    try:
        await until(gate.entered.is_set)
        await until(lambda: worker.deadline_misses == 1)
        assert not poll.done() and worker.unavailable_since is not None
        assert live.cursor == live.rows == live.busy_polls == 0
        if stage == "scheduled":
            assert live.queries == 0
        with pytest.raises(reader.EvidenceError, match="already in flight"):
            await worker.poll(inspect)
        assert gate.calls == 1
        if stage == "decoding":
            # Decoding occurs after the read transaction has closed.
            with closing(sqlite3.connect(database, timeout=.1)) as writer, writer:
                append(writer, 3, 4)
                writer.commit()
                assert writer.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0] == 0
        gate.release.set()
        assert numbers(await poll) == [1, 2]
        assert worker.recoveries == 1 and worker.unavailable_since is None
        if stage == "decoding":
            assert numbers(await worker.poll(inspect)) == [3, 4]
            assert fd_at_commit == [0, 2] and received == [1, 2, 3, 4]
        else:
            assert fd_at_commit == [0] and received == [1, 2]
        assert live.cursor == live.rows == len(received)
    finally:
        gate.release.set()
        await worker.close()
        await asyncio.gather(poll, return_exceptions=True)


@async_case
async def test_persistent_stall_expires_and_late_snapshot_cannot_advance(database, monkeypatch):
    live = reader.LiveEvidence(database)
    worker = reader.AsyncLiveEvidence(live)
    read = live.read_batch
    gate = Gate()
    inspected = []

    def hold_snapshot(stop):
        batch = read(stop)
        gate.hold()
        return batch

    monkeypatch.setattr(live, "read_batch", hold_snapshot)
    started = asyncio.get_running_loop().time()
    poll = asyncio.create_task(worker.poll(inspected.extend))
    try:
        await until(gate.entered.is_set)
        with pytest.raises(reader.EvidenceError, match="unavailable: polling deadline exceeded"):
            await poll
        elapsed = asyncio.get_running_loop().time() - started
        assert reader.UNAVAILABLE_LIMIT <= elapsed < reader.UNAVAILABLE_LIMIT + .35
        assert worker.failed and worker.deadline_misses == 1 and worker.recoveries == 0
        assert live.cursor == live.rows == 0 and inspected == []
        with pytest.raises(reader.EvidenceError, match="terminal"):
            await worker.poll(inspected.extend)
        with pytest.raises(reader.EvidenceError, match="did not stop before cleanup deadline"):
            await worker.close()
        assert not worker.worker_stopped and live.fd is not None
    finally:
        gate.release.set()
        await until(lambda: worker.worker_stopped)
        with pytest.raises(reader.EvidenceError, match="did not stop before cleanup deadline"):
            await worker.close()
        await asyncio.gather(poll, return_exceptions=True)
    assert worker.failed and live.fd is None and live.cursor == live.rows == 0 and inspected == []


@async_case
@pytest.mark.parametrize("damage,pattern", [("malformed", "malformed JSON"), ("gap", "sequence is incomplete")])
async def test_recovered_batch_must_be_contiguous_and_decodable(database, monkeypatch, damage, pattern):
    live = reader.LiveEvidence(database)
    worker = reader.AsyncLiveEvidence(live)
    gate = Gate()
    read = live.read_batch
    inspected = []

    def delayed(stop):
        gate.hold()
        return read(stop)

    try:
        await worker.poll(inspected.extend)
        with closing(sqlite3.connect(database)) as writer, writer:
            append(writer, 3, 4, 5)
            if damage == "gap":
                writer.execute("DELETE FROM events WHERE id=4")
            else:
                writer.execute("UPDATE events SET payload_json='{' WHERE id=4")
        monkeypatch.setattr(live, "read_batch", delayed)
        poll = asyncio.create_task(worker.poll(inspected.extend))
        try:
            await until(gate.entered.is_set)
            await until(lambda: worker.deadline_misses == 1)
            gate.release.set()
            with pytest.raises(reader.EvidenceError, match=pattern):
                await poll
        finally:
            gate.release.set()
            await asyncio.gather(poll, return_exceptions=True)
        assert worker.failed and worker.recoveries == 0
        assert live.cursor == live.rows == 2 and numbers(inspected) == [1, 2]
    finally:
        await worker.close()


@async_case
async def test_retryable_busy_and_later_deadline_share_one_availability_window(database, monkeypatch):
    live = reader.LiveEvidence(database)
    worker = reader.AsyncLiveEvidence(live)
    real_open = reader._read_only
    calls = 0
    gate = Gate()

    def open_db(path):
        nonlocal calls
        calls += 1
        if calls < 3:
            raise sqlite3.OperationalError("database is locked")
        gate.hold()
        return real_open(path)

    monkeypatch.setattr(reader, "_read_only", open_db)
    inspected = []
    try:
        assert await worker.poll(inspected.extend) is None
        since = worker.unavailable_since
        await asyncio.sleep(worker.next_poll_delay())
        assert await worker.poll(inspected.extend) is None
        assert worker.unavailable_since == since and live.busy_polls == 2
        poll = asyncio.create_task(worker.poll(inspected.extend))
        try:
            await until(gate.entered.is_set)
            await until(lambda: worker.deadline_misses == 1)
            assert worker.unavailable_since == since
            with pytest.raises(reader.EvidenceError, match="unavailable: polling deadline exceeded"):
                await poll
            assert asyncio.get_running_loop().time() - since < reader.UNAVAILABLE_LIMIT + .3
        finally:
            gate.release.set()
            await asyncio.gather(poll, return_exceptions=True)
        assert worker.failed and worker.recoveries == 0 and live.cursor == 0 and inspected == []
    finally:
        await worker.close()


@async_case
@pytest.mark.parametrize("cancel_poll", [False, True])
async def test_shutdown_accounts_for_pending_worker(database, monkeypatch, cancel_poll):
    live = reader.LiveEvidence(database)
    worker = reader.AsyncLiveEvidence(live)
    read = live.read_batch
    gate = Gate()
    inspected = []

    def hold_snapshot(stop):
        batch = read(stop)
        gate.hold()
        return batch

    monkeypatch.setattr(live, "read_batch", hold_snapshot)
    poll = asyncio.create_task(worker.poll(inspected.extend))
    await until(gate.entered.is_set)
    try:
        if cancel_poll:
            poll.cancel()
            with pytest.raises(asyncio.CancelledError):
                await poll
        cleanup = asyncio.create_task(worker.close())
        await until(worker._stop.is_set)
        assert not worker.worker_stopped and not cleanup.done() and live.fd is not None
        gate.release.set()
        await cleanup
        if not cancel_poll:
            with pytest.raises(reader.EvidenceError, match="stopped before inspection"):
                await poll
        assert worker.worker_stopped and live.fd is None and worker.failed
        assert live.cursor == live.rows == 0 and inspected == []
    finally:
        gate.release.set()
        await worker.close()
        await asyncio.gather(poll, return_exceptions=True)


@async_case
@pytest.mark.parametrize("worker_error", [False, True])
async def test_reader_and_inspection_errors_remain_terminal(database, monkeypatch, worker_error):
    live = reader.LiveEvidence(database)
    worker = reader.AsyncLiveEvidence(live)
    if worker_error:
        def fail_open(path):
            raise sqlite3.OperationalError("I/O failure")
        monkeypatch.setattr(reader, "_read_only", fail_open)

    def fail_inspection(records):
        raise reader.EvidenceError("unhealthy evidence")

    try:
        with pytest.raises(reader.EvidenceError, match="live SQLite read failed" if worker_error else "unhealthy evidence"):
            await worker.poll(fail_inspection)
        assert live.cursor == live.rows == 0 and worker.failed
        with pytest.raises(reader.EvidenceError, match="terminal"):
            await worker.poll(lambda rows: None)
    finally:
        await worker.close()


@async_case
async def test_harness_reconciles_after_recovering_a_workload_batch(tmp_path, monkeypatch):
    from benchmarks import soak_ebpf_m7_2h_mixed as harness
    from tests.test_m7_storage_qualification import make_proxy

    proxy = make_proxy(tmp_path, "complete")
    dest = tmp_path / "report.json"
    gate = Gate()
    controllers = []
    read = reader.LiveEvidence.read_batch

    def delay_workload_batch(self, stop):
        batch = read(self, stop)
        if batch is not None and not gate.entered.is_set() and any(
            row["kind"] == "protocol_request" and row["payload"].get("method") == "tools/call"
            for row in batch.records
        ):
            gate.hold()
        return batch

    class TrackedReader(reader.AsyncLiveEvidence):
        def __init__(self, live):
            super().__init__(live)
            controllers.append(self)

    monkeypatch.setattr(reader.LiveEvidence, "read_batch", delay_workload_batch)
    monkeypatch.setattr(harness, "AsyncLiveEvidence", TrackedReader)
    config = harness.SoakConfig(
        duration_s=1.6, json_out=str(dest), require_collector_pid=False,
        proxy_cmd_builder=lambda state, target: [sys.executable, "-B", str(proxy), state, target],
        storage_evidence_for_fixture=True,
    )
    task = asyncio.create_task(harness.run_mixed_soak(config))
    try:
        await until(gate.entered.is_set)
        await until(lambda: controllers[0].deadline_misses == 1)
    finally:
        gate.release.set()
        await task
    report = json.loads(dest.read_text())
    assert task.result() == 0 and report["qualification_passed"], report["failure_reasons"]
    storage = report["storage_evidence"]
    assert storage["live_deadline_misses"] == storage["live_recoveries"] == 1
    assert storage["live_worker_stopped"] is True and storage["live_busy_polls"] == 0
    assert storage["completion"]["complete"] is True and report["session_end"]["exit_code"] == 0


@async_case
async def test_rpc_progress_deadline_interrupts_pending_poll(tmp_path, monkeypatch):
    from benchmarks import soak_ebpf_m7_2h_mixed as harness
    from tests.test_m7_storage_qualification import make_proxy

    proxy = make_proxy(tmp_path, "complete")
    dest = tmp_path / "report.json"
    gate = Gate()
    controllers = []
    last_ack = None
    stalled = None
    read = reader.LiveEvidence.read_batch

    class ObservedWorker(reader.AsyncLiveEvidence):
        def __init__(self, live):
            super().__init__(live)
            controllers.append(self)

        async def poll(self, inspect):
            nonlocal last_ack
            result = await super().poll(inspect)
            if last_ack is None and result and any(
                row["kind"] == "protocol_request" and row["payload"].get("method") == "tools/call"
                for row in result
            ):
                last_ack = time.monotonic()
            return result

    def suppress_progress(live, stop):
        nonlocal stalled
        if last_ack is None:
            return read(live, stop)
        if time.monotonic() - last_ack >= 2.35:
            stalled = time.monotonic()
            gate.hold()
            return read(live, stop)
        return reader.LiveBatch(live.cursor, live.watermark, [], 0)

    monkeypatch.setattr(reader.LiveEvidence, "read_batch", suppress_progress)
    monkeypatch.setattr(harness, "AsyncLiveEvidence", ObservedWorker)
    config = harness.SoakConfig(
        duration_s=5.0, json_out=str(dest), require_collector_pid=False,
        proxy_cmd_builder=lambda state, target: [sys.executable, "-B", str(proxy), state, target],
        storage_evidence_for_fixture=True,
    )
    task = asyncio.create_task(harness.run_mixed_soak(config))
    try:
        assert await asyncio.to_thread(gate.entered.wait, 5)
        await until(lambda: controllers[0].failed)
        assert last_ack is not None and stalled is not None
        assert 2.95 <= time.monotonic() - last_ack < 3.6
        assert time.monotonic() - stalled < reader.UNAVAILABLE_LIMIT
        committed = controllers[0].live.cursor
    finally:
        gate.release.set()
        await task
    report = json.loads(dest.read_text())
    assert task.result() == 1 and not report["qualification_passed"]
    assert report["ok_calls"] > 0
    assert any("stopped progressing during RPC activity" in reason for reason in report["failure_reasons"])
    assert report["storage_evidence"]["live_worker_stopped"]
    assert report["storage_evidence"]["completion"] is None
    assert controllers[0].live.cursor == committed


@pytest.mark.parametrize("action", ["cancel", "stop"])
@async_case
async def test_queued_terminal_request_prevents_staged_inspection_commit(database, action):
    live = reader.LiveEvidence(database)
    worker = reader.AsyncLiveEvidence(live)
    committed = []
    loop = asyncio.get_running_loop()

    def inspect(records):
        staged = numbers(records)
        task = asyncio.current_task()
        loop.call_soon(task.cancel if action == "cancel" else worker.stop)
        return lambda: committed.extend(staged)

    try:
        with pytest.raises(asyncio.CancelledError if action == "cancel" else reader.EvidenceError):
            await asyncio.create_task(worker.poll(inspect))
        assert committed == [] and live.cursor == live.rows == live.queries == 0 and worker.failed
    finally:
        await worker.close()


@async_case
async def test_recheck_rejects_partially_valid_mutated_batch(database):
    live = reader.LiveEvidence(database)
    worker = reader.AsyncLiveEvidence(live)
    committed = []

    def inspect(records):
        staged = numbers(records)
        records[1]["id"] = records[0]["id"]
        return lambda: committed.extend(staged)

    try:
        with pytest.raises(reader.EvidenceError, match="noncontiguous"):
            await worker.poll(inspect)
        assert committed == [] and live.cursor == live.watermark == live.rows == live.queries == 0
    finally:
        await worker.close()


@pytest.mark.parametrize("observed,accepted", [(0.399999, True), (0.400001, False)])
@async_case
async def test_cleanup_observation_boundary(database, monkeypatch, observed, accepted):
    from types import SimpleNamespace

    live = reader.LiveEvidence(database)
    worker = reader.AsyncLiveEvidence(live)
    clock = 0.0
    real_wait = asyncio.wait

    async def wait(futures, *, timeout):
        result = await real_wait(futures, timeout=2)
        await until(lambda: not worker._thread.is_alive())
        assert timeout == reader.POLL_DEADLINE
        nonlocal clock
        clock = observed
        return result

    monkeypatch.setattr(reader, "asyncio", SimpleNamespace(
        get_running_loop=lambda: SimpleNamespace(time=lambda: clock), wait=wait,
    ))
    if accepted:
        await worker.close()
        assert not worker.failed
    else:
        with pytest.raises(reader.EvidenceError, match="cleanup deadline"):
            await worker.close()
        assert worker.failed
    assert worker.worker_stopped


@async_case
async def test_cleanup_samples_deadline_after_observing_thread_exit(database, monkeypatch):
    from types import SimpleNamespace

    worker = reader.AsyncLiveEvidence(reader.LiveEvidence(database))
    clock = 0.0
    real_wait = asyncio.wait
    is_alive = worker._thread.is_alive

    async def wait(futures, *, timeout):
        result = await real_wait(futures, timeout=2)
        await until(lambda: not is_alive())
        return result

    observations = 0

    def observe_exit():
        nonlocal clock, observations
        observations += 1
        # The loop first sees the stopped thread. Observation can still be
        # delayed at the final termination check before accepting cleanup.
        if observations == 2:
            clock = reader.POLL_DEADLINE + .000001
        return is_alive()

    worker.stop()
    await until(lambda: not is_alive())
    monkeypatch.setattr(worker._thread, "is_alive", observe_exit)
    monkeypatch.setattr(reader, "asyncio", SimpleNamespace(
        get_running_loop=lambda: SimpleNamespace(time=lambda: clock), wait=wait,
    ))
    with pytest.raises(reader.EvidenceError, match="cleanup deadline"):
        await worker.close()
    assert worker.failed and worker.worker_stopped


@async_case
@pytest.mark.parametrize("queued", [False, True])
async def test_nested_inspection_mutation_invalidates_batch(database, monkeypatch, queued):
    live = reader.LiveEvidence(database)
    read = live.read_batch
    live_payload = {"detail": [{"status": "active"}]}

    def nested(stop):
        batch = read(stop)
        batch.records[-1]["payload"] = live_payload
        return batch

    monkeypatch.setattr(live, "read_batch", nested)
    worker = reader.AsyncLiveEvidence(live)
    loop = asyncio.get_running_loop()
    committed = []
    rejected = []

    def inspect(rows):
        detail = rows[-1]["payload"]["detail"]

        def mutate():
            for write in (lambda: detail.append({}), lambda: detail[0].update(status="failed")):
                with pytest.raises(reader.EvidenceError, match="read-only"):
                    write()
                rejected.append(True)

        if queued:
            loop.call_soon(mutate)
        else:
            mutate()
        assert detail[0]["status"] == "active"
        return lambda: committed.append(True)

    try:
        with pytest.raises(reader.EvidenceError, match="changed before acknowledgment"):
            await worker.poll(inspect)
        assert rejected == [True, True] and not committed and live.cursor == 0
        assert live_payload == {"detail": [{"status": "active"}]}
        with pytest.raises(reader.EvidenceError, match="terminal"):
            await worker.poll(inspect)
    finally:
        await worker.close()


@async_case
async def test_acknowledged_inspection_has_no_alias_to_returned_or_later_batches(database, monkeypatch):
    live = reader.LiveEvidence(database)
    read = live.read_batch
    shared = {"detail": [{"status": "first"}]}
    acknowledged = []

    def with_shared_payload(stop):
        batch = read(stop)
        batch.records[-1]["payload"] = shared
        return batch

    def inspect(rows):
        detail = rows[-1]["payload"]["detail"]
        return lambda: acknowledged.append(detail)

    monkeypatch.setattr(live, "read_batch", with_shared_payload)
    worker = reader.AsyncLiveEvidence(live)
    try:
        returned = await worker.poll(inspect)
        returned[-1]["payload"]["detail"][0]["status"] = "caller edit"
        with pytest.raises(reader.EvidenceError, match="read-only"):
            acknowledged[0][0]["status"] = "forbidden"
        shared["detail"][0]["status"] = "second"
        with closing(sqlite3.connect(database)) as conn, conn:
            append(conn, 3)
        await worker.poll(inspect)
        assert [detail[0]["status"] for detail in acknowledged] == ["first", "second"]
        assert live.cursor == live.rows == 3 and not worker.failed
    finally:
        await worker.close()


@async_case
@pytest.mark.parametrize("replacement", [[True], [1.0], (1,), [2]])
async def test_transport_value_change_at_commit_is_rejected(database, monkeypatch, replacement):
    live = reader.LiveEvidence(database)
    read = live.read_batch
    source = {"detail": [1]}

    def nested(stop):
        batch = read(stop)
        batch.records[-1]["payload"] = source
        return batch

    def inspect(rows):
        assert list(rows[-1]["payload"]["detail"]) == [1]
        asyncio.get_running_loop().call_soon(source.__setitem__, "detail", replacement)

    monkeypatch.setattr(live, "read_batch", nested)
    worker = reader.AsyncLiveEvidence(live)
    try:
        with pytest.raises(reader.EvidenceError, match="changed before acknowledgment"):
            await worker.poll(inspect)
        assert worker.failed and live.cursor == live.rows == 0
    finally:
        await worker.close()


@async_case
@pytest.mark.parametrize("mode", ["shadow_get", "queued_shadow_get", "vars_alias"])
async def test_inspection_accessors_and_backing_references_cannot_change(database, mode):
    with closing(sqlite3.connect(database)) as conn, conn:
        conn.execute("UPDATE events SET payload_json=? WHERE id=2",
                     (json.dumps({"detail": [{"status": "failed"}]}),))
    live = reader.LiveEvidence(database)
    worker = reader.AsyncLiveEvidence(live)
    committed = []
    rejected = []

    def inspect(records):
        detail = records[-1]["payload"]["detail"]
        leaf = detail[0]
        if mode == "vars_alias":
            # Neither array nor object exposes a writable instance dictionary.
            with pytest.raises(TypeError):
                vars(detail)
            vars(leaf)
        elif mode == "queued_shadow_get":
            def shadow():
                with pytest.raises(reader.EvidenceError, match="read-only"):
                    leaf.get = {"status": "active"}.get
                rejected.append(leaf.get("status"))

            asyncio.get_running_loop().call_soon(shadow)
        else:
            leaf.get = {"status": "active"}.get
        return lambda: committed.append(leaf.get("status"))

    try:
        expected = TypeError if mode == "vars_alias" else reader.EvidenceError
        with pytest.raises(expected):
            await worker.poll(inspect)
        assert rejected == (["failed"] if mode == "queued_shadow_get" else [])
        assert not committed and live.cursor == live.rows == live.queries == 0 and worker.failed
        with pytest.raises(reader.EvidenceError, match="terminal"):
            await worker.poll(inspect)
    finally:
        await worker.close()
