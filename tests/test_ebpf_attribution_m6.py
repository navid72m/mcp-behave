"""Deterministic regression tests for Milestone 6 AttributionEngine invariants (all 12 scenarios)."""
from mcp_behave.attribution import AttributionEngine
from mcp_behave.events import (
    BehavioralEvent,
    EVENT_FILE_OPEN,
    EVENT_FILE_WRITE,
    EVIDENCE_TIER_CORRELATED,
    EVIDENCE_TIER_OBSERVED,
)


def _mk_evt(target: str, mono_ts: float, kind: str = EVENT_FILE_WRITE, wall_ts: float = 1000.5) -> BehavioralEvent:
    return BehavioralEvent(
        event=kind,
        target=target,
        timestamp=wall_ts,
        source="ebpf",
        extra={"monotonic_ts": mono_ts},
    )


def test_1_sequential_immediate_telemetry():
    eng = AttributionEngine("srv")
    eng.on_tool_call_start(1, "read_note", 1000.0, {"readOnlyHint": True}, start_mono=10.0)
    evt, viols = eng.attribute_os_event(_mk_evt("/tmp/a.txt", 10.5))
    assert evt.current_tool == "read_note"
    assert evt.evidence_tier == EVIDENCE_TIER_OBSERVED
    assert len(viols) >= 1  # readOnlyHint=True violated by file_write
    eng.on_tool_call_end(1, 1001.0, end_mono=11.0)


def test_2_sequential_delayed_telemetry_while_idle():
    eng = AttributionEngine("srv")
    eng.on_tool_call_start(1, "tool_a", 1000.0, start_mono=10.0)
    eng.on_tool_call_end(1, 1001.0, end_mono=11.0)
    # Delayed event from tool_a arrives while idle
    evt, _ = eng.attribute_os_event(_mk_evt("/tmp/a.txt", 10.5))
    assert evt.current_tool == "tool_a"
    assert evt.request_id == 1
    assert evt.evidence_tier == EVIDENCE_TIER_CORRELATED
    assert evt.payload.get("late_completed_call_attribution") is True


def test_3_delayed_telemetry_arriving_after_next_call_starts():
    eng = AttributionEngine("srv")
    eng.on_tool_call_start(1, "tool_a", 1000.0, start_mono=10.0)
    eng.on_tool_call_end(1, 1001.0, end_mono=11.0)
    eng.on_tool_call_start(2, "tool_b", 1002.0, {"readOnlyHint": True}, start_mono=12.0)
    # Delayed event observed at mono=10.5 (inside tool_a, BEFORE tool_b)
    evt, viols = eng.attribute_os_event(_mk_evt("/tmp/a.txt", 10.5))
    assert evt.current_tool == "tool_a"
    assert evt.request_id == 1
    assert len(viols) == 0  # must NOT contaminate tool_b!


def test_4_and_5_two_and_multiple_overlapping_calls():
    eng = AttributionEngine("srv")
    eng.on_tool_call_start(1, "t1", 1000.0, {"readOnlyHint": True}, start_mono=10.0)
    eng.on_tool_call_start(2, "t2", 1000.1, {"readOnlyHint": True}, start_mono=10.1)
    evt2, viols2 = eng.attribute_os_event(_mk_evt("/tmp/x.txt", 10.5))
    assert evt2.current_tool is None
    assert evt2.payload.get("ambiguous") is True
    assert set(evt2.payload.get("candidate_tools", [])) == {"t1", "t2"}
    assert evt2.evidence_tier == EVIDENCE_TIER_CORRELATED
    assert len(viols2) == 0  # never emit definitive per-tool finding on ambiguous event

    eng.on_tool_call_start(3, "t3", 1000.2, start_mono=10.2)
    evt3, viols3 = eng.attribute_os_event(_mk_evt("/tmp/y.txt", 10.6))
    assert set(evt3.payload.get("candidate_tools", [])) == {"t1", "t2", "t3"}
    assert len(viols3) == 0


def test_6_background_activity_before_active_request():
    eng = AttributionEngine("srv")
    eng.on_tool_call_start(1, "t1", 1005.0, start_mono=15.0)
    # Event observed at mono=12.0 (before t1 started, no completed calls)
    evt, viols = eng.attribute_os_event(_mk_evt("/tmp/bg.txt", 12.0))
    assert evt.current_tool is None
    assert len(viols) == 0


def test_7_and_11_history_eviction_and_late_event_not_misattributed():
    eng = AttributionEngine("srv", max_completed_calls=5)
    for i in range(1, 21):
        eng.on_tool_call_start(i, f"short_{i}", 1000.0 + i, start_mono=float(i * 10))
        eng.on_tool_call_end(i, 1000.5 + i, end_mono=float(i * 10 + 5))

    health = eng.get_attribution_health()
    assert health["completed_calls_retained"] == 5
    assert health["evicted_completed_calls"] == 15

    # Active call Z starts at mono=300.0
    eng.on_tool_call_start(99, "active_z", 1300.0, {"readOnlyHint": True}, start_mono=300.0)
    # Late event from evicted call 1 (mono=12.0) arrives now
    evt, viols = eng.attribute_os_event(_mk_evt("/tmp/old.txt", 12.0, wall_ts=1300.5))
    assert evt.current_tool is None
    assert evt.payload.get("attribution_unknown_reason") == "completed_history_evicted"
    assert eng.get_attribution_health()["history_evicted_late_events"] == 1
    assert len(viols) == 0


def test_8_out_of_order_telemetry():
    eng = AttributionEngine("srv")
    eng.on_tool_call_start(1, "first", 1000.0, start_mono=10.0)
    eng.on_tool_call_end(1, 1001.0, end_mono=11.0)
    eng.on_tool_call_start(2, "second", 1002.0, start_mono=12.0)
    eng.on_tool_call_end(2, 1003.0, end_mono=13.0)

    e_later, _ = eng.attribute_os_event(_mk_evt("/tmp/2.txt", 12.5))
    e_earlier, _ = eng.attribute_os_event(_mk_evt("/tmp/1.txt", 10.5))
    assert e_later.current_tool == "second"
    assert e_earlier.current_tool == "first"


def test_9_and_10_collector_crash_and_recovery_during_active_calls():
    eng = AttributionEngine("srv")
    eng.on_tool_call_start(1, "active_call", 1000.0, start_mono=10.0)
    eng.record_telemetry_loss(None, source="ebpf", reason="collector_crashed", now=1001.0)
    # Recovery happens, call still active -> attribution stays degraded (correlated)
    evt, _ = eng.attribute_os_event(_mk_evt("/tmp/post_rec.txt", 10.8, kind=EVENT_FILE_OPEN))
    assert evt.current_tool == "active_call"
    assert evt.evidence_tier == EVIDENCE_TIER_CORRELATED
    assert evt.payload.get("attribution_incomplete") is True


def test_12_long_running_call_alongside_short_completed_calls():
    eng = AttributionEngine("srv", max_completed_calls=4)
    eng.on_tool_call_start(1000, "long_running", 1000.0, start_mono=10.0)
    for i in range(1, 11):
        eng.on_tool_call_start(i, f"short_{i}", 1000.0 + i, start_mono=10.0 + i)
        eng.on_tool_call_end(i, 1000.5 + i, end_mono=10.5 + i)

    # Long-running call MUST still be in _active_calls (never evicted by completed-call history)
    active_ids = {c.request_id for c in eng.get_active_contexts()}
    assert 1000 in active_ids
    assert eng.get_attribution_health()["completed_calls_retained"] == 4
