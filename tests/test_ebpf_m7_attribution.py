"""Milestone 7 Phase C unit tests for AttributionEngine overlapping-evicted-call invariant."""

from mcp_behave.attribution import AttributionEngine
from mcp_behave.events import (
    BehavioralEvent,
    EVIDENCE_TIER_CORRELATED,
    EVIDENCE_TIER_OBSERVED,
    EVENT_FILE_OPEN,
)


def test_overlapping_evicted_call_downgrades_to_correlated():
    """If an active/retained call overlaps obs_mono <= _evicted_before_mono, mark correlated."""
    import time
    now_wall = time.time()
    eng = AttributionEngine(server_id="test_srv", max_completed_calls=2)

    # Long-running active call started at mono=10.0
    eng.on_tool_call_start("r_long", "long_tool", now_wall - 5.0, start_mono=10.0)

    # 3 short calls that finish before mono=20.0 -> first one (t=11..12) gets evicted
    for i in range(3):
        rid = f"r_{i}"
        eng.on_tool_call_start(rid, f"short_{i}", now_wall - 4.0 + i * 0.1, start_mono=11.0 + i * 2.0)
        eng.on_tool_call_end(rid, now_wall - 3.95 + i * 0.1, end_mono=12.0 + i * 2.0)

    assert eng.evicted_completed_calls == 1
    assert eng._evicted_before_mono == 12.0

    # OS event at obs_mono=11.5 overlaps 'long_tool' (start=10.0) AND <= _evicted_before_mono (12.0)
    ev = BehavioralEvent(
        event=EVENT_FILE_OPEN,
        session_id="s1",
        target="/tmp/a.txt",
        extra={"monotonic_ts": 11.5},
    )
    out_ev, _ = eng.attribute_os_event(ev)
    assert out_ev.current_tool == "long_tool"
    assert out_ev.evidence_tier == EVIDENCE_TIER_CORRELATED
    assert out_ev.payload.get("evicted_overlap_risk") is True
    assert out_ev.payload.get("attribution_incomplete") is True

    # OS event at obs_mono=18.0 (> _evicted_before_mono=12.0) overlapping only 'long_tool' -> OBSERVED
    ev2 = BehavioralEvent(
        event=EVENT_FILE_OPEN,
        session_id="s1",
        target="/tmp/b.txt",
        extra={"monotonic_ts": 18.0},
    )
    out_ev2, _ = eng.attribute_os_event(ev2)
    assert out_ev2.current_tool == "long_tool"
    assert out_ev2.evidence_tier == EVIDENCE_TIER_OBSERVED
    assert "evicted_overlap_risk" not in out_ev2.payload
