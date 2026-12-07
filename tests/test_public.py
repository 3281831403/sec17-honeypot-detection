"""Public acceptance tests for the honeypot classification exercise."""

from __future__ import annotations

import pytest

from honeypot import (
    STAGES,
    apply_decay,
    decide,
    parse_session,
    profile,
    report,
    run_session,
    score_events,
)

POLICY = {
    "weights": {"scan": 40, "shell": 30, "download": 20, "login": 5, "probe": 7},
    "threshold": 50,
    "window": 600,
    "hard_signals": ["shell"],
}
EVENTS = [
    {"ts": 9000, "signal": "login"},
    {"ts": 9500, "signal": "scan"},
    {"ts": 9500, "signal": "probe"},
    {"ts": 9700, "signal": "login"},
    {"ts": 9800, "signal": "download"},
    {"ts": 9800, "signal": "login"},
    {"ts": 9800, "signal": "login"},
]


def session(events=None, policy=None, now=10000, src="203.0.113.9"):
    return {
        "session": {"src": src, "now": now, "events": list(EVENTS if events is None else events)},
        "policy": dict(POLICY if policy is None else policy),
    }


def test_profile_and_parse():
    front = profile()
    assert front["stages"] == ["parse", "score", "decay", "decide", "report"]
    assert front["max_events"] == 64 and front["max_window"] == 86400
    assert front["half_window"] == "floor" and front["threshold"] == "inclusive"

    parsed = parse_session(session())
    assert parsed["stage"] == "parse" and parsed["stages"] == ["parse"]
    assert len(parsed["events"]) == 7
    assert parsed["policy"]["threshold"] == 50 and parsed["policy"]["window"] == 600

    unknown = session(events=[{"ts": 9950, "signal": "xss"}])
    out = run_session(unknown)
    assert out["state"] == "rejected" and out["stage"] == "parse"
    assert out["reason"] == "malformed_session"


def test_score_dedupes_per_second_and_signal():
    scored = score_events(parse_session(session()))
    assert scored["stage"] == "score" and len(scored["scored"]) == 6
    assert scored["raw"] == 82
    pairs = [(item["ts"], item["signal"]) for item in scored["scored"]]
    assert (9800, "download") in pairs and (9800, "login") in pairs


def test_decay_window_and_half():
    decayed = apply_decay(score_events(parse_session(session())))
    assert decayed["stage"] == "decay" and decayed["stages"] == list(STAGES[:3])
    assert decayed["score"] == 53
    assert decayed["excluded"] == 1
    assert len(decayed["entries"]) == 5

    boundary = session(events=[{"ts": 9700, "signal": "login"}])
    assert apply_decay(score_events(parse_session(boundary)))["score"] == 5


def test_decide_threshold_and_floor():
    equal = session(
        events=[{"ts": 9950, "signal": "scan"}],
        policy={"weights": {"scan": 50}, "threshold": 50, "window": 600, "hard_signals": []},
    )
    decided = decide(apply_decay(score_events(parse_session(equal))))
    assert decided["verdict"] == "bot" and decided["reason"] == "threshold"

    probe = session(
        events=[{"ts": 9500, "signal": "probe"}],
        policy={"weights": {"probe": 7}, "threshold": 4, "window": 600, "hard_signals": []},
    )
    decided = decide(apply_decay(score_events(parse_session(probe))))
    assert decided["verdict"] == "human" and decided["score"] == 3


def test_pipeline_and_report():
    out = run_session(session())
    assert out["state"] == "valid" and out["stage"] == "report"
    assert out["stages"] == list(STAGES)
    assert out["verdict"] == "bot" and out["score"] == 53
    record = out["audit"][0]
    assert record["verdict"] == "bot" and record["reason"] == "threshold"
    assert record["signals"] == [["download", 20], ["login", 10], ["probe", 3], ["scan", 20]]
    assert record["hits"] == 5 and record["excluded"] == 1

    hard = session(events=[{"ts": 9950, "signal": "shell"}])
    out = run_session(hard)
    assert out["verdict"] == "bot" and out["reason"] == "hard_signal"