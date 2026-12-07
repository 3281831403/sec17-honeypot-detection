"""Honeypot session classifier: parse, score, decay, decide, report."""

from __future__ import annotations

import re

ERROR = "invalid honeypot session"
STAGES = ("parse", "score", "decay", "decide", "report")
MAX_EVENTS = 64
MAX_WINDOW = 86400
POLICY_KEYS = ("weights", "threshold", "window", "hard_signals")
SESSION_KEYS = ("src", "events", "now")
EVENT_KEYS = ("ts", "signal")
BUNDLE_KEYS = ("session", "policy")
SIGNAL = re.compile(r"^[a-z][a-z0-9_]{0,31}$")
IPV4 = re.compile(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$")

__all__ = (
    "STAGES",
    "profile",
    "parse_session",
    "score_events",
    "apply_decay",
    "decide",
    "report",
    "run_session",
)


def _fail():
    raise ValueError(ERROR)


def _ipv4(value):
    if not isinstance(value, str) or IPV4.match(value) is None:
        _fail()
    parts = value.split(".")
    for part in parts:
        # No leading zeros and every octet sits in the 0-255 range.
        if len(part) > 1 and part[0] == "0":
            _fail()
        if not 0 <= int(part) <= 255:
            _fail()
    return value


def _rejected(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "reason": reason,
        "verdict": None,
        "audit": [],
    }


def profile():
    """Report the stage vocabulary and the scoring defaults."""
    return {
        "stages": list(STAGES),
        "max_events": MAX_EVENTS,
        "max_window": MAX_WINDOW,
        "half_window": "floor",
        "threshold": "inclusive",
        "verdicts": ["bot", "human"],
    }


def _policy(policy):
    if not isinstance(policy, dict) or set(policy) != set(POLICY_KEYS):
        _fail()
    weights = policy["weights"]
    threshold = policy["threshold"]
    window = policy["window"]
    hard = policy["hard_signals"]
    if not isinstance(weights, dict) or not 1 <= len(weights) <= 16:
        _fail()
    for name, weight in weights.items():
        if not isinstance(name, str) or not SIGNAL.match(name):
            _fail()
        if not isinstance(weight, int) or isinstance(weight, bool) or not 1 <= weight <= 100:
            _fail()
    if not isinstance(threshold, int) or isinstance(threshold, bool) or not 1 <= threshold <= 1000:
        _fail()
    if not isinstance(window, int) or isinstance(window, bool) or not 60 <= window <= MAX_WINDOW:
        _fail()
    if not isinstance(hard, list) or not all(
        isinstance(item, str) and item in weights for item in hard
    ):
        _fail()
    return {
        "weights": dict(weights),
        "threshold": threshold,
        "window": window,
        "hard_signals": list(hard),
    }


def parse_session(bundle):
    """Validate the session envelope and its events."""
    if not isinstance(bundle, dict) or set(bundle) != set(BUNDLE_KEYS):
        _fail()
    policy = _policy(bundle["policy"])
    session = bundle["session"]
    if not isinstance(session, dict) or set(session) != set(SESSION_KEYS):
        _fail()
    src = session["src"]
    now = session["now"]
    events = session["events"]
    if not isinstance(src, str):
        _fail()
    _ipv4(src)
    if not isinstance(now, int) or isinstance(now, bool) or now < 0:
        _fail()
    if not isinstance(events, list) or not 1 <= len(events) <= MAX_EVENTS:
        _fail()
    parsed = []
    previous = 0
    for spec in events:
        if not isinstance(spec, dict) or set(spec) != set(EVENT_KEYS):
            _fail()
        ts = spec["ts"]
        signal = spec["signal"]
        if not isinstance(ts, int) or isinstance(ts, bool) or ts < 0:
            _fail()
        if not isinstance(signal, str) or not SIGNAL.match(signal):
            _fail()
        # Unknown signals must never be silently ignored.
        if signal not in policy["weights"]:
            _fail()
        # Timestamps are non-decreasing; any out-of-order batch is rejected.
        if ts < previous:
            _fail()
        # Events cannot be newer than the current moment.
        if ts > now:
            _fail()
        previous = ts
        parsed.append({"ts": ts, "signal": signal})
    return {
        "state": "parsed",
        "stage": "parse",
        "stages": list(STAGES[:1]),
        "src": src,
        "now": now,
        "events": parsed,
        "policy": policy,
        "audit": [],
    }


def score_events(parsed):
    """Assign the base weight of every signal, deduping per (second, signal)."""
    if parsed.get("stage") != "parse":
        return parsed
    policy = parsed["policy"]
    seen = set()
    scored = []
    for event in parsed["events"]:
        # Same second + same signal counts once; distinct signals in the
        # same second each score independently.
        key = (event["ts"], event["signal"])
        if key in seen:
            continue
        seen.add(key)
        scored.append(
            {
                "ts": event["ts"],
                "signal": event["signal"],
                "weight": policy["weights"][event["signal"]],
                "hard": event["signal"] in policy["hard_signals"],
            }
        )
    return {
        "state": "scored",
        "stage": "score",
        "stages": list(STAGES[:2]),
        "src": parsed["src"],
        "now": parsed["now"],
        "scored": scored,
        "raw": sum(item["weight"] for item in scored),
        "policy": policy,
        "audit": [],
    }


def apply_decay(scored):
    """Drop events outside the window and halve the stale ones."""
    if scored.get("stage") != "score":
        return scored
    policy = scored["policy"]
    window = policy["window"]
    half = window // 2
    kept = []
    excluded = 0
    for event in scored["scored"]:
        age = scored["now"] - event["ts"]
        # Age equal to the window still counts; only strictly older drops.
        if age > window:
            excluded += 1
            continue
        weight = event["weight"]
        # Only ages strictly past half the window decay; floor the halving.
        if age > half:
            weight = weight // 2
        kept.append(
            {
                "ts": event["ts"],
                "signal": event["signal"],
                "weight": weight,
                "hard": event["hard"],
                "age": age,
            }
        )
    return {
        "state": "decayed",
        "stage": "decay",
        "stages": list(STAGES[:3]),
        "src": scored["src"],
        "now": scored["now"],
        "entries": kept,
        "score": sum(item["weight"] for item in kept),
        "hard": any(item["hard"] for item in kept),
        "excluded": excluded,
        "policy": policy,
        "audit": [],
    }


def decide(decayed):
    """Turn the decayed score into a verdict."""
    if decayed.get("stage") != "decay":
        return decayed
    policy = decayed["policy"]
    # A hard signal only fires for events still inside the window; the
    # decayed entries contain exactly those, so hard takes precedence.
    if decayed["hard"]:
        verdict, reason = "bot", "hard_signal"
    elif decayed["score"] >= policy["threshold"]:
        # Reaching the threshold is already a bot; only strictly below is human.
        verdict, reason = "bot", "threshold"
    else:
        verdict, reason = "human", "below_threshold"
    return {
        "state": "decided",
        "stage": "decide",
        "stages": list(STAGES[:4]),
        "src": decayed["src"],
        "now": decayed["now"],
        "entries": decayed["entries"],
        "score": decayed["score"],
        "hard": decayed["hard"],
        "excluded": decayed["excluded"],
        "threshold": policy["threshold"],
        "verdict": verdict,
        "reason": reason,
        "audit": [],
    }


def _signal_summary(entries):
    """Aggregate effective weights and hit counts per signal name, sorted."""
    weights = {}
    hits = {}
    for item in entries:
        name = item["signal"]
        weights[name] = weights.get(name, 0) + item["weight"]
        hits[name] = hits.get(name, 0) + 1
    names = sorted(weights)
    return (
        [[name, weights[name]] for name in names],
        [[name, hits[name]] for name in names],
    )


def report(decided):
    """Emit the classification audit record."""
    if decided.get("stage") != "decide":
        return decided
    signals, signal_hits = _signal_summary(decided["entries"])
    state = dict(decided)
    state["state"] = "valid"
    state["stage"] = "report"
    state["stages"] = list(STAGES)
    state["audit"] = [
        {
            "src": decided["src"],
            "verdict": decided["verdict"],
            "reason": decided["reason"],
            "score": decided["score"],
            "threshold": decided["threshold"],
            "hard": decided["hard"],
            "excluded": decided["excluded"],
            "signals": signals,
            "signal_hits": signal_hits,
            "hits": len(decided["entries"]),
        }
    ]
    return state


def run_session(bundle):
    """Drive parse, score, decay, decide and report with stage rollback."""
    try:
        parsed = parse_session(bundle)
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("parse", "malformed_session")
    try:
        scored = score_events(parsed)
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("score", "malformed_signal")
    try:
        decayed = apply_decay(scored)
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("decay", "malformed_window")
    try:
        decided = decide(decayed)
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("decide", "malformed_policy")
    return report(decided)
