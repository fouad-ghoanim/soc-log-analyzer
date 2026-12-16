"""Learning from the analyst: verdicts on past alerts adjust the score of similar ones.

A verdict is "false_positive" or "resolved" (= a real incident). Two things are learned:

* same detection + same source judged a false alarm  -> strong reduction (-30)
* a detection that is usually judged a false alarm   -> small reduction for every
  source (up to -15, needs at least 3 verdicts)

A source the analyst confirmed as real is never reduced. The reduction appears in
the score breakdown, so the analyst always sees why a score changed.
"""
from __future__ import annotations

from .responder import recommend_all
from .scorer import severity_label

SAME_SOURCE_PENALTY = 30
RULE_MAX_PENALTY = 15
RULE_MIN_VERDICTS = 3


def source_of(alert: dict) -> str:
    return alert.get("ip") or alert.get("user") or alert.get("host") or ""


def learn(verdicts: list[dict]) -> dict:
    """verdicts: [{rule, source, verdict}], oldest first -> model used by adjust().

    Only the latest verdict per (rule, source) counts, so judging the same source
    twice does not weigh double.
    """
    latest = {(v["rule"], v["source"]): v["verdict"] == "false_positive" for v in verdicts}
    rules = {}
    for (rule, _), fp in latest.items():
        total, wrong = rules.get(rule, (0, 0))
        rules[rule] = (total + 1, wrong + fp)
    return {"false_sources": {k for k, fp in latest.items() if fp},
            "real_sources": {k for k, fp in latest.items() if not fp}, "rules": rules}


def rule_penalty(total: int, wrong: int) -> int:
    return round(RULE_MAX_PENALTY * wrong / total) if total >= RULE_MIN_VERDICTS else 0


def adjust(alerts: list[dict], model: dict) -> list[dict]:
    changed = []
    for a in alerts:
        key = (a["rule"], source_of(a))
        if key in model["real_sources"]:
            continue
        if key in model["false_sources"]:
            delta, why = SAME_SOURCE_PENALTY, f"an analyst marked this detection for {key[1]} as a false positive"
        else:
            total, wrong = model["rules"].get(a["rule"], (0, 0))
            delta = rule_penalty(total, wrong)
            why = f"analysts marked {wrong} of {total} alerts of this type as false positives"
        if not delta:
            continue
        a["score_breakdown"] = {**a["score_breakdown"], "analyst_feedback": -delta}
        a["score"] = max(0, min(100, sum(a["score_breakdown"].values())))
        a["severity"] = severity_label(a["score"])
        a["learned"] = f"Score lowered by {delta}: {why}."
        changed.append(a)
    recommend_all(changed)
    return alerts
