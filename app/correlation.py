"""Module 3b - Incident correlation.

Analysts should not triage 12 isolated alerts when 5 of them are one attack.
Alerts are merged into an incident when they share a source IP, or hit the same
host within 15 minutes of each other (union-find). Each incident gets a
kill-chain timeline and a plain-language narrative generated from templates
(no LLM needed, so it is deterministic and explainable).
"""
from __future__ import annotations

from datetime import datetime

from .scorer import severity_label

HOST_GAP_SECONDS = 900
STAGES = {  # rule -> (kill-chain stage, order)
    "USER_ENUMERATION": ("Reconnaissance", 1), "BRUTE_FORCE": ("Credential access", 2),
    "COMPROMISED_LOGIN": ("Initial access", 3), "OFF_HOURS_LOGIN": ("Initial access", 3),
    "PRIV_ESC_COMMAND": ("Privilege escalation", 4), "PRIV_ESC_FAILED": ("Privilege escalation", 4),
    "PRIV_GROUP_CHANGE": ("Persistence", 5), "NEW_ACCOUNT": ("Persistence", 5),
    "ML_ANOMALY": ("Anomalous behaviour", 0),
}


def _t(s) -> datetime:
    return s if isinstance(s, datetime) else datetime.fromisoformat(s)


def _linked(a: dict, b: dict) -> bool:
    if a["ip"] and a["ip"] == b["ip"]:
        return True
    if a["host"] == b["host"]:
        gap = max((_t(b["first_seen"]) - _t(a["last_seen"])).total_seconds(),
                  (_t(a["first_seen"]) - _t(b["last_seen"])).total_seconds())
        return gap <= HOST_GAP_SECONDS
    return False


def _title(alerts: list[dict]) -> str:
    rules = {a["rule"] for a in alerts}
    ip = next((a["ip"] for a in alerts if a["ip"]), None)
    host = alerts[0]["host"]
    if "COMPROMISED_LOGIN" in rules:
        return f"Account compromise on {host} via {ip}"
    if "BRUTE_FORCE" in rules and ip:
        return f"Brute-force campaign from {ip}"
    return max(alerts, key=lambda a: a["score"])["title"]


def _narrative(timeline: list[dict], alerts: list[dict]) -> str:
    ips = sorted({a["ip"] for a in alerts if a["ip"]})
    hosts = sorted({a["host"] for a in alerts})
    first, last = timeline[0]["time"], timeline[-1]["time"]
    parts = [f"Between {first} and {last}, {len(alerts)} related alert(s) were observed on "
             f"{', '.join(hosts)}" + (f", involving {', '.join(ips)}." if ips else ".")]
    seen = []
    for e in timeline:
        if e["stage"] not in seen:
            seen.append(e["stage"])
    if len(seen) > 1:
        parts.append("The activity progressed through: " + " → ".join(seen) + ".")
    if any(a["rule"] == "COMPROMISED_LOGIN" for a in alerts):
        parts.append("A login succeeded after repeated failures, so treat the account as compromised.")
    return " ".join(parts)


def build_incidents(alerts: list[dict]) -> list[dict]:
    n = len(alerts)
    parent = list(range(n))

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    for i in range(n):
        for j in range(i + 1, n):
            if _linked(alerts[i], alerts[j]):
                parent[find(i)] = find(j)
    groups: dict[int, list[dict]] = {}
    for i, a in enumerate(alerts):
        groups.setdefault(find(i), []).append(a)

    incidents = []
    for grp in groups.values():
        grp.sort(key=lambda a: a["first_seen"])
        timeline = [{"time": a["first_seen"], "stage": STAGES[a["rule"]][0], "title": a["title"],
                     "alert_id": a["id"], "score": a["score"], "severity": a["severity"]} for a in grp]
        stages = {STAGES[a["rule"]][0] for a in grp}
        score = min(100, max(a["score"] for a in grp) + min(10, 3 * (len(stages) - 1)))
        incidents.append({
            "title": _title(grp), "alert_ids": [a["id"] for a in grp], "score": score,
            "severity": severity_label(score), "first_seen": grp[0]["first_seen"],
            "last_seen": max(a["last_seen"] for a in grp),
            "ips": sorted({a["ip"] for a in grp if a["ip"]}),
            "users": sorted({a["user"] for a in grp if a["user"]}),
            "hosts": sorted({a["host"] for a in grp}),
            "techniques": sorted({a["mitre"] for a in grp}),
            "stages": sorted(stages, key=lambda s: next(o for r, (st, o) in STAGES.items() if st == s)),
            "timeline": timeline, "narrative": _narrative(timeline, grp),
        })
    incidents.sort(key=lambda i: -i["score"])
    for k, inc in enumerate(incidents, 1):
        inc["id"] = k
    return incidents
