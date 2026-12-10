"""Controller - orchestrates Parser -> Detector -> Scorer -> Responder -> Storage."""
from __future__ import annotations

from collections import Counter

import pandas as pd

from .detector import RULES, _alert, detect
from .ml import find_anomalies
from .parser import parse_log
from .responder import recommend_all
from .scorer import score_all
from .storage import Storage

SEVERITIES = ["Critical", "High", "Medium", "Low"]


def build_summary(events, alerts, total_lines) -> dict:
    sev = Counter(a["severity"] for a in alerts)
    rules = Counter(a["rule"] for a in alerts)
    timeline = []
    if events:
        df = pd.DataFrame(events)
        df["bucket"] = df["timestamp"].dt.floor("h")
        piv = (df[df["event_type"].isin(["FAILED_LOGIN", "LOGIN_SUCCESS"])]
               .groupby(["bucket", "event_type"]).size().unstack(fill_value=0))
        for ts, row in piv.iterrows():
            timeline.append({"t": ts.strftime("%m-%d %H:00"),
                             "failed": int(row.get("FAILED_LOGIN", 0)),
                             "success": int(row.get("LOGIN_SUCCESS", 0))})
    attackers = Counter(a["ip"] for a in alerts if a["ip"] and a["rule"] in ("BRUTE_FORCE", "USER_ENUMERATION", "COMPROMISED_LOGIN"))
    return {
        "total_lines": total_lines,
        "parsed_events": len(events),
        "alerts": len(alerts),
        "max_score": max((a["score"] for a in alerts), default=0),
        "avg_score": round(sum(a["score"] for a in alerts) / len(alerts), 1) if alerts else 0,
        "severity": {s: sev.get(s, 0) for s in SEVERITIES},
        "rules": {RULES[r][0]: n for r, n in rules.most_common()},
        "timeline": timeline,
        "top_attackers": [{"ip": ip, "alerts": n} for ip, n in attackers.most_common(5)],
    }


def apply_ml(events: list[dict], alerts: list[dict]) -> int:
    """Hybrid layer: Isolation Forest boosts rule alerts and adds ML-only alerts."""
    anomalies = find_anomalies(events)
    covered = {a["ip"] for a in alerts if a["ip"]}
    for a in alerts:
        m = anomalies.get(a["ip"])
        if m:
            a["ml_score"] = m["score"]
            a["details"] += f" ML also flags this IP as anomalous ({'; '.join(m['reasons'][:2])})."
    for ip, m in anomalies.items():
        if ip in covered:
            continue
        evs = [e for e in events if e["ip"] == ip]
        alerts.append(_alert("ML_ANOMALY", evs, ip=ip, ml_score=m["score"], flags=["ml_only"],
                             details=f"No rule matched, but {ip} behaves unlike other sources: "
                                     + "; ".join(m["reasons"]) + "."))
    return len(anomalies)


def analyze_text(text: str, filename: str, storage: Storage, year: int | None = None) -> int:
    events, total = parse_log(text, year)
    alerts = detect(events)
    ml_flagged = apply_ml(events, alerts)
    alerts = recommend_all(score_all(alerts))
    summary = build_summary(events, alerts, total)
    summary["ml_flagged"] = ml_flagged
    summary["ml_only_alerts"] = sum(1 for a in alerts if a["rule"] == "ML_ANOMALY")
    return storage.save_run(filename, summary, alerts)
