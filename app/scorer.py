"""Module 3 - Risk Scorer.

score (0-100) = base severity of the rule
              + frequency factor
              + privilege level of the account / target
              + timing (off-hours)
              + affected system criticality
              + external source IP
              + attack-chain bonus
Every component is returned so the analyst can see *why* an alert is ranked high.
"""
from __future__ import annotations

import ipaddress

BASE = {
    "COMPROMISED_LOGIN": 80, "PRIV_GROUP_CHANGE": 60, "PRIV_ESC_COMMAND": 50,
    "BRUTE_FORCE": 40, "PRIV_ESC_FAILED": 38, "NEW_ACCOUNT": 35,
    "USER_ENUMERATION": 30, "OFF_HOURS_LOGIN": 22, "ML_ANOMALY": 30,
}
PRIVILEGED_USERS = {"root", "admin", "administrator", "postgres", "oracle"}
CRITICAL_HOST_HINTS = ("db", "sql", "prod", "dc", "ad", "vault", "bastion", "fw")


def severity_label(score: int) -> str:
    return "Critical" if score >= 80 else "High" if score >= 60 else "Medium" if score >= 40 else "Low"


def _frequency(count: int) -> int:
    return 20 if count >= 100 else 15 if count >= 50 else 10 if count >= 20 else 5 if count >= 5 else 0


def _is_external(ip: str | None) -> bool:
    try:
        return bool(ip) and not ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def score_alert(alert: dict) -> dict:
    parts = {"base": BASE.get(alert["rule"], 20)}
    parts["frequency"] = _frequency(alert["count"]) if alert["rule"] in ("BRUTE_FORCE", "USER_ENUMERATION") else 0
    priv = alert["user"] in PRIVILEGED_USERS or "targets_root" in alert["flags"] or "root_target" in alert["flags"]
    parts["privilege"] = 10 if priv else 0
    h = alert["last_seen"].hour
    parts["timing"] = 8 if (h < 6 or h >= 22) else 0
    parts["system_criticality"] = 7 if any(k in alert["host"].lower() for k in CRITICAL_HOST_HINTS) else 0
    parts["external_ip"] = 7 if _is_external(alert["ip"]) else 0
    parts["attack_chain"] = 15 if alert["linked"] else 0
    parts["ml_anomaly"] = round(10 * alert.get("ml_score", 0))  # Isolation Forest, 0-10
    score = min(100, sum(parts.values()))
    alert["score"] = score
    alert["severity"] = severity_label(score)
    alert["score_breakdown"] = parts
    return alert


def score_all(alerts: list[dict]) -> list[dict]:
    for a in alerts:
        score_alert(a)
    return sorted(alerts, key=lambda a: (-a["score"], a["first_seen"]))
