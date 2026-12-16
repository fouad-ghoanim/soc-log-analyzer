"""Measures the detectors on labelled simulated logs: rules alone, ML alone, and both.

Unit of measurement = source IP (attacker or legitimate). Results describe
SIMULATED data only; they are not a claim about real-world accuracy.
"""
from __future__ import annotations

import random
from functools import lru_cache

from .detector import detect
from .ml import find_anomalies
from .parser import parse_log
from .scenarios import ATTACKS, TRICKY_BENIGN, office_user

TRIALS = 20
OFFICE_USERS = 25
METHODS = [("rules", "Rules only"), ("ml", "ML only"), ("hybrid", "Hybrid (rules + ML)")]


def build_trial(seed: int) -> tuple[str, dict[str, str], set[str]]:
    """Returns (log text, {ip: scenario key}, attacker IPs)."""
    rng = random.Random(seed)
    lines, truth, attackers = [], {}, set()
    for i in range(OFFICE_USERS):
        ip = f"10.0.1.{i + 1}"
        truth[ip] = "office_user"
        lines += office_user(rng, ip)
    for i, (key, _, make) in enumerate(TRICKY_BENIGN):
        if rng.random() < 0.5:
            ip = f"10.0.2.{i + 1}"
            truth[ip] = key
            lines += make(rng, ip)
    for i, (key, _, make) in enumerate(ATTACKS):
        ip = f"10.0.9.{i + 1}" if key == "credential_reuse" else f"45.83.{i + 1}.{rng.randint(2, 250)}"
        truth[ip] = key
        attackers.add(ip)
        lines += make(rng, ip)
    lines.sort(key=lambda x: x[0])
    return "\n".join(l for _, l in lines), truth, attackers


def _metrics(tp, fp, fn, tn) -> dict:
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "precision": round(precision, 3),
            "recall": round(recall, 3), "f1": round(f1, 3)}


@lru_cache(maxsize=1)
def evaluate(trials: int = TRIALS) -> dict:
    counts = {m: [0, 0, 0, 0] for m, _ in METHODS}          # tp, fp, fn, tn
    seen, hits = {}, {}
    for seed in range(trials):
        text, truth, attackers = build_trial(seed)
        events, _ = parse_log(text, 2026)
        rules = {a["ip"] for a in detect(events) if a["ip"]}
        ml = set(find_anomalies(events))
        flagged = {"rules": rules, "ml": ml, "hybrid": rules | ml}
        for ip, key in truth.items():
            seen[key] = seen.get(key, 0) + 1
            for m, _ in METHODS:
                hit, bad = ip in flagged[m], ip in attackers
                counts[m][0 if hit and bad else 1 if hit else 2 if bad else 3] += 1
                hits[key, m] = hits.get((key, m), 0) + hit
    scenarios = [("office_user", "Normal office user", False)] + \
        [(k, label, False) for k, label, _ in TRICKY_BENIGN] + [(k, label, True) for k, label, _ in ATTACKS]
    return {
        "trials": trials,
        "methods": [{"key": m, "label": label, **_metrics(*counts[m])} for m, label in METHODS],
        "scenarios": [{"key": k, "label": label, "attack": attack, "total": seen.get(k, 0),
                       "flagged": {m: hits.get((k, m), 0) for m, _ in METHODS}} for k, label, attack in scenarios],
    }
