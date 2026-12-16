"""Live attack replay: the pipeline is run on a growing prefix of a simulated log.

Nothing is stored, so it also works in the public demo.
"""
from __future__ import annotations

import random
from datetime import timedelta
from functools import lru_cache

from . import scenarios as sc
from .controller import apply_ml
from .detector import detect
from .parser import parse_log
from .scorer import score_all

STEPS = 30
ATTACKER = "185.220.101.47"


def _takeover(rng, ip):
    lines = sc.compromise(rng, ip, host="db-prod01")
    end = lines[-1][0]
    return lines + [
        sc._line(end + timedelta(seconds=40), "admin : TTY=pts/1 ; PWD=/tmp ; USER=root ; COMMAND=/bin/bash",
                 "sudo", "db-prod01"),
        sc._line(end + timedelta(seconds=90), "new user: name=svc_backup2, UID=1002", "useradd", "db-prod01"),
        sc._line(end + timedelta(seconds=95), "add 'svc_backup2' to group 'sudo'", "usermod", "db-prod01"),
    ]


SIMULATIONS = {
    "takeover": ("Server takeover (brute force to backdoor account)", _takeover, ATTACKER),
    "spray": ("Username enumeration", sc.enumeration, ATTACKER),
    "reuse": ("One host using many accounts (no rule covers it)", sc.credential_reuse, "10.0.0.77"),
    "forgot": ("False alarm: employee forgot the password", sc.forgot_password, "10.0.0.23"),
}


def _snapshot(events):
    alerts = detect(events)
    apply_ml(events, alerts)
    return [{"key": f"{a['rule']}|{a['ip']}|{a['user']}", "title": a["title"], "score": a["score"],
             "severity": a["severity"], "ip": a["ip"], "user": a["user"], "mitre": a["mitre"],
             "details": a["details"]} for a in score_all(alerts)]


@lru_cache(maxsize=None)
def simulate(name: str) -> dict:
    title, make, ip = SIMULATIONS[name]
    rng = random.Random(7)
    attack = make(rng, ip)
    # background: ordinary users in office hours the day before, so ML has a baseline
    background = []
    for i in range(15):
        background += sc.office_user(rng, f"10.0.1.{i + 1}")
    background.sort(key=lambda x: x[0])
    background = [sc._line(t - timedelta(days=1), line.split(": ", 1)[1]) for t, line in background]
    attack.sort(key=lambda x: x[0])
    lines = [line for _, line in attack]
    base = "\n".join(line for _, line in background) + "\n"
    size = max(1, -(-len(lines) // STEPS))
    frames = []
    for end in range(size, len(lines) + size, size):
        end = min(end, len(lines))
        events, _ = parse_log(base + "\n".join(lines[:end]), 2026)
        frames.append({"upto": end, "alerts": _snapshot(events)})
    return {"title": title, "attacker": ip, "lines": lines, "frames": frames, "background": len(background)}
