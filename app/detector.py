"""Module 2 - Event Detector (transparent rule-based detection).

Each rule is explainable: thresholds are constants and every alert carries the
raw log lines that triggered it as evidence.
"""
from __future__ import annotations

import re
from collections import defaultdict

import pandas as pd

BRUTE_FORCE_THRESHOLD = 5        # failed logins from one IP inside one burst
BURST_GAP_SECONDS = 300          # a gap larger than this starts a new burst
ENUMERATION_THRESHOLD = 3        # distinct invalid usernames from one IP
COMPROMISE_FAILS = 3             # failures before a success => likely compromise
COMPROMISE_WINDOW = 600          # seconds
PRIV_FAIL_THRESHOLD = 2          # failed sudo/su attempts by one user
OFF_HOURS = lambda h: h < 5 or h >= 23  # noqa: E731
PRIVILEGED_GROUPS = {"sudo", "wheel", "admin", "root", "adm"}
SENSITIVE_CMD = re.compile(
    r"(/bin/(ba)?sh\b|/bin/su\b|\bvisudo\b|\bpasswd\b|useradd|usermod|chmod\s+[0-7]*7[0-7]*\s|"
    r"/etc/shadow|/etc/sudoers|\bnc\b|\bncat\b|\bnmap\b|(curl|wget)\s.*\|\s*(ba)?sh|"
    r"bash\s+-i|iptables\s+-F|\bhistory\s+-c|rm\s+-rf\s+/)", re.I)

RULES = {
    "BRUTE_FORCE": ("SSH Brute-Force Attack", "T1110"),
    "USER_ENUMERATION": ("Username Enumeration / Password Spraying", "T1087"),
    "COMPROMISED_LOGIN": ("Successful Login After Repeated Failures", "T1078"),
    "PRIV_ESC_COMMAND": ("Suspicious Privileged Command", "T1548"),
    "PRIV_ESC_FAILED": ("Repeated Failed Privilege Escalation", "T1548"),
    "PRIV_GROUP_CHANGE": ("User Added To Privileged Group", "T1098"),
    "NEW_ACCOUNT": ("New User Account Created", "T1136"),
    "OFF_HOURS_LOGIN": ("Off-Hours Login", "T1078"),
    "ML_ANOMALY": ("ML: Anomalous Source Behaviour", "T1078"),
}


RULE_INFO = {
    "BRUTE_FORCE": "5+ failed SSH logins from one IP inside a 5-minute burst.",
    "USER_ENUMERATION": "3+ non-existent usernames probed from one IP.",
    "COMPROMISED_LOGIN": "A successful login within 10 minutes after 3+ failures from the same IP.",
    "PRIV_ESC_COMMAND": "sudo to root running a sensitive command (shell, passwd, useradd, /etc/shadow, netcat...).",
    "PRIV_ESC_FAILED": "2+ denied sudo or failed su attempts by one user.",
    "PRIV_GROUP_CHANGE": "A user added to the sudo, wheel, admin, adm or root group.",
    "NEW_ACCOUNT": "A new local user account was created.",
    "OFF_HOURS_LOGIN": "A successful login between 23:00 and 05:00.",
    "ML_ANOMALY": "Isolation Forest flags source IPs whose behaviour differs from all others, even when no rule matches.",
}


def _alert(rule, evs, **extra):
    evs = sorted(evs, key=lambda e: e["timestamp"])
    title, mitre = RULES[rule]
    a = {
        "rule": rule, "title": title, "mitre": mitre,
        "first_seen": evs[0]["timestamp"], "last_seen": evs[-1]["timestamp"],
        "host": evs[0]["host"], "count": len(evs),
        "ip": extra.pop("ip", None), "user": extra.pop("user", None),
        "evidence": [f"L{e['line_no']}: {e['raw']}" for e in evs[:12]],
        "flags": extra.pop("flags", []),
        "linked": extra.pop("linked", False),
        "details": extra.pop("details", ""),
    }
    a.update(extra)
    return a


def _bursts(events):
    """Group events (already same IP) into bursts separated by > BURST_GAP_SECONDS."""
    events = sorted(events, key=lambda e: e["timestamp"])
    out, cur = [], []
    for e in events:
        if cur and (e["timestamp"] - cur[-1]["timestamp"]).total_seconds() > BURST_GAP_SECONDS:
            out.append(cur)
            cur = []
        cur.append(e)
    if cur:
        out.append(cur)
    return out


def detect(events: list[dict]) -> list[dict]:
    if not events:
        return []
    df = pd.DataFrame(events)
    alerts: list[dict] = []

    # --- 1/2. Brute force + enumeration per source IP ---------------------------------
    by_ip_fail = defaultdict(list)
    for e in events:
        if e["event_type"] in ("FAILED_LOGIN", "INVALID_USER") and e["ip"]:
            by_ip_fail[e["ip"]].append(e)
    brute_alerts = []
    for ip, evs in by_ip_fail.items():
        for burst in _bursts(evs):
            fails = [e for e in burst if e["event_type"] == "FAILED_LOGIN"]
            if len(fails) >= BRUTE_FORCE_THRESHOLD:
                users = sorted({e["user"] for e in fails if e["user"]})
                flags = []
                if "root" in users:
                    flags.append("targets_root")
                if len(users) == 1:
                    details = f"{len(fails)} failed logins against '{users[0]}' from {ip}."
                else:
                    details = f"{len(fails)} failed logins against {len(users)} accounts from {ip}."
                a = _alert("BRUTE_FORCE", fails, ip=ip, user=users[0] if len(users) == 1 else None,
                           flags=flags, details=details, targets=users[:10])
                brute_alerts.append(a)
                alerts.append(a)
            names = {e["user"] for e in burst if e["invalid_user"] and e["user"]}
            if len(names) >= ENUMERATION_THRESHOLD:
                inv = [e for e in burst if e["invalid_user"]]
                alerts.append(_alert(
                    "USER_ENUMERATION", inv, ip=ip,
                    details=f"{len(names)} non-existent usernames probed from {ip}: "
                            f"{', '.join(sorted(names)[:6])}{'...' if len(names) > 6 else ''}"))

    # --- 3. Success after failures (attack chain) -------------------------------------
    for e in events:
        if e["event_type"] != "LOGIN_SUCCESS" or not e["ip"]:
            continue
        prior = [f for f in by_ip_fail.get(e["ip"], []) if f["event_type"] == "FAILED_LOGIN"
                 and 0 <= (e["timestamp"] - f["timestamp"]).total_seconds() <= COMPROMISE_WINDOW]
        if len(prior) >= COMPROMISE_FAILS:
            alerts.append(_alert(
                "COMPROMISED_LOGIN", prior[-3:] + [e], ip=e["ip"], user=e["user"], flags=["attack_chain"],
                details=f"'{e['user']}' logged in from {e['ip']} after {len(prior)} failed attempts "
                        f"within {COMPROMISE_WINDOW // 60} minutes - credentials likely guessed."))
            for b in brute_alerts:
                if b["ip"] == e["ip"] and b["first_seen"] <= e["timestamp"]:
                    b["linked"] = True
                    b["flags"].append("led_to_compromise")

    # --- 4. Privilege escalation -------------------------------------------------------
    fail_by_user = defaultdict(list)
    for e in events:
        t = e["event_type"]
        if t == "SUDO_COMMAND" and (e["target"] == "root") and SENSITIVE_CMD.search(e["command"] or ""):
            alerts.append(_alert("PRIV_ESC_COMMAND", [e], user=e["user"], flags=["root_target"],
                                 details=f"{e['user']} ran as root: {(e['command'] or '')[:120]}"))
        elif t in ("SUDO_DENIED", "SU_FAILED"):
            fail_by_user[e["user"]].append(e)
        elif t == "GROUP_MODIFIED" and (e["group"] or "").lower() in PRIVILEGED_GROUPS:
            alerts.append(_alert("PRIV_GROUP_CHANGE", [e], user=e["user"], flags=["root_target"],
                                 details=f"'{e['user']}' added to privileged group '{e['group']}'."))
        elif t == "USER_ADDED":
            alerts.append(_alert("NEW_ACCOUNT", [e], user=e["user"],
                                 details=f"New local account '{e['user']}' was created."))
        elif t == "LOGIN_SUCCESS" and OFF_HOURS(e["timestamp"].hour):
            alerts.append(_alert("OFF_HOURS_LOGIN", [e], ip=e["ip"], user=e["user"],
                                 details=f"'{e['user']}' logged in at {e['timestamp']:%H:%M} from {e['ip']}."))
    for user, evs in fail_by_user.items():
        if len(evs) >= PRIV_FAIL_THRESHOLD:
            alerts.append(_alert("PRIV_ESC_FAILED", evs, user=user, flags=["root_target"],
                                 details=f"{len(evs)} denied/failed sudo or su attempts by '{user}'."))

    alerts.sort(key=lambda a: a["first_seen"])
    return alerts
