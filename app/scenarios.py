"""Labelled, simulated auth.log scenarios (used by the Evaluation and the Live Attack pages).

Every scenario returns (timestamp, log line) pairs for ONE source IP, so the
ground truth is known: that IP is either an attacker or a legitimate user.
"""
from __future__ import annotations

from datetime import datetime, timedelta

DAY = datetime(2026, 3, 3)
HOST = "web01"


def _line(ts, msg, proc="sshd", host=HOST):
    tag = proc if proc == "sudo" else f"{proc}[1000]"
    return ts, f"{ts:%b} {ts.day:>2} {ts:%H:%M:%S} {host} {tag}: {msg}"


def _ok(ts, user, ip, host=HOST):
    return _line(ts, f"Accepted password for {user} from {ip} port 40000 ssh2", host=host)


def _fail(ts, user, ip, host=HOST):
    return _line(ts, f"Failed password for {user} from {ip} port 40000 ssh2", host=host)


def _at(rng, first_hour, last_hour):
    return DAY + timedelta(hours=rng.randint(first_hour, last_hour), minutes=rng.randint(0, 59),
                           seconds=rng.randint(0, 59))


# ---------------- legitimate behaviour ----------------
def office_user(rng, ip):
    user = rng.choice(["alice", "bob", "carol", "dave"])
    out = [_ok(_at(rng, 8, 17), user, ip) for _ in range(rng.randint(2, 6))]
    if rng.random() < 0.3:
        out.append(_fail(_at(rng, 8, 17), user, ip))       # a typo
    return out


def forgot_password(rng, ip):
    t = _at(rng, 9, 15)
    n = rng.randint(3, 7)
    return [_fail(t + timedelta(seconds=15 * i), "carol", ip) for i in range(n)] + \
           [_ok(t + timedelta(seconds=15 * n + 30), "carol", ip)]


def night_shift(rng, ip):
    return [_ok(DAY + timedelta(hours=23, minutes=rng.randint(5, 50)), "bob", ip)]


def backup_server(rng, ip):
    return [_ok(DAY + timedelta(hours=10, minutes=3 * i), "backup", ip) for i in range(rng.randint(25, 40))]


# ---------------- attacks ----------------
def brute_force(rng, ip):
    t = _at(rng, 1, 20)
    return [_fail(t + timedelta(seconds=4 * i), "root", ip) for i in range(rng.randint(10, 40))]


def compromise(rng, ip, host=HOST):
    t = _at(rng, 1, 4)
    n = rng.randint(5, 20)
    return [_fail(t + timedelta(seconds=4 * i), "admin", ip, host) for i in range(n)] + \
           [_ok(t + timedelta(seconds=4 * n + 5), "admin", ip, host)]


def enumeration(rng, ip):
    t = _at(rng, 8, 20)
    names = rng.sample(["test", "oracle", "ubuntu", "postgres", "guest", "ftp", "git", "jenkins"], rng.randint(4, 8))
    return [_line(t + timedelta(seconds=7 * i), f"Invalid user {n} from {ip} port 5000") for i, n in enumerate(names)]


def low_and_slow(rng, ip):
    t = _at(rng, 8, 12)
    gap = rng.randint(6, 12)          # minutes: longer than the brute-force burst window
    return [_fail(t + timedelta(minutes=gap * i), "root", ip) for i in range(rng.randint(8, 14))]


def credential_reuse(rng, ip):
    t = _at(rng, 9, 17)
    users = ["alice", "bob", "carol", "dave", "svc_app", "deploy"]
    return [_ok(t + timedelta(seconds=20 * i), users[i % 6], ip) for i in range(rng.randint(10, 14))]


def stolen_password_night(rng, ip):
    return [_ok(DAY + timedelta(hours=rng.randint(1, 3), minutes=rng.randint(0, 59)), "alice", ip)]


def stolen_password_day(rng, ip):
    return [_ok(_at(rng, 10, 15), "alice", ip)]


ATTACKS = [
    ("brute_force", "Fast SSH brute force", brute_force),
    ("compromise", "Brute force that succeeds", compromise),
    ("enumeration", "Username enumeration", enumeration),
    ("low_and_slow", "Low-and-slow password guessing", low_and_slow),
    ("credential_reuse", "One host using many accounts", credential_reuse),
    ("stolen_night", "Stolen password used at night", stolen_password_night),
    ("stolen_day", "Stolen password used in office hours", stolen_password_day),
]
TRICKY_BENIGN = [
    ("forgot_password", "Employee who forgot the password", forgot_password),
    ("night_shift", "Night-shift login", night_shift),
    ("backup_server", "Busy backup server", backup_server),
]
