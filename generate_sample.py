"""Generates a realistic simulated Linux auth.log containing known attack patterns.

Scenarios: normal activity, SSH brute force that ends in a compromise, username
enumeration, low-and-slow noise, privilege escalation, new rogue account.
"""
import random
from datetime import datetime, timedelta
from pathlib import Path

random.seed(471)
lines = []


def log(ts, host, proc, msg, pid=None):
    p = f"{proc}[{pid or random.randint(1000, 60000)}]" if proc != "sudo" else "sudo"
    lines.append((ts, f"{ts:%b} {ts.day:>2} {ts:%H:%M:%S} {host} {p}: {msg}"))


day = datetime(2026, 3, 3)
users = ["alice", "bob", "carol", "dave"]

# 1) Normal business-hours activity
for _ in range(60):
    ts = day + timedelta(hours=random.randint(8, 17), minutes=random.randint(0, 59), seconds=random.randint(0, 59))
    u, ip = random.choice(users), f"10.0.0.{random.randint(10, 40)}"
    log(ts, "web01", "sshd", f"Accepted publickey for {u} from {ip} port {random.randint(30000, 60000)} ssh2")
for _ in range(10):  # a few typos
    ts = day + timedelta(hours=random.randint(8, 17), minutes=random.randint(0, 59))
    log(ts, "web01", "sshd", f"Failed password for {random.choice(users)} from 10.0.0.{random.randint(10, 40)} port 40022 ssh2")
for ts in (day + timedelta(hours=10, minutes=5), day + timedelta(hours=14, minutes=40)):
    log(ts, "web01", "sudo", "alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/apt update")

# 2) Brute force from external IP that ends in a compromise (critical chain) on prod DB host
atk = "185.220.101.47"
start = day + timedelta(hours=2, minutes=14)
for i in range(46):
    ts = start + timedelta(seconds=i * 4)
    log(ts, "db-prod01", "sshd", f"Failed password for {'root' if i % 3 else 'admin'} from {atk} port {41000 + i} ssh2")
ts = start + timedelta(seconds=46 * 4 + 6)
log(ts, "db-prod01", "sshd", f"Accepted password for admin from {atk} port 41999 ssh2")
log(ts + timedelta(seconds=40), "db-prod01", "sudo", "admin : TTY=pts/1 ; PWD=/tmp ; USER=root ; COMMAND=/bin/bash")
log(ts + timedelta(seconds=90), "db-prod01", "useradd", "new user: name=svc_backup2, UID=1002, GID=1002, home=/home/svc_backup2, shell=/bin/bash")
log(ts + timedelta(seconds=92), "db-prod01", "usermod", "add 'svc_backup2' to group 'sudo'")

# 3) Username enumeration / password spraying
spr = "45.155.205.233"
for i, name in enumerate(["test", "oracle", "ubuntu", "postgres", "guest", "ftpuser", "git", "jenkins"]):
    ts = day + timedelta(hours=13, minutes=22, seconds=i * 7)
    log(ts, "web01", "sshd", f"Invalid user {name} from {spr} port {52000 + i}")
    log(ts + timedelta(seconds=1), "web01", "sshd", f"Failed password for invalid user {name} from {spr} port {52000 + i} ssh2")

# 4) Insider: repeated denied sudo then sensitive command
for i in range(3):
    log(day + timedelta(hours=16, minutes=3 + i), "web01", "sudo", "dave : user NOT in sudoers ; TTY=pts/2 ; PWD=/home/dave ; USER=root ; COMMAND=/bin/cat /etc/shadow")
log(day + timedelta(hours=16, minutes=9), "web01", "su", "FAILED SU (to root) dave on pts/2")
log(day + timedelta(hours=16, minutes=10), "web01", "su", "FAILED SU (to root) dave on pts/2")

# 5) Off-hours legitimate-looking login
log(day + timedelta(hours=23, minutes=41), "web01", "sshd", "Accepted password for bob from 203.0.113.77 port 50111 ssh2")

# 6) Moderate brute force on web (internal IP, low-slow)
for i in range(7):
    log(day + timedelta(hours=19, minutes=i), "web01", "sshd", f"Failed password for carol from 10.0.0.99 port {43000 + i} ssh2")

# 8) Credential reuse / lateral movement: ONE internal IP logs in as many accounts in minutes.
#    No rule describes this, so only the ML layer can flag it.
for i in range(12):
    log(day + timedelta(hours=15, minutes=i // 3, seconds=(i % 3) * 20), "web01", "sshd",
        f"Accepted password for {['alice','bob','carol','dave','svc_app','deploy'][i % 6]} from 10.0.0.77 port {47000 + i} ssh2")

# 7) Unparseable noise
for ts in (day + timedelta(hours=9), day + timedelta(hours=11)):
    log(ts, "web01", "CRON", "(root) CMD (run-parts /etc/cron.hourly)")

lines.sort(key=lambda x: x[0])
out = Path(__file__).parent / "sample_logs" / "auth_sample.log"
out.parent.mkdir(exist_ok=True)
out.write_text("\n".join(l for _, l in lines) + "\n", encoding="utf-8")
print(f"wrote {len(lines)} lines -> {out}")
