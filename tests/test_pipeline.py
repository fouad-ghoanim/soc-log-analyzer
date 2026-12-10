from datetime import datetime

import pytest

from app import create_app
from app.controller import analyze_text
from app.detector import detect
from app.parser import parse_line, parse_log
from app.responder import recommend_all
from app.scorer import score_all
from app.storage import Storage


def run(text):
    ev, _ = parse_log(text, 2026)
    return recommend_all(score_all(detect(ev)))


def test_parse_failed_login():
    e = parse_line("Mar  3 02:14:05 web01 sshd[99]: Failed password for invalid user bob from 1.2.3.4 port 22 ssh2", 1, 2026)
    assert e["event_type"] == "FAILED_LOGIN" and e["user"] == "bob" and e["ip"] == "1.2.3.4" and e["invalid_user"]
    assert e["timestamp"] == datetime(2026, 3, 3, 2, 14, 5)


def test_parse_iso_and_garbage():
    assert parse_line("2026-03-03T10:00:00+00:00 h sshd[1]: Accepted publickey for a from 10.0.0.1 port 5 ssh2", 1, 2026)["event_type"] == "LOGIN_SUCCESS"
    assert parse_line("totally not a log", 1, 2026) is None


def fails(n, ip="8.8.4.4", user="root", host="web01"):
    return "\n".join(f"Mar  3 10:00:{i:02d} {host} sshd[1]: Failed password for {user} from {ip} port {i + 1} ssh2" for i in range(n))


def test_brute_force_threshold():
    assert not [a for a in run(fails(4)) if a["rule"] == "BRUTE_FORCE"]
    a = [a for a in run(fails(6)) if a["rule"] == "BRUTE_FORCE"]
    assert len(a) == 1 and a[0]["count"] == 6 and a[0]["ip"] == "8.8.4.4"


def test_compromise_chain_is_critical_and_links_bruteforce():
    text = fails(8) + "\nMar  3 10:01:00 db-prod sshd[1]: Accepted password for root from 8.8.4.4 port 9 ssh2"
    alerts = run(text)
    crit = [a for a in alerts if a["rule"] == "COMPROMISED_LOGIN"][0]
    assert crit["severity"] == "Critical" and crit["score"] <= 100
    bf = [a for a in alerts if a["rule"] == "BRUTE_FORCE"][0]
    assert bf["linked"] and bf["score_breakdown"]["attack_chain"] == 15
    assert crit["response"]["phases"][0]["steps"][0].startswith("Escalate")


def test_privilege_escalation_and_enumeration():
    text = "\n".join([
        "Mar  3 12:00:00 h sudo: eve : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/bash",
        "Mar  3 12:01:00 h sudo: eve : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/apt update",
        "Mar  3 12:02:00 h usermod[2]: add 'eve' to group 'sudo'",
    ] + [f"Mar  3 13:00:{i:02d} h sshd[1]: Invalid user u{i} from 9.9.9.9 port 1" for i in range(4)])
    rules = {a["rule"] for a in run(text)}
    assert {"PRIV_ESC_COMMAND", "PRIV_GROUP_CHANGE", "USER_ENUMERATION"} <= rules
    assert len([a for a in run(text) if a["rule"] == "PRIV_ESC_COMMAND"]) == 1  # apt update is benign


def test_internal_low_activity_ranks_below_external():
    ext = [a for a in run(fails(6, ip="8.8.4.4")) if a["rule"] == "BRUTE_FORCE"][0]
    internal = [a for a in run(fails(6, ip="10.0.0.5", user="carol")) if a["rule"] == "BRUTE_FORCE"][0]
    assert ext["score"] > internal["score"]


def test_api_end_to_end(tmp_path):
    app = create_app(str(tmp_path / "t.db"))
    c = app.test_client()
    assert c.post("/api/analyze", data={}).status_code == 400
    import io
    r = c.post("/api/analyze", data={"file": (io.BytesIO(fails(6).encode()), "x.log"), "year": "2026"})
    assert r.status_code == 201
    rid = r.get_json()["run_id"]
    assert c.get(f"/api/runs/{rid}").get_json()["summary"]["alerts"] == 1
    assert len(c.get(f"/api/runs/{rid}/alerts?severity=Low").get_json()) in (0, 1)
    assert "BRUTE_FORCE" in c.get(f"/api/runs/{rid}/export.csv").get_data(as_text=True)
    assert c.delete(f"/api/runs/{rid}").status_code == 204
    assert c.get(f"/api/runs/{rid}").status_code == 404


def test_ml_flags_behaviour_no_rule_covers():
    normal = "\n".join(f"Mar  3 10:{i % 50:02d}:00 web01 sshd[1]: Accepted publickey for u{i % 3} from 10.0.1.{i + 1} port 5 ssh2"
                       for i in range(20))
    odd = "\n".join(f"Mar  3 15:0{i // 4}:{(i % 4) * 10:02d} web01 sshd[1]: Accepted password for acct{i} from 10.0.9.9 port {i + 1} ssh2"
                    for i in range(12))
    from app.controller import apply_ml
    ev, _ = parse_log(normal + "\n" + odd, 2026)
    alerts = detect(ev)
    assert not [a for a in alerts if a["ip"] == "10.0.9.9"]          # no rule fires
    apply_ml(ev, alerts)
    ml = [a for a in score_all(alerts) if a["rule"] == "ML_ANOMALY"]
    assert len(ml) == 1 and ml[0]["ip"] == "10.0.9.9" and ml[0]["score_breakdown"]["ml_anomaly"] > 0


def test_ml_skipped_with_too_few_sources():
    from app.ml import find_anomalies
    ev, _ = parse_log(fails(6), 2026)
    assert find_anomalies(ev) == {}


def test_incident_correlation_groups_attack_chain():
    from app.correlation import build_incidents
    text = fails(8, host="db-prod") + "\nMar  3 10:01:00 db-prod sshd[1]: Accepted password for root from 8.8.4.4 port 9 ssh2" \
        "\nMar  3 10:05:00 db-prod sudo: root : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/bash"
    ev, _ = parse_log(text, 2026)
    al = recommend_all(score_all(detect(ev)))
    for i, a in enumerate(al):
        a["id"] = i + 1
    inc = build_incidents(al)
    assert len(inc) == 1 and len(inc[0]["alert_ids"]) == len(al)
    assert "Credential access" in inc[0]["stages"] and "Account compromise" in inc[0]["title"]


def test_status_notes_and_report(tmp_path):
    import io
    c = create_app(str(tmp_path / "s.db")).test_client()
    rid = c.post("/api/analyze", data={"file": (io.BytesIO(fails(6).encode()), "x.log"), "year": "2026"}).get_json()["run_id"]
    a = c.get(f"/api/runs/{rid}/alerts").get_json()[0]
    assert a["status"] == "new"
    assert c.patch(f"/api/alerts/{a['id']}", json={"status": "bogus"}).status_code == 400
    assert c.patch("/api/alerts/9999", json={"status": "resolved"}).status_code == 404
    assert c.patch(f"/api/alerts/{a['id']}", json={"status": "investigating", "note": "<b>checking</b>"}).status_code == 200
    assert c.get(f"/api/runs/{rid}/alerts").get_json()[0]["status"] == "investigating"
    html = c.get(f"/api/runs/{rid}/report").get_data(as_text=True)
    assert "SOC Analysis Report" in html and "&lt;b&gt;checking" in html   # note is escaped
    assert len(c.get(f"/api/runs/{rid}/incidents").get_json()) == 1


def test_demo_mode_blocks_writes_but_allows_sample(tmp_path):
    import io
    c = create_app(str(tmp_path / "d.db"), demo=True, password=None).test_client()
    assert c.get("/api/config").get_json() == {"demo": True}
    assert c.post("/api/analyze", data={"file": (io.BytesIO(b"x"), "x.log")}).status_code == 403
    assert c.delete("/api/runs/1").status_code == 403
    assert c.patch("/api/alerts/1", json={"status": "resolved"}).status_code == 403
    assert c.post("/api/analyze-sample").status_code == 201


def test_password_protection(tmp_path):
    import base64
    c = create_app(str(tmp_path / "p.db"), demo=False, password="s3cret").test_client()
    assert c.get("/").status_code == 401
    ok = {"Authorization": "Basic " + base64.b64encode(b"u:s3cret").decode()}
    bad = {"Authorization": "Basic " + base64.b64encode(b"u:wrong").decode()}
    assert c.get("/", headers=bad).status_code == 401
    assert c.get("/", headers=ok).status_code == 200
