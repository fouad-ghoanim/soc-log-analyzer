import io

from app import create_app
from app.evaluation import build_trial, evaluate
from app.feedback import adjust, learn
from app.simulator import SIMULATIONS, simulate


def test_evaluation_is_repeatable_and_consistent():
    assert build_trial(3)[0] == build_trial(3)[0]
    e = evaluate()
    m = {x["key"]: x for x in e["methods"]}
    for x in m.values():
        assert x["tp"] + x["fn"] == 7 * e["trials"]          # seven attackers per log
    assert m["hybrid"]["tp"] >= max(m["rules"]["tp"], m["ml"]["tp"])


def test_simulation_frames_grow_to_the_full_log():
    for name in SIMULATIONS:
        d = simulate(name)
        assert d["frames"][-1]["upto"] == len(d["lines"])
    top = simulate("takeover")["frames"][-1]["alerts"][0]
    assert top["severity"] == "Critical"


def _upload(c, ip):
    text = "\n".join(f"Mar  3 10:00:{i:02d} web01 sshd[1]: Failed password for carol from {ip} port 5 ssh2" for i in range(6))
    r = c.post("/api/analyze", data={"file": (io.BytesIO(text.encode()), "x.log"), "year": "2026"})
    return r.get_json()["run_id"]


def test_false_positive_lowers_similar_alerts_and_can_be_forgotten(tmp_path):
    c = create_app(str(tmp_path / "f.db")).test_client()
    first = c.get(f"/api/runs/{_upload(c, '10.0.0.5')}/alerts").get_json()[0]
    c.patch(f"/api/alerts/{first['id']}", json={"status": "false_positive"})
    rid = _upload(c, "10.0.0.5")                                    # same source again
    again = c.get(f"/api/runs/{rid}/alerts").get_json()[0]
    assert again["score"] == max(0, first["score"] - 30) and again["score_breakdown"]["analyst_feedback"] == -30
    assert c.get(f"/api/runs/{rid}").get_json()["summary"]["max_score"] == again["score"]
    other = c.get(f"/api/runs/{_upload(c, '10.0.0.6')}/alerts").get_json()[0]
    assert other["score"] == first["score"]                          # one verdict does not generalise
    assert c.delete("/api/feedback").status_code == 204
    assert c.get(f"/api/runs/{rid}/alerts").get_json()[0]["score"] == first["score"]


def test_mostly_wrong_rule_is_reduced_but_confirmed_source_is_not():
    v = [{"rule": "BRUTE_FORCE", "source": str(i), "verdict": "false_positive"} for i in range(3)]
    v.append({"rule": "BRUTE_FORCE", "source": "real", "verdict": "resolved"})
    base = {"rule": "BRUTE_FORCE", "user": None, "host": "h", "score": 50, "severity": "Medium",
            "score_breakdown": {"base": 50}}
    new, real = adjust([{**base, "ip": "new"}, {**base, "ip": "real"}], learn(v))
    assert new["score"] == 50 - round(15 * 3 / 4) and real["score"] == 50


def test_login_page_session_and_lockout(tmp_path):
    app = create_app(str(tmp_path / "l.db"), demo=False, password="s3cret")
    c = app.test_client()
    page = c.get("/")
    assert page.status_code == 401 and b'name="password"' in page.data and "WWW-Authenticate" not in page.headers
    assert c.get("/api/runs").status_code == 401
    assert c.post("/login", data={"password": "s3cret"}).status_code == 302
    assert c.get("/api/runs").status_code == 200
    c.post("/logout")
    assert c.get("/api/runs").status_code == 401
    for _ in range(5):
        assert c.post("/login", data={"password": "no"}).status_code == 401
    assert c.post("/login", data={"password": "s3cret"}).status_code == 429
