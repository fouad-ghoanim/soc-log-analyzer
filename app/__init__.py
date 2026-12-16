"""Flask application factory for the AI-Powered SOC Log Analyzer."""
from __future__ import annotations

import csv
import hmac
import io
import os
from pathlib import Path

from flask import Flask, Response, abort, jsonify, render_template, request

from .controller import analyze_text
from .correlation import build_incidents
from .detector import RULE_INFO, RULES
from .evaluation import evaluate
from .feedback import RULE_MIN_VERDICTS, learn, rule_penalty, SAME_SOURCE_PENALTY
from .scorer import BASE
from .simulator import SIMULATIONS, simulate
from .storage import Storage

BASE_DIR = Path(__file__).resolve().parent.parent
MAX_UPLOAD_BYTES = 10 * 1024 * 1024


def create_app(db_path: str | None = None, demo: bool | None = None, password: str | None = None) -> Flask:
    """demo=True (env DEMO_MODE=1): public showcase - sample log only, no uploads / edits / deletes.
    password (env APP_PASSWORD): if set, every request needs HTTP Basic auth with that password."""
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_BYTES
    demo = os.environ.get("DEMO_MODE") == "1" if demo is None else demo
    password = os.environ.get("APP_PASSWORD") if password is None else password
    db_path = db_path or os.environ.get("SOC_DB_PATH") or str(BASE_DIR / "data" / "soc.db")
    Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    store = Storage(db_path)

    @app.before_request
    def guard():
        if password:
            auth = request.authorization
            if not auth or not hmac.compare_digest((auth.password or "").encode(), password.encode()):
                return Response("Authentication required", 401, {"WWW-Authenticate": 'Basic realm="SOC Analyzer"'})
        if demo and request.method not in ("GET", "HEAD") and request.path != "/api/analyze-sample":
            return jsonify(error="Disabled in public demo mode."), 403

    @app.get("/api/config")
    def config():
        return jsonify(demo=demo)

    @app.get("/api/rules")
    def rules():
        return jsonify([{"rule": k, "title": t, "mitre": m, "base": BASE.get(k), "description": RULE_INFO[k],
                         "type": "ML" if k == "ML_ANOMALY" else "Rule"} for k, (t, m) in RULES.items()])

    @app.get("/api/evaluation")
    def evaluation():
        return jsonify(evaluate())

    @app.get("/api/simulations")
    def simulations():
        return jsonify([{"key": k, "title": v[0]} for k, v in SIMULATIONS.items()])

    @app.get("/api/simulations/<name>")
    def simulation(name):
        if name not in SIMULATIONS:
            abort(404)
        return jsonify(simulate(name))

    @app.get("/api/feedback")
    def feedback():
        m = learn(store.get_verdicts())
        return jsonify(
            sources=[{"rule": RULES[r][0], "source": s, "penalty": SAME_SOURCE_PENALTY}
                     for r, s in sorted(m["false_sources"])],
            rules=[{"rule": RULES[r][0], "verdicts": t, "false_positives": w, "penalty": rule_penalty(t, w)}
                   for r, (t, w) in sorted(m["rules"].items())],
            confirmed=len(m["real_sources"]), min_verdicts=RULE_MIN_VERDICTS)

    @app.delete("/api/feedback")
    def reset_feedback():
        store.clear_feedback()
        return "", 204

    @app.get("/healthz")
    def healthz():
        return "ok"

    @app.after_request
    def headers(resp):
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        return resp

    @app.get("/")
    def index():
        return render_template("index.html")

    @app.post("/api/analyze")
    def analyze():
        f = request.files.get("file")
        if not f or not f.filename:
            return jsonify(error="No file uploaded."), 400
        text = f.read().decode("utf-8", errors="replace")
        if not text.strip():
            return jsonify(error="The file is empty."), 400
        year = request.form.get("year", type=int)
        run_id = analyze_text(text, os.path.basename(f.filename)[:120], store, year)
        return jsonify(run_id=run_id), 201

    @app.post("/api/analyze-sample")
    def analyze_sample():
        p = BASE_DIR / "sample_logs" / "auth_sample.log"
        if not p.exists():
            return jsonify(error="Sample log missing. Run generate_sample.py."), 404
        run_id = analyze_text(p.read_text(encoding="utf-8"), "auth_sample.log", store, 2026)
        if demo:
            store.prune(keep=10)   # public demo: keep the database from growing forever
        return jsonify(run_id=run_id), 201

    @app.get("/api/runs")
    def runs():
        return jsonify(store.list_runs())

    @app.get("/api/runs/<int:run_id>")
    def run(run_id):
        r = store.get_run(run_id)
        if not r:
            abort(404)
        return jsonify(r)

    @app.delete("/api/runs/<int:run_id>")
    def delete_run(run_id):
        if not store.delete_run(run_id):
            abort(404)
        return "", 204

    def filtered(run_id):
        if not store.get_run(run_id):
            abort(404)
        alerts = store.get_alerts(run_id)
        sev, rule = request.args.get("severity"), request.args.get("rule")
        q = (request.args.get("q") or "").lower().strip()
        if sev:
            alerts = [a for a in alerts if a["severity"] == sev]
        if rule:
            alerts = [a for a in alerts if a["rule"] == rule]
        if q:
            alerts = [a for a in alerts if q in " ".join(
                str(a.get(k) or "") for k in ("title", "ip", "user", "host", "details", "mitre")).lower()]
        return alerts

    @app.get("/api/runs/<int:run_id>/alerts")
    def alerts(run_id):
        return jsonify(filtered(run_id))

    @app.get("/api/runs/<int:run_id>/incidents")
    def incidents(run_id):
        if not store.get_run(run_id):
            abort(404)
        return jsonify(build_incidents(store.get_alerts(run_id)))

    STATUSES = {"new", "investigating", "resolved", "false_positive"}

    @app.patch("/api/alerts/<int:alert_id>")
    def update_alert(alert_id):
        body = request.get_json(silent=True) or {}
        status, note = body.get("status"), str(body.get("note", ""))[:1000]
        if status not in STATUSES:
            return jsonify(error=f"status must be one of {sorted(STATUSES)}"), 400
        if not store.set_status(alert_id, status, note):
            abort(404)
        return jsonify(ok=True)

    @app.get("/api/runs/<int:run_id>/report")
    def report(run_id):
        r = store.get_run(run_id)
        if not r:
            abort(404)
        al = store.get_alerts(run_id)
        return render_template("report.html", run=r, alerts=al, incidents=build_incidents(al))

    @app.get("/api/runs/<int:run_id>/export.csv")
    def export_csv(run_id):
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["id", "severity", "score", "rule", "title", "mitre", "ip", "user", "host",
                    "first_seen", "last_seen", "count", "details", "sla", "status", "note"])
        for a in filtered(run_id):
            cells = [a["id"], a["severity"], a["score"], a["rule"], a["title"], a["mitre"], a["ip"] or "",
                     a["user"] or "", a["host"], a["first_seen"], a["last_seen"], a["count"], a["details"],
                     a["response"]["sla"], a["status"], a["note"]]
            # neutralise spreadsheet formula injection from attacker-controlled log content
            w.writerow([("'" + c) if isinstance(c, str) and c[:1] in "=+-@" else c for c in cells])
        return Response(buf.getvalue(), mimetype="text/csv",
                        headers={"Content-Disposition": f"attachment; filename=soc_report_{run_id}.csv"})

    return app
