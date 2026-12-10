# AI-Powered SOC Log Analyzer with Risk Scoring and Incident Response Suggestions

Graduation project (TM471) - Fouad Mohamed Awadallah, Arab Open University. Supervisor: Dr. Ibrahim Gomaa.

## Pipeline (matches the report)
`Log Ingestion -> Parse & Detect -> Risk Score -> Response Suggestions -> Dashboard -> Logged to SQLite`

| Module | File | Role |
|---|---|---|
| Log Parser | `app/parser.py` | Regex parsing of Linux auth.log / syslog (and ISO timestamps) into events |
| Event Detector | `app/detector.py` | 8 transparent rules: brute force, username enumeration, success-after-failures (attack chain), suspicious sudo, failed su/sudo, privileged-group change, new account, off-hours login |
| ML Anomaly Detection | `app/ml.py` | Isolation Forest implemented from scratch (numpy): learns normal per-IP behaviour from the log itself (unsupervised, no labels) and flags unusual sources, with the deviating features explained |
| Incident Correlation | `app/correlation.py` | Merges related alerts (same IP / same host within 15 min) into incidents with a kill-chain timeline and generated narrative |
| Risk Scorer | `app/scorer.py` | 0-100 score = base + frequency + privilege + timing + host criticality + external IP + attack chain; returns a per-factor breakdown |
| Response Engine | `app/responder.py` | NIST-phased playbooks (containment, eradication, recovery, post-incident) + SLA per severity |
| Controller / Logger | `app/controller.py`, `app/storage.py` | Orchestration and SQLite audit trail |
| Analyst workflow | `app/storage.py`, `/api/alerts/<id>` | Per-alert status (new / investigating / resolved / false positive) and notes; printable report at `/api/runs/<id>/report` |
| Dashboard | `app/templates`, `app/static` | Flask + Chart.js UI: KPIs, charts, search/filter, alert drawer, CSV export |

## Run
```powershell
python -m venv .venv
.\.venv\Scripts\python -m pip install -r requirements.txt
.\.venv\Scripts\python generate_sample.py   # optional: regenerate the simulated log
.\.venv\Scripts\python run.py               # open http://127.0.0.1:5000
.\.venv\Scripts\python -m pytest -q tests   # unit + integration tests
```
Click **Run sample log** or upload your own `auth.log`. Note: syslog lines have no year - the current year is assumed.

## Security notes
Logs are attacker-controlled, so the UI escapes every log-derived value (no XSS), CSV export neutralises formula injection, uploads are capped at 10 MB, and the server binds to localhost only.

## Scope (per report)
Rule-based and educational: no real-time streaming, no ML anomaly detection, no automatic blocking.

## Deploy online (Render, free tier)
Firebase Hosting only serves static files, so it cannot run this Flask app. Use Render / PythonAnywhere / Railway.

1. Push the `soc_analyzer` folder to a GitHub repository (the `.gitignore` already excludes `.venv` and `data/`).
2. On https://render.com choose **New > Blueprint** (or Web Service), select the repo. `render.yaml` configures everything.
3. Open the generated URL. Free instances sleep after idle time, so the first load takes ~30 s.

Environment variables:
| Variable | Meaning |
|---|---|
| `DEMO_MODE=1` | Public showcase: only the bundled sample log can be analysed; uploads, edits and deletes return 403. **Keep this on for any public URL.** |
| `APP_PASSWORD` | If set, the whole site asks for HTTP Basic auth (any username, this password). Use it, with `DEMO_MODE` unset, to allow real uploads for yourself. |
| `SOC_DB_PATH` | SQLite file location (free hosts have an ephemeral disk, so data resets on redeploy). |

Never upload real production logs to a public deployment; they contain IPs and usernames.
