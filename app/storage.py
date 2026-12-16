"""Module 5b - Logger / Storage: SQLite audit trail of every analysis run."""
from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from datetime import datetime

from .feedback import adjust, learn, source_of

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    filename TEXT NOT NULL,
    created_at TEXT NOT NULL,
    summary TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    score INTEGER NOT NULL,
    severity TEXT NOT NULL,
    rule TEXT NOT NULL,
    body TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_alerts_run ON alerts(run_id);
CREATE TABLE IF NOT EXISTS alert_status (
    alert_id INTEGER PRIMARY KEY REFERENCES alerts(id) ON DELETE CASCADE,
    status TEXT NOT NULL,
    note TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL
);
-- analyst verdicts: kept even when the analysis they came from is deleted
CREATE TABLE IF NOT EXISTS feedback (
    alert_id INTEGER PRIMARY KEY,
    rule TEXT NOT NULL,
    source TEXT NOT NULL,
    verdict TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
"""


def _default(o):
    if isinstance(o, datetime):
        return o.isoformat(sep=" ")
    raise TypeError(type(o))


class Storage:
    def __init__(self, path: str):
        self.path = path
        with self._conn() as c:
            c.executescript(SCHEMA)

    def _conn(self):
        c = sqlite3.connect(self.path)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA foreign_keys=ON")
        return c

    def save_run(self, filename: str, summary: dict, alerts: list[dict]) -> int:
        with closing(self._conn()) as c, c:
            cur = c.execute("INSERT INTO runs(filename, created_at, summary) VALUES (?,?,?)",
                            (filename, datetime.now().isoformat(sep=" ", timespec="seconds"),
                             json.dumps(summary, default=_default)))
            run_id = cur.lastrowid
            c.executemany(
                "INSERT INTO alerts(run_id, score, severity, rule, body) VALUES (?,?,?,?,?)",
                [(run_id, a["score"], a["severity"], a["rule"], json.dumps(a, default=_default)) for a in alerts])
            return run_id

    def list_runs(self) -> list[dict]:
        with closing(self._conn()) as c:
            rows = c.execute("SELECT * FROM runs ORDER BY id DESC LIMIT 50").fetchall()
        return [{"id": r["id"], "filename": r["filename"], "created_at": r["created_at"],
                 "summary": json.loads(r["summary"])} for r in rows]

    def get_run(self, run_id: int) -> dict | None:
        with closing(self._conn()) as c:
            r = c.execute("SELECT * FROM runs WHERE id=?", (run_id,)).fetchone()
        if not r:
            return None
        summary = json.loads(r["summary"])
        alerts = self.get_alerts(run_id)      # scores may have changed through analyst feedback
        summary["severity"] = {s: sum(a["severity"] == s for a in alerts) for s in summary["severity"]}
        summary["max_score"] = max((a["score"] for a in alerts), default=0)
        return {"id": r["id"], "filename": r["filename"], "created_at": r["created_at"], "summary": summary}

    def get_verdicts(self) -> list[dict]:
        with closing(self._conn()) as c:
            rows = c.execute("SELECT rule, source, verdict FROM feedback ORDER BY updated_at, alert_id").fetchall()
        return [dict(r) for r in rows]

    def clear_feedback(self) -> None:
        with closing(self._conn()) as c, c:
            c.execute("DELETE FROM feedback")

    def get_alerts(self, run_id: int) -> list[dict]:
        with closing(self._conn()) as c:
            rows = c.execute(
                "SELECT a.id, a.body, s.status, s.note, s.updated_at FROM alerts a "
                "LEFT JOIN alert_status s ON s.alert_id = a.id WHERE a.run_id=? ORDER BY a.score DESC, a.id",
                (run_id,)).fetchall()
        out = []
        for r in rows:
            a = json.loads(r["body"])
            a.update(id=r["id"], status=r["status"] or "new", note=r["note"] or "", status_updated=r["updated_at"])
            out.append(a)
        adjust(out, learn(self.get_verdicts()))
        return sorted(out, key=lambda a: -a["score"])

    def set_status(self, alert_id: int, status: str, note: str) -> bool:
        with closing(self._conn()) as c, c:
            row = c.execute("SELECT rule, body FROM alerts WHERE id=?", (alert_id,)).fetchone()
            if not row:
                return False
            now = datetime.now().isoformat(sep=" ")
            if status in ("false_positive", "resolved"):
                c.execute("INSERT OR REPLACE INTO feedback VALUES (?,?,?,?,?)",
                          (alert_id, row["rule"], source_of(json.loads(row["body"])), status, now))
            else:
                c.execute("DELETE FROM feedback WHERE alert_id=?", (alert_id,))
            c.execute(
                "INSERT INTO alert_status(alert_id, status, note, updated_at) VALUES (?,?,?,?) "
                "ON CONFLICT(alert_id) DO UPDATE SET status=excluded.status, note=excluded.note, "
                "updated_at=excluded.updated_at",
                (alert_id, status, note, datetime.now().isoformat(sep=" ", timespec="seconds")))
            return True

    def prune(self, keep: int) -> None:
        with closing(self._conn()) as c, c:
            c.execute("DELETE FROM runs WHERE id NOT IN (SELECT id FROM runs ORDER BY id DESC LIMIT ?)", (keep,))

    def delete_run(self, run_id: int) -> bool:
        with closing(self._conn()) as c, c:
            return c.execute("DELETE FROM runs WHERE id=?", (run_id,)).rowcount > 0
