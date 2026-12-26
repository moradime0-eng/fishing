"""Small SQLite repository for messages, detections and safety actions.

Each operation uses a short-lived connection, which is convenient for Flask's
request lifecycle and keeps the demo easy to inspect with the sqlite3 CLI.
"""

from __future__ import annotations

from collections import Counter
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sqlite3
from typing import Mapping

from .constants import PHISHING, SAFE, SUSPICIOUS


SCHEMA = """
CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    sample_id TEXT NOT NULL DEFAULT '',
    template_id TEXT NOT NULL DEFAULT '',
    group_id TEXT NOT NULL DEFAULT '',
    language TEXT NOT NULL DEFAULT 'en',
    label TEXT NOT NULL DEFAULT 'unknown',
    sender TEXT NOT NULL DEFAULT '',
    subject TEXT NOT NULL DEFAULT '',
    body TEXT NOT NULL DEFAULT '',
    link_url TEXT NOT NULL DEFAULT '',
    attachment_name TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT 'synthetic',
    risk_score INTEGER NOT NULL DEFAULT 0,
    verdict TEXT NOT NULL DEFAULT 'safe',
    reasons_json TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL DEFAULT 'inbox',
    warning INTEGER NOT NULL DEFAULT 0,
    link_enabled INTEGER NOT NULL DEFAULT 1,
    released INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS detections (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source TEXT NOT NULL,
    language TEXT NOT NULL DEFAULT 'en',
    ground_truth TEXT NOT NULL DEFAULT 'unknown',
    verdict TEXT NOT NULL,
    risk_score INTEGER NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS domain_blocklist (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    domain TEXT NOT NULL UNIQUE,
    reason TEXT NOT NULL DEFAULT 'manual',
    active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS simulation_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    message_id INTEGER,
    event_type TEXT NOT NULL DEFAULT 'login_submit',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_messages_status ON messages(status);
CREATE INDEX IF NOT EXISTS idx_messages_created ON messages(created_at);
CREATE INDEX IF NOT EXISTS idx_detections_created ON detections(created_at);
CREATE INDEX IF NOT EXISTS idx_blocklist_active ON domain_blocklist(active);
"""


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _text(value) -> str:
    return "" if value is None else str(value)


def _row_dict(row: sqlite3.Row | None) -> dict | None:
    if row is None:
        return None
    item = dict(row)
    if "reasons_json" in item:
        try:
            item["reasons"] = json.loads(item.pop("reasons_json"))
        except (TypeError, json.JSONDecodeError):
            item["reasons"] = []
    for field in ("warning", "link_enabled", "released", "active"):
        if field in item:
            item[field] = bool(item[field])
    return item


class Database:
    """Persistence API used by both the web app and blocker tests."""

    def __init__(self, path: str | Path) -> None:
        self.path = str(path)

    @contextmanager
    def connection(self):
        connection = sqlite3.connect(self.path, timeout=10)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        try:
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def init_db(self) -> None:
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        with self.connection() as connection:
            connection.executescript(SCHEMA)

    def count_messages(self, status: str | None = None) -> int:
        with self.connection() as connection:
            if status is None:
                row = connection.execute("SELECT COUNT(*) FROM messages").fetchone()
            else:
                row = connection.execute(
                    "SELECT COUNT(*) FROM messages WHERE status = ?", (status,)
                ).fetchone()
            return int(row[0])

    def insert_message(
        self,
        message: Mapping,
        analysis: Mapping,
        *,
        status: str = "inbox",
        warning: bool = False,
        link_enabled: bool = True,
        released: bool = False,
        detection_source: str | None = None,
    ) -> int:
        """Store a synthetic message and its detection in one transaction."""

        if status not in {"inbox", "quarantine"}:
            raise ValueError("status must be inbox or quarantine")
        created_at = utc_now()
        source = _text(message.get("source") or detection_source or "synthetic")
        with self.connection() as connection:
            cursor = connection.execute(
                """
                INSERT INTO messages (
                    sample_id, template_id, group_id, language, label, sender,
                    subject, body, link_url, attachment_name, source, risk_score,
                    verdict, reasons_json, status, warning, link_enabled, released,
                    created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    _text(message.get("sample_id")), _text(message.get("template_id")),
                    _text(message.get("group_id")), _text(message.get("language") or "en"),
                    _text(message.get("label") or "unknown"), _text(message.get("sender")),
                    _text(message.get("subject")), _text(message.get("body")),
                    _text(message.get("link_url")), _text(message.get("attachment_name")),
                    source, int(analysis.get("risk_score", 0)), _text(analysis.get("verdict", SAFE)),
                    json.dumps(list(analysis.get("reasons", [])), ensure_ascii=False),
                    status, int(bool(warning)), int(bool(link_enabled)), int(bool(released)),
                    created_at,
                ),
            )
            message_id = int(cursor.lastrowid)
            connection.execute(
                """
                INSERT INTO detections (source, language, ground_truth, verdict, risk_score, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    detection_source or source, _text(message.get("language") or "en"),
                    _text(message.get("label") or "unknown"), _text(analysis.get("verdict", SAFE)),
                    int(analysis.get("risk_score", 0)), created_at,
                ),
            )
            return message_id

    def record_detection(
        self, *, source: str, language: str, ground_truth: str, analysis: Mapping
    ) -> int:
        """Record only metadata for a pasted test; never store its pasted body."""

        with self.connection() as connection:
            cursor = connection.execute(
                """
                INSERT INTO detections (source, language, ground_truth, verdict, risk_score, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    source, language or "en", ground_truth or "unknown",
                    _text(analysis.get("verdict", SAFE)), int(analysis.get("risk_score", 0)),
                    utc_now(),
                ),
            )
            return int(cursor.lastrowid)

    def list_messages(
        self, status: str | None = None, limit: int | None = 100, offset: int = 0
    ) -> list[dict]:
        query = "SELECT * FROM messages"
        params: list = []
        if status is not None:
            query += " WHERE status = ?"
            params.append(status)
        query += " ORDER BY created_at DESC, id DESC"
        if limit is not None:
            query += " LIMIT ? OFFSET ?"
            params.extend([limit, offset])
        with self.connection() as connection:
            rows = connection.execute(query, params).fetchall()
        return [_row_dict(row) for row in rows]

    def get_message(self, message_id: int) -> dict | None:
        with self.connection() as connection:
            row = connection.execute("SELECT * FROM messages WHERE id = ?", (message_id,)).fetchone()
        return _row_dict(row)

    def release_message(self, message_id: int) -> bool:
        """Release a false positive; domain blocks require a separate action."""

        with self.connection() as connection:
            cursor = connection.execute(
                """
                UPDATE messages
                SET status = 'inbox', warning = 0, link_enabled = 1, released = 1
                WHERE id = ?
                """,
                (message_id,),
            )
            return cursor.rowcount > 0

    def quarantine_message(self, message_id: int) -> bool:
        with self.connection() as connection:
            cursor = connection.execute(
                """
                UPDATE messages
                SET status = 'quarantine', warning = 0, link_enabled = 0, released = 0
                WHERE id = ?
                """,
                (message_id,),
            )
            return cursor.rowcount > 0

    def warn_message(self, message_id: int) -> bool:
        with self.connection() as connection:
            cursor = connection.execute(
                """
                UPDATE messages
                SET status = 'inbox', warning = 1, link_enabled = 0, released = 0
                WHERE id = ?
                """,
                (message_id,),
            )
            return cursor.rowcount > 0

    def block_domain(self, domain: str, reason: str = "manual") -> int:
        domain = _text(domain).strip().lower().rstrip(".")
        if not domain:
            raise ValueError("A domain is required")
        with self.connection() as connection:
            connection.execute(
                """
                INSERT INTO domain_blocklist (domain, reason, active, created_at)
                VALUES (?, ?, 1, ?)
                ON CONFLICT(domain) DO UPDATE SET active = 1, reason = excluded.reason
                """,
                (domain, reason or "manual", utc_now()),
            )
            row = connection.execute(
                "SELECT id FROM domain_blocklist WHERE domain = ?", (domain,)
            ).fetchone()
            return int(row[0])

    def unblock_domain(self, domain_id: int) -> bool:
        with self.connection() as connection:
            cursor = connection.execute(
                "UPDATE domain_blocklist SET active = 0 WHERE id = ?", (domain_id,)
            )
            return cursor.rowcount > 0

    def list_blocklist(self, active_only: bool = True) -> list[dict]:
        query = "SELECT * FROM domain_blocklist"
        if active_only:
            query += " WHERE active = 1"
        query += " ORDER BY domain"
        with self.connection() as connection:
            rows = connection.execute(query).fetchall()
        return [_row_dict(row) for row in rows]

    def active_blocked_domains(self) -> set[str]:
        return {row["domain"] for row in self.list_blocklist(active_only=True)}

    def is_domain_blocked(self, domain: str) -> bool:
        domain = _text(domain).strip().lower().rstrip(".")
        return any(
            domain == blocked or domain.endswith("." + blocked)
            for blocked in self.active_blocked_domains()
        )

    def record_simulation_submit(self, message_id: int | None = None) -> int:
        """Record only an event marker; no credentials or form values are read."""

        with self.connection() as connection:
            cursor = connection.execute(
                """
                INSERT INTO simulation_events (message_id, event_type, created_at)
                VALUES (?, 'login_submit', ?)
                """,
                (message_id, utc_now()),
            )
            return int(cursor.lastrowid)

    def simulation_submit_count(self) -> int:
        with self.connection() as connection:
            row = connection.execute("SELECT COUNT(*) FROM simulation_events").fetchone()
            return int(row[0])

    def stats(self) -> dict:
        """Aggregate data for the dashboard's dependency-free CSS charts."""

        with self.connection() as connection:
            detection_rows = connection.execute(
                "SELECT verdict, language, source, created_at FROM detections"
            ).fetchall()
            status_rows = connection.execute(
                "SELECT status, COUNT(*) AS count FROM messages GROUP BY status"
            ).fetchall()
            simulation_count = connection.execute(
                "SELECT COUNT(*) FROM simulation_events"
            ).fetchone()[0]
        by_verdict = {SAFE: 0, SUSPICIOUS: 0, PHISHING: 0}
        by_language: Counter[str] = Counter()
        by_source: Counter[str] = Counter()
        daily: Counter[str] = Counter()
        for row in detection_rows:
            verdict = row["verdict"]
            by_verdict[verdict] = by_verdict.get(verdict, 0) + 1
            by_language[row["language"]] += 1
            by_source[row["source"]] += 1
            daily[row["created_at"][:10]] += 1
        by_status = {row["status"]: int(row["count"]) for row in status_rows}
        days = []
        today = datetime.now(timezone.utc).date()
        for offset in range(6, -1, -1):
            day = (today - timedelta(days=offset)).isoformat()
            days.append({"date": day, "count": daily.get(day, 0)})
        return {
            "total_detections": len(detection_rows),
            "by_verdict": by_verdict,
            "by_language": dict(by_language),
            "by_source": dict(by_source),
            "by_status": by_status,
            "inbox": int(by_status.get("inbox", 0)),
            "quarantine": int(by_status.get("quarantine", 0)),
            "daily": days,
            "simulation_submits": int(simulation_count),
        }
