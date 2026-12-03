"""Persist events and findings atomically in a single-organization database."""

from contextlib import closing
import json
import sqlite3
from pathlib import Path

from .events import Event, digest

BUCKET_SECONDS = 600
REPO_THRESHOLD = 5
SECURITY_DISABLED = {
    "org.settings.sso.disable",
    "org.settings.security.2fa.disable",
    "org.settings.network.ip_restriction.disable",
    "org.settings.network.auth_enforcement.disable",
    "org.token_approval.disabled",
    "org.token_repo_scope.disabled",
}


class Store:
    def __init__(self, path: Path):
        self.db = sqlite3.connect(path)
        self.db.row_factory = sqlite3.Row
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS events (
                event_key TEXT PRIMARY KEY, kind TEXT NOT NULL,
                event_time TEXT NOT NULL, actor TEXT, repo TEXT,
                repo_key TEXT, token_key TEXT, bucket INTEGER NOT NULL,
                request_result TEXT, public_setting INTEGER
            );
            CREATE INDEX IF NOT EXISTS access_window
                ON events(token_key, bucket, repo_key);
            CREATE INDEX IF NOT EXISTS event_window
                ON events(bucket, event_time, event_key);
            CREATE TABLE IF NOT EXISTS findings (
                finding_id TEXT PRIMARY KEY, rule TEXT NOT NULL,
                event_time TEXT NOT NULL, evidence TEXT NOT NULL
            );
        """)
        # Earlier MVP databases lack these two columns.
        with self.db:
            columns = {r["name"] for r in self.db.execute("PRAGMA table_info(events)")}
            if "request_result" not in columns:
                self.db.execute("ALTER TABLE events ADD COLUMN request_result TEXT")
            if "public_setting" not in columns:
                self.db.execute("ALTER TABLE events ADD COLUMN public_setting INTEGER")

    def close(self):
        self.db.close()

    def ingest(self, events: list[Event]) -> list[dict]:
        findings = []
        # Use a consistent order within each batch. Buckets still accept late arrivals.
        with self.db, closing(self.db.cursor()) as cur:
            for ev in sorted(events, key=lambda e: (e.at, e.time, e.key)):
                bucket = ev.at // BUCKET_SECONDS
                cur.execute(
                    "INSERT INTO events (event_key, kind, event_time, actor, repo, repo_key, "
                    "token_key, bucket, request_result, public_setting) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                    "ON CONFLICT(event_key) DO NOTHING",
                    (ev.key, ev.kind, ev.time, ev.actor, ev.repo, ev.repo_key, ev.token_key, bucket, ev.request_result, ev.public_setting),
                )
                if not cur.rowcount:
                    continue

                evidence = {"event_key": ev.key, "event_type": ev.kind}
                if ev.actor:
                    evidence["actor"] = ev.actor
                if ev.public_setting:
                    self._record(cur, findings, "repo_set_public", ev.time, ev.key, evidence)
                if ev.kind in SECURITY_DISABLED:
                    self._record(cur, findings, "security_control_disabled", ev.time, ev.key, evidence)
                if ev.token_key and ev.repo_key and ev.request_result == "allowed_read_success_response":
                    repos = cur.execute(
                        "SELECT MIN(repo) AS repo FROM events "
                        "WHERE token_key=? AND bucket=? AND repo_key IS NOT NULL "
                        "AND request_result='allowed_read_success_response' "
                        "GROUP BY repo_key ORDER BY repo LIMIT ?",
                        (ev.token_key, bucket, REPO_THRESHOLD),
                    ).fetchall()
                    if len(repos) >= REPO_THRESHOLD:
                        self._record(cur, findings, "bulk_private_repo_reads", ev.time,
                                     f"{ev.token_key}:{bucket}", {
                                         **evidence, "bucket_start_epoch": bucket * BUCKET_SECONDS,
                                         "window_seconds": BUCKET_SECONDS,
                                         "at_least_distinct_repositories": REPO_THRESHOLD,
                                         "sample_repositories": [r["repo"] for r in repos],
                                     })
        return findings

    @staticmethod
    def _record(cur, findings, rule, at, key, evidence):
        finding_id = digest(f"{rule}:{key}")
        cur.execute(
            "INSERT INTO findings VALUES (?, ?, ?, ?) ON CONFLICT(finding_id) DO NOTHING",
            (finding_id, rule, at, json.dumps(evidence, sort_keys=True)),
        )
        if cur.rowcount:
            findings.append(dict(finding_id=finding_id, rule=rule, event_time=at, evidence=evidence))

    def findings(self, limit: int):
        for r in self.db.execute(
            "SELECT * FROM findings ORDER BY event_time DESC, finding_id LIMIT ?", (limit,)
        ):
            yield {**dict(r), "evidence": json.loads(r["evidence"])}
