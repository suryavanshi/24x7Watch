from contextlib import closing
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
from threading import Thread
import unittest

from watch247.training import reward


class PipelineTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.db = self.root / "audit.sqlite3"

    def cli(self, command, *args, success=True):
        result = subprocess.run(
            [sys.executable, "-m", "watch247", command, "--db", str(self.db), *args],
            capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(result.returncode, 0 if success else 1, result.stderr)
        return [json.loads(line) for line in result.stdout.splitlines()]

    def test_replay_local_inference_review_and_offline_reward(self):
        self.assertEqual(len(self.cli("scan", "examples/synthetic.ndjson")), 3)
        bodies = []

        class ModelHandler(BaseHTTPRequestHandler):
            def do_POST(self):
                bodies.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
                body = json.dumps({"choices": [{"finish_reason": "stop", "message": {
                    "content": '{"verdict":"suspicious","evidence":[6]}',
                    "reasoning_content": "inference internals must not be retained",
                }}]}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        with HTTPServer(("127.0.0.1", 0), ModelHandler) as server:
            thread = Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                [output] = self.cli("triage", "--base-url", f"http://127.0.0.1:{server.server_port}/v1")
            finally:
                server.shutdown()
                thread.join(timeout=2)
        self.assertEqual(output["assessment"], {"verdict": "suspicious", "evidence": [6]})
        self.assertEqual(bodies[0]["model"], "thinkingmachines/Inkling-2-Mini")
        self.assertNotIn("tools", bodies[0])
        self.assertNotIn("demo-org", json.dumps(bodies))
        self.assertNotIn("demo-admin", json.dumps(bodies))
        self.assertNotIn("synthetic-id", json.dumps(bodies))
        self.assertEqual(self.cli("cases"), [])
        [captured] = self.cli("capture", "--group", "opaque-pilot-family")
        [pending] = self.cli("cases", "--pending")
        self.assertEqual(pending["case_id"], captured["case_id"])
        empty_path = self.root / "unreviewed.jsonl"
        self.cli("export-rl", "--split", pending["split"], "--output", str(empty_path))
        self.assertEqual(empty_path.read_text(), "")
        self.cli("review", captured["case_id"], "--verdict", "suspicious", "--evidence", "6")
        self.assertEqual(self.cli("cases", "--pending"), [])
        path = self.root / "reviewed.jsonl"
        self.cli("export-rl", "--split", pending["split"], "--output", str(path))
        exported = json.loads(path.read_text())
        self.assertEqual(reward(output["assessment"], exported), 1.0)
        self.assertEqual(reward({"verdict": "suspicious", "evidence": [999]}, exported), 0.0)
        self.assertNotIn("opaque-pilot-family", path.read_text())
        self.assertNotIn("inference internals", path.read_text())
        if os.name == "posix":
            self.assertEqual(path.stat().st_mode & 0o077, 0)
        self.cli("export-rl", "--split", pending["split"], "--output", str(path), success=False)
        self.assertEqual(json.loads(path.read_text()), exported)

    def test_original_db_schema_migrates_and_preserves_existing_findings(self):
        with closing(sqlite3.connect(self.db)) as conn:
            conn.executescript("""
              CREATE TABLE events (event_key TEXT PRIMARY KEY, kind TEXT NOT NULL,
                event_time TEXT NOT NULL, actor TEXT, repo TEXT, repo_key TEXT,
                token_key TEXT, bucket INTEGER NOT NULL);
              CREATE TABLE findings (finding_id TEXT PRIMARY KEY, rule TEXT NOT NULL,
                event_time TEXT NOT NULL, evidence TEXT NOT NULL);
              INSERT INTO events VALUES ('old-key','repo.update_settings',
                '2026-12-01T10:00:01.000000+00:00', 'private-name', NULL, NULL, NULL, 2993532);
              INSERT INTO findings VALUES ('original','repo_set_public',
                '2026-12-01T10:00:01.000000+00:00','{"event_key":"old-key"}');
            """)
        [finding] = self.cli("findings")
        self.assertEqual(finding["finding_id"], "original")
        [captured] = self.cli("capture", "--group", "old-case")
        event = captured["case"]["events"][0]
        self.assertEqual(event["kind"], "repository_set_public")
        self.assertEqual(event["actor"], 1)
