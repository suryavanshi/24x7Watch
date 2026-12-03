from contextlib import closing
import gzip
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest

from watch247.events import normalize
from watch247.store import Store

AT = "2026-12-01T10:00:00Z"
SYNTHETIC = Path("examples/synthetic.ndjson")


def request(n, *, repo=None, outcome="allowed", private=True, token="token-id", at=AT,
            method="GET", git=None, status=200):
    row = {
        "schemaVersion": 1, "id": f"event-{n}", "type": "repo_request", "time": at,
        "token": {"id": token, "last4": "SECR"},
        "ip": "203.0.113.1",
        "data": {"outcome": outcome, "statusCode": status, "method": method, "path": "hidden.txt",
                 "repo": {"name": f"demo/model-{n if repo is None else repo}",
                          "type": "model", "private": private}},
    }
    if git:
        row["data"]["gitService"] = git
    return row


class MonitorTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.db = self.root / "db.sqlite3"

    def cli(self, command, *args):
        return subprocess.run([sys.executable, "-m", "watch247", command, *map(str, args),
                               "--db", str(self.db)], capture_output=True, text=True, check=False)

    @staticmethod
    def findings(output):
        return [json.loads(line) for line in output.splitlines()]

    def test_cli_demo_replay_and_restart(self):
        first = self.cli("scan", SYNTHETIC)
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertEqual({f["rule"] for f in self.findings(first.stdout)},
                         {"repo_set_public", "security_control_disabled", "bulk_private_repo_reads"})
        replay = self.cli("scan", SYNTHETIC)
        self.assertEqual((replay.returncode, replay.stdout), (0, ""))
        self.assertEqual(len(self.findings(self.cli("findings").stdout)), 3)

    def test_gzip_stream_and_export_json_array(self):
        zipped = self.root / "stream.ndjson.gz"
        zipped.write_bytes(gzip.compress(SYNTHETIC.read_bytes()))
        self.assertEqual(len(self.findings(self.cli("scan", zipped).stdout)), 3)
        export = self.root / "audit.json"
        export.write_text(json.dumps([{
            "_id": "export-one", "createdAt": AT, "type": "repo.update_settings",
            "data": {"private": False}, "message": "not persisted"
        }]))
        res = self.cli("scan", export)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(self.findings(res.stdout)[0]["rule"], "repo_set_public")
        self.assertEqual(self.cli("scan", export).stdout, "")

    def test_malformed_file_has_no_partial_writes_and_hides_content(self):
        src = self.root / "bad.jsonl"
        src.write_bytes(SYNTHETIC.read_bytes() + b"secret-broken-input\n")
        res = self.cli("scan", src)
        self.assertEqual(res.returncode, 1)
        self.assertNotIn("secret-broken-input", res.stderr)
        self.assertEqual(self.cli("findings").stdout, "")
        with closing(sqlite3.connect(self.db)) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM events").fetchone()[0], 0)

    def test_benign_requests_and_repo_settings(self):
        rows = [request(i, repo=0) for i in range(5)] + [
            request(6, outcome="denied"), request(7, private=False),
            request(8, token=None), request(9, method="POST", git="git-receive-pack"),
            request(10, method="HEAD"), request(11, status=500), request(12, status=None),
        ] + [{"id": "private", "time": AT, "type": "repo.update_settings",
              "data": {"private": True}}]
        with closing(Store(self.db)) as store:
            self.assertEqual(store.ingest([normalize(r) for r in rows]), [])
            self.assertEqual(list(store.findings(100)), [])
            self.assertEqual(store.ingest([normalize(request(i, status=503)) for i in range(20, 25)]), [])
            self.assertEqual(store.ingest([normalize(request(i, status=None)) for i in range(30, 35)]), [])

    def test_reads_across_batches_and_immutable_dedup(self):
        with closing(Store(self.db)) as store:
            self.assertEqual(store.ingest([normalize(request(i)) for i in range(4)]), [])
        with closing(Store(self.db)) as store:
            rows = [request(4, method="POST", git="git-upload-pack"), request(5)]
            hits = store.ingest([normalize(r) for r in rows])
            self.assertEqual(len(hits), 1)
            self.assertEqual(hits[0]["rule"], "bulk_private_repo_reads")
            self.assertEqual(len(hits[0]["evidence"]["sample_repositories"]), 5)
            self.assertEqual(store.ingest([normalize(request(4, repo=999))]), [])
            persisted = "\n".join(store.db.iterdump())
            for raw in ("token-id", "SECR", "203.0.113.1", "hidden.txt"):
                self.assertNotIn(raw, persisted)

    def test_windows_distinct_tokens_and_late_events(self):
        inside, later = "2026-12-01T10:09:59Z", "2026-12-01T10:10:00Z"
        rows = [request(i, at=inside) for i in range(1, 5)]
        rows += [request(5, at=later), request(6, at=inside, token="second-token")]
        with closing(Store(self.db)) as store:
            self.assertEqual(store.ingest([normalize(r) for r in rows]), [])
            self.assertEqual(len(store.ingest([normalize(request(7))])), 1)

    def test_unknown_schema_is_rejected(self):
        row = request(0)
        row["schemaVersion"] = 2
        with self.assertRaisesRegex(ValueError, "unsupported"):
            normalize(row)

    def test_watch_ingests_atomically_staged_file(self):
        staging = self.root / "staging"
        staging.mkdir()
        cmd = [sys.executable, "-m", "watch247", "watch", str(staging), "--db", str(self.db),
               "--interval", "0.1"]
        with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as proc:
            try:
                temp = self.root / "copy.part"
                temp.write_bytes(SYNTHETIC.read_bytes())
                os.replace(temp, staging / "demo.ndjson")
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline and proc.poll() is None:
                    if self.db.exists() and len(self.findings(self.cli("findings").stdout)) == 3:
                        break
                    time.sleep(0.05)
                else:
                    self.fail("watch did not ingest the staged file")
            finally:
                proc.terminate()
                stdout, stderr = proc.communicate(timeout=5)
        self.assertEqual(len(self.findings(stdout)), 3, stderr)
