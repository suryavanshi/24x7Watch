from contextlib import redirect_stdout
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from watch247.__main__ import main
from watch247.triage import TriageError, triage

CASE = {"truncated": False, "events": [
    {"id": 1, "seconds": 2, "kind": "repository_set_public", "actor": 1},
]}


class TinkerTest(unittest.TestCase):
    def setUp(self):
        p = patch("watch247.triage.http.client.HTTPSConnection")
        self.connection = p.start()
        self.addCleanup(p.stop)
        self.conn = self.connection.return_value
        self.response = self.conn.getresponse.return_value.__enter__.return_value
        self.response.status = 200
        self.response.read.return_value = json.dumps({"choices": [{
            "finish_reason": "stop",
            "message": {"content": '{"verdict":"suspicious","evidence":[1]}',
                        "reasoning_content": "never retained"},
        }]}).encode()

    @patch.dict(os.environ, {"TINKER_API_KEY": "test-only-key"})
    def test_fixed_tls_target_and_tinker_completion_limit(self):
        result = triage(CASE, provider="tinker")
        self.assertEqual(result, {"verdict": "suspicious", "evidence": [1]})
        self.connection.assert_called_once_with("tinker.thinkingmachines.dev", 443, timeout=30.0)
        args, kwargs = self.conn.request.call_args
        self.assertEqual(args, ("POST", "/services/tinker-prod/oai/api/v1/chat/completions"))
        self.assertEqual(kwargs["headers"]["Authorization"], "Bearer test-only-key")
        payload = json.loads(kwargs["body"])
        self.assertEqual(payload["model"], "thinkingmachines/Inkling-2-Mini")
        self.assertEqual(payload["max_completion_tokens"], 2048)
        self.assertEqual(payload["reasoning_effort"], "low")
        self.assertNotIn("max_tokens", payload)
        self.assertNotIn("tools", payload)
        self.assertNotIn("test-only-key", kwargs["body"].decode())

    @patch.dict(os.environ, {}, clear=True)
    def test_key_required_before_connecting(self):
        for key in ("", "a\r\nb", "x y"):
            with self.subTest(key=key), patch.dict(os.environ, {"TINKER_API_KEY": key}):
                with self.assertRaisesRegex(TriageError, "TINKER_API_KEY"):
                    triage(CASE, provider="tinker")
        self.connection.assert_not_called()

    @patch.dict(os.environ, {"TINKER_API_KEY": "test-only-key"})
    def test_no_custom_remote_destination_or_unsanitized_case(self):
        with self.assertRaisesRegex(TriageError, "only supported for the local"):
            triage(CASE, provider="tinker", base_url="https://example.net/v1")
        unsafe = {"truncated": False, "events": [dict(CASE["events"][0], message="private text")]}
        with self.assertRaisesRegex(ValueError, "unexpected field"):
            triage(unsafe, provider="tinker")
        self.connection.assert_not_called()

    @patch.dict(os.environ, {"TINKER_API_KEY": "test-only-key"})
    def test_no_follow_or_retry_or_error_body(self):
        for status in (307, 401, 429):
            with self.subTest(status=status), self.assertRaisesRegex(TriageError, f"HTTP {status}"):
                self.response.status = status
                triage(CASE, provider="tinker")
        self.assertEqual(self.connection.call_count, 3)
        self.assertEqual(self.conn.request.call_count, 3)
        self.response.read.assert_not_called()

    @patch.dict(os.environ, {"TINKER_API_KEY": "test-only-key"})
    def test_cli_ingest_and_hosted_triage_with_synthetic_case(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "demo.sqlite3")
            old_umask = os.umask(0o077)
            self.addCleanup(os.umask, old_umask)
            with redirect_stdout(io.StringIO()), patch("sys.argv", [
                "watch247", "scan", "--db", db, "examples/synthetic.ndjson"
            ]):
                self.assertEqual(main(), 0)
            self.connection.assert_not_called()
            with redirect_stdout(io.StringIO()) as out, patch("sys.argv", [
                "watch247", "triage", "--provider", "tinker", "--db", db,
                "--model", "thinkingmachines/Inkling-2-Mini:peft:65536:free",
            ]):
                self.assertEqual(main(), 0)
            self.assertEqual(json.loads(out.getvalue())["assessment"]["evidence"], [1])
            request = self.conn.request.call_args.kwargs["body"].decode()
            self.assertIn("thinkingmachines/Inkling-2-Mini:peft:65536:free", request)
            for value in ("demo-admin", "demo-org", "synthetic-id", "example.txt"):
                self.assertNotIn(value, request)
