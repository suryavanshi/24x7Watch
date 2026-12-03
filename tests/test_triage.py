import json
import unittest
from unittest.mock import patch

from watch247.triage import (
    DEFAULT_MODEL,
    MAX_RESPONSE_BYTES,
    TriageError,
    build_messages,
    triage,
    validate_assessment,
)

CASE = {"events": [{"id": 1, "action": "read"}, {"id": 2, "action": "visibility"}]}
ASSESSMENT = {"verdict": "suspicious", "evidence": [2, 1]}


def envelope(content, *, finish_reason="stop", **message_fields):
    return json.dumps({"choices": [{
        "message": {"content": content, **message_fields},
        "finish_reason": finish_reason,
    }]}).encode()


class TriageTest(unittest.TestCase):
    def setUp(self):
        patcher = patch("watch247.triage.http.client.HTTPConnection")
        self.addCleanup(patcher.stop)
        self.connection = patcher.start()
        self.conn = self.connection.return_value
        self.response = self.conn.getresponse.return_value.__enter__.return_value
        self.response.status = 200
        self.response.read.return_value = envelope(json.dumps(ASSESSMENT), reasoning="not saved")

    def test_openai_request_uses_inkling_default_and_never_supplies_tools(self):
        self.assertEqual(triage(CASE), {"verdict": "suspicious", "evidence": [1, 2]})
        self.connection.assert_called_once_with("127.0.0.1", 8000, timeout=30.0)
        args, kwargs = self.conn.request.call_args
        self.assertEqual(args, ("POST", "/v1/chat/completions"))
        payload = json.loads(kwargs["body"])
        self.assertEqual(payload["model"], DEFAULT_MODEL)
        self.assertNotIn("tools", payload)
        self.assertFalse(payload["stream"])
        self.assertEqual(payload["messages"], build_messages(CASE))
        self.conn.close.assert_called_once()

    def test_accepts_another_model_and_ipv6_loopback(self):
        triage(CASE, base_url="http://[::1]:30000/v1/", model="other-model", timeout=5)
        self.connection.assert_called_once_with("::1", 30000, timeout=5)
        self.assertEqual(json.loads(self.conn.request.call_args.kwargs["body"])["model"],
                         "other-model")

    def test_rejects_nonlocal_and_ambiguous_endpoints_before_network(self):
        for url in ("https://127.0.0.1/v1", "http://localhost:8000/v1",
                    "http://192.0.2.1/v1", "http://127.0.0.1@example.net/v1",
                    "http://user@127.0.0.1/v1", "http://[::1]:0/v1",
                    "http://127.0.0.1/v1?x=y", "http://127.0.0.1/other"):
            with self.subTest(url=url), self.assertRaisesRegex(TriageError, "loopback"):
                triage(CASE, base_url=url)
        self.connection.assert_not_called()

    def test_redirect_and_http_error_body_are_not_read(self):
        self.response.status = 302
        with self.assertRaisesRegex(TriageError, "HTTP 302"):
            triage(CASE)
        self.response.read.assert_not_called()
        self.connection.assert_called_once()

    def test_size_cap_and_sanitized_transport_error(self):
        self.response.read.return_value = b"x" * (MAX_RESPONSE_BYTES + 1)
        with self.assertRaisesRegex(TriageError, "size limit"):
            triage(CASE)
        self.response.read.assert_called_with(MAX_RESPONSE_BYTES + 1)
        self.conn.request.side_effect = TimeoutError("secret error text")
        with self.assertRaisesRegex(TriageError, "^local model request failed$"):
            triage(CASE)

    def test_rejects_tool_calls_truncation_and_malformed_output(self):
        malformed = [
            envelope("private output to never print"),
            envelope(json.dumps(ASSESSMENT), finish_reason="length"),
            envelope(json.dumps(ASSESSMENT), tool_calls=[{"id": "ignored"}]),
            envelope('{"verdict":"benign","verdict":"suspicious","evidence":[1]}'),
            envelope('{"verdict":"suspicious","evidence":[1],"notes":"ignored"}'),
        ]
        for raw in malformed:
            with self.subTest(raw=raw):
                self.response.read.return_value = raw
                with self.assertRaises(TriageError) as raised:
                    triage(CASE)
                self.assertNotIn("private output", str(raised.exception))

    def test_requires_unique_known_integer_evidence(self):
        for citations in ([], [1, 1], [3], [True], ["1"], [[1]]):
            with self.subTest(citations=citations), self.assertRaises(TriageError):
                validate_assessment({"verdict": "suspicious", "evidence": citations}, CASE)
        self.assertEqual(validate_assessment({"verdict": "uncertain", "evidence": []}, CASE),
                         {"verdict": "uncertain", "evidence": []})

    def test_case_ids_must_be_unique_and_integer(self):
        for events in ([], [{"id": True}], [{"id": 1}, {"id": 1}]):
            with self.subTest(events=events), self.assertRaises(TriageError):
                build_messages({"events": events})


if __name__ == "__main__":
    unittest.main()
