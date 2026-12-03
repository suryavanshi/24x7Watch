"""Private case collection and an offline reward for defensive alert triage."""

import hashlib
import json
import sqlite3

from .triage import PROMPT_VERSION, build_messages, validate_assessment

SCHEMA_VERSION = 1
REWARD_VERSION = 1
SPLITS = ("train", "eval")
MAX_CASE_BYTES = 64 * 1024
MAX_CANDIDATE_CHARS = 8192
EVENT_KINDS = {
    "repository_set_public", "repository_settings", "repository_request",
    "security_control_disabled", "other_audit",
}
REQUEST_KINDS = {
    "allowed_read_success_response", "allowed_read_failed_response",
    "allowed_read_no_status", "denied", "other", "legacy_read",
}
ALIASES = {"actor", "repo", "credential"}


def _json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _digest(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _event_ids(case):
    try:
        events = case["events"]
        ids = [event["id"] for event in events]
    except (TypeError, KeyError) as exc:
        raise ValueError("case must contain events with integer IDs") from exc
    if (not isinstance(events, list) or not ids
            or any(type(i) is not int for i in ids) or len(set(ids)) != len(ids)):
        raise ValueError("case must contain unique integer event IDs")
    return ids


def _validate_capture(case):
    if (not isinstance(case, dict) or set(case) != {"events", "truncated"}
            or type(case["truncated"]) is not bool):
        raise ValueError("expected a redacted triage case")
    _event_ids(case)
    required = {"id", "seconds", "kind"}
    for event in case["events"]:
        if not isinstance(event, dict) or not required <= set(event) <= (
            required | ALIASES | {"request"}
        ):
            raise ValueError("unexpected field in redacted case")
        if type(event["seconds"]) is not int or not 0 <= event["seconds"] < 600:
            raise ValueError("expected relative event time within ten minutes")
        if type(event["kind"]) is not str or event["kind"] not in EVENT_KINDS:
            raise ValueError("unknown redacted event kind")
        if "request" in event and (
            type(event["request"]) is not str or event["request"] not in REQUEST_KINDS
        ):
            raise ValueError("unknown redacted request kind")
        if any(type(event[k]) is not int or event[k] < 1 for k in ALIASES & set(event)):
            raise ValueError("expected case-local integer aliases")


class TrainingStore:
    """Store only redacted cases and human labels; never model completions."""

    def __init__(self, db: sqlite3.Connection):
        self.db = db
        self.db.execute("""
            CREATE TABLE IF NOT EXISTS triage_cases (
                case_id TEXT PRIMARY KEY,
                group_digest TEXT NOT NULL,
                split TEXT NOT NULL CHECK (split IN ('train', 'eval')),
                case_json TEXT NOT NULL,
                gold_json TEXT
            )
        """)

    def capture(self, case: dict, group: str) -> str:
        """Capture an already-redacted case, grouped by incident or scenario family."""
        if not isinstance(group, str) or not group.strip() or len(group) > 256:
            raise ValueError("group must contain between 1 and 256 characters")
        _validate_capture(case)
        encoded = _json(case)
        if len(encoded.encode("utf-8")) > MAX_CASE_BYTES:
            raise ValueError("case exceeds training capture limit")
        group_digest = _digest(group.strip())
        split = "eval" if int(group_digest, 16) % 5 == 0 else "train"
        # Do not put the group into this hash: identical cases must not cross splits.
        case_id = _digest(encoded)
        with self.db:
            self.db.execute(
                "INSERT INTO triage_cases VALUES (?, ?, ?, ?, NULL) "
                "ON CONFLICT(case_id) DO NOTHING",
                (case_id, group_digest, split, encoded),
            )
            row = self.db.execute(
                "SELECT group_digest FROM triage_cases WHERE case_id=?", (case_id,),
            ).fetchone()
            if row[0] != group_digest:
                raise ValueError("identical case already belongs to another group")
        return case_id

    def cases(self, pending_only: bool = False):
        sql = "SELECT case_id, split, case_json, gold_json FROM triage_cases"
        if pending_only:
            sql += " WHERE gold_json IS NULL"
        for case_id, split, case, gold in self.db.execute(sql + " ORDER BY case_id"):
            yield {
                "case_id": case_id, "split": split,
                "case": json.loads(case), "gold": json.loads(gold) if gold else None,
            }

    def pending(self):
        return self.cases(pending_only=True)

    def review(self, case_id: str, verdict: str, evidence: list[int]) -> dict:
        with self.db:
            row = self.db.execute(
                "SELECT case_json FROM triage_cases WHERE case_id=?", (case_id,),
            ).fetchone()
            if row is None:
                raise ValueError("unknown case ID")
            gold = validate_assessment({"verdict": verdict, "evidence": evidence}, json.loads(row[0]))
            self.db.execute(
                "UPDATE triage_cases SET gold_json=? WHERE case_id=?", (_json(gold), case_id),
            )
        return gold

    def export(self, split: str):
        if split not in SPLITS:
            raise ValueError("expected split 'train' or 'eval'")
        for case_id, case_json, gold_json in self.db.execute(
            "SELECT case_id, case_json, gold_json FROM triage_cases "
            "WHERE split=? AND gold_json IS NOT NULL ORDER BY case_id", (split,),
        ):
            case = json.loads(case_json)
            yield {
                "schema_version": SCHEMA_VERSION, "reward_version": REWARD_VERSION,
                "prompt_version": PROMPT_VERSION,
                "case_id": case_id, "split": split, "messages": build_messages(case),
                "event_ids": _event_ids(case), "gold": json.loads(gold_json),
            }


def _unique_object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key")
        obj[key] = value
    return obj


def reward(candidate: str | dict, row: dict) -> float:
    """Score an exact verdict plus evidence F1. Invalid or incorrect answers score zero."""
    try:
        if row["schema_version"] != SCHEMA_VERSION or row["reward_version"] != REWARD_VERSION:
            raise ValueError("unsupported training row version")
        case = {"events": [{"id": event_id} for event_id in row["event_ids"]]}
        _event_ids(case)
        gold = validate_assessment(row["gold"], case)
    except (TypeError, KeyError, ValueError) as exc:
        raise ValueError("invalid training row") from exc
    try:
        if isinstance(candidate, str):
            if len(candidate) > MAX_CANDIDATE_CHARS:
                return 0.0
            candidate = json.loads(candidate, object_pairs_hook=_unique_object)
        answer = validate_assessment(candidate, case)
    except (TypeError, ValueError, RecursionError):
        return 0.0
    if answer["verdict"] != gold["verdict"]:
        return 0.0
    expected, actual = set(gold["evidence"]), set(answer["evidence"])
    f1 = (2 * len(expected & actual) / (len(expected) + len(actual))
          if expected or actual else 1.0)
    return 0.7 + 0.3 * f1
