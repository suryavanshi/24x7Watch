"""Build data-minimized, time-bounded defensive triage cases."""

from datetime import datetime

from .store import BUCKET_SECONDS, SECURITY_DISABLED

MAX_EVENTS = 96
REQUEST_RESULTS = frozenset({
    "allowed_read_success_response", "allowed_read_failed_response",
    "allowed_read_no_status", "denied", "other",
})

EVENT_KINDS = {
    "repository_set_public", "repository_settings", "repository_request",
    "security_control_disabled", "other_audit",
}
ALIASES = {"actor", "repo", "credential"}


def validate_redacted_case(case):
    if (not isinstance(case, dict) or set(case) != {"events", "truncated"}
            or type(case["truncated"]) is not bool):
        raise ValueError("expected a redacted triage case")
    events = case["events"]
    if not isinstance(events, list) or not 1 <= len(events) <= MAX_EVENTS:
        raise ValueError("expected a bounded, nonempty redacted timeline")
    ids = set()
    required = {"id", "seconds", "kind"}
    for event in case["events"]:
        if not isinstance(event, dict) or not required <= set(event) <= (
            required | ALIASES | {"request"}
        ):
            raise ValueError("unexpected field in redacted case")
        eid = event["id"]
        if type(eid) is not int or not 1 <= eid <= MAX_EVENTS or eid in ids:
            raise ValueError("expected unique case-local event IDs")
        ids.add(eid)
        if type(event["seconds"]) is not int or not 0 <= event["seconds"] < BUCKET_SECONDS:
            raise ValueError("expected relative event time within ten minutes")
        if type(event["kind"]) is not str or event["kind"] not in EVENT_KINDS:
            raise ValueError("unknown redacted event kind")
        if "request" in event and (
            type(event["request"]) is not str or event["request"] not in REQUEST_RESULTS | {"legacy_read"}
        ):
            raise ValueError("unknown redacted request kind")
        if any(type(event[k]) is not int or not 1 <= event[k] <= MAX_EVENTS for k in ALIASES & set(event)):
            raise ValueError("expected case-local integer aliases")


def latest_case(db, bucket_start: int | None = None) -> dict:
    """Return one 10-minute case. Explicit bucket starts are UTC epoch seconds."""
    if bucket_start is None:
        row = db.execute("SELECT MAX(bucket) FROM events").fetchone()
        bucket = row[0]
    else:
        if bucket_start < 0 or bucket_start % BUCKET_SECONDS or bucket_start >= 2**63:
            raise ValueError("bucket start must be a nonnegative 10-minute UTC boundary")
        bucket = bucket_start // BUCKET_SECONDS
    rows = db.execute(
        """SELECT e.*, CASE WHEN e.kind='repo.update_settings' AND e.public_setting IS NULL
                    THEN EXISTS (SELECT 1 FROM findings f WHERE f.rule='repo_set_public'
                    AND f.event_time=e.event_time AND json_extract(f.evidence, '$.event_key')=e.event_key)
                    ELSE e.public_setting END AS is_public_setting
           FROM events e WHERE e.bucket=? ORDER BY e.event_time, e.event_key LIMIT ?""",
        (bucket, MAX_EVENTS + 1),
    ).fetchall()
    if not rows:
        raise ValueError("no events in the requested window")

    events = []
    aliases = {"actor": {}, "repo": {}, "credential": {}}
    for i, row in enumerate(rows[:MAX_EVENTS], 1):
        kind = row["kind"]
        if kind in SECURITY_DISABLED:
            action = "security_control_disabled"
        elif kind == "repo.update_settings":
            action = "repository_set_public" if row["is_public_setting"] else "repository_settings"
        elif kind == "repo_request":
            action = "repository_request"
        else:
            action = "other_audit"
        item = {"id": i, "seconds": int(datetime.fromisoformat(row["event_time"]).timestamp())
                - bucket * BUCKET_SECONDS, "kind": action}
        for alias, field in (("actor", "actor"), ("repo", "repo_key"), ("credential", "token_key")):
            if row[field] is not None:
                pool = aliases[alias]
                item[alias] = pool.setdefault(row[field], len(pool) + 1)
        if action == "repository_request":
            result = row["request_result"]
            item["request"] = (result if result in REQUEST_RESULTS else
                               "legacy_read" if row["token_key"] else "other")
        events.append(item)
    return {"events": events, "truncated": len(rows) > MAX_EVENTS}
