"""Normalize allowlisted fields from Hugging Face-shaped records."""

from dataclasses import dataclass
from datetime import datetime, timezone
import gzip
from hashlib import sha256
import json
from pathlib import Path
import re

MAX_PAYLOAD = 32 * 1024 * 1024
IDENT = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}")
EVENT_TYPE = re.compile(r"[A-Za-z0-9_.]{1,128}")
SETTINGS_MESSAGE = re.compile(r"Updated settings of (model|dataset|space|kernel|bucket) ([A-Za-z0-9_.-]{1,128}/[A-Za-z0-9_.-]{1,128})")
REPO_TYPES = {"model", "dataset", "space", "kernel", "bucket"}


def digest(value: str) -> str:
    return sha256(value.encode("utf-8")).hexdigest()


def obj(value):
    return value if isinstance(value, dict) else {}


def ident(value):
    return value if isinstance(value, str) and IDENT.fullmatch(value) else None


@dataclass(frozen=True)
class Event:
    key: str
    kind: str
    at: int
    time: str
    actor: str | None
    repo: str | None
    repo_key: str | None
    token_key: str | None
    public_setting: bool
    request_result: str | None


def normalize(row: object) -> Event:
    if not isinstance(row, dict):
        raise ValueError("record must be an object")
    kind = row.get("type")
    if not isinstance(kind, str) or not EVENT_TYPE.fullmatch(kind):
        raise ValueError("invalid event type")
    version = row.get("schemaVersion")
    if version is not None and (type(version) is not int or version != 1):
        raise ValueError("unsupported event schema")
    ts = row.get("time", row.get("createdAt"))
    if not isinstance(ts, str) or "T" not in ts or len(ts) > 48:
        raise ValueError("invalid event time")
    dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        raise ValueError("event time must include an offset")
    dt = dt.astimezone(timezone.utc)
    if dt.year < 1970:
        raise ValueError("event time predates the Unix epoch")
    data = obj(row.get("data"))
    author = obj(row.get("author"))
    actor = ident(author.get("user")) or ident(author.get("_id"))
    access_repo = obj(data.get("repo"))
    token = None
    repo = None
    repo_key = None
    request_result = None
    if kind == "repo_request":
        name = access_repo.get("name")
        parts = name.split("/") if isinstance(name, str) and len(name) <= 257 else []
        repo_type = access_repo.get("type")
        if (len(parts) == 2 and all(ident(p) for p in parts)
                and isinstance(repo_type, str) and repo_type in REPO_TYPES):
            repo = name
            repo_id = ident(access_repo.get("id"))
            repo_key = digest(f"id:{repo_id}" if repo_id else f"{repo_type}:{repo}")
        is_read = (
            data.get("gitService") == "git-upload-pack"
            or ("gitService" not in data and data.get("method") == "GET"
                and isinstance(data.get("path"), str) and bool(data["path"]))
        )
        token_id = ident(obj(row.get("token")).get("id"))
        if token_id:
            token = digest(token_id)
        if data.get("outcome") == "denied":
            request_result = "denied"
        elif data.get("outcome") == "allowed" and is_read and access_repo.get("private") is True:
            status = data.get("statusCode")
            if type(status) is not int:
                request_result = "allowed_read_no_status"
            elif 200 <= status < 300:
                request_result = "allowed_read_success_response"
            else:
                request_result = "allowed_read_failed_response"
        else:
            request_result = "other"
    elif kind == "repo.update_settings":
        message = row.get("message")
        matched = SETTINGS_MESSAGE.fullmatch(message) if isinstance(message, str) and len(message) < 300 else None
        if matched and all(ident(p) for p in matched[2].split("/")):
            repo_key = digest(f"{matched[1]}:{matched[2]}")
    event_id = ident(row.get("id")) or ident(row.get("_id"))
    if event_id:
        key = digest("id:" + event_id)
    else:
        # Export rows without a stable ID deduplicate on identical JSON only.
        key = digest("payload:" + json.dumps(row, sort_keys=True, separators=(",", ":")))
    return Event(key, kind, int(dt.timestamp()),
                 dt.isoformat(timespec="microseconds"), actor, repo, repo_key, token,
                 kind == "repo.update_settings" and data.get("private") is False, request_result)


def load_events(path: Path) -> list[Event]:
    opener = gzip.open if path.suffix == ".gz" else open
    with opener(path, "rb") as handle:
        raw = handle.read(MAX_PAYLOAD + 1)
    if len(raw) > MAX_PAYLOAD:
        raise ValueError("input exceeds 32 MiB uncompressed")
    data = raw.decode("utf-8-sig").lstrip()
    if data.startswith("["):
        return [normalize(row) for row in json.loads(data)]
    return [normalize(json.loads(line)) for line in data.splitlines() if line.strip()]
