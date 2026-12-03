"""Local log replay, staged-file polling and finding inspection."""

import argparse
from contextlib import closing
import json
import math
import os
from pathlib import Path
import sqlite3
import stat
import sys
import time
import zlib

from .cases import latest_case
from .events import load_events
from .store import Store
from .training import TrainingStore
from .triage import DEFAULT_MODEL, DEFAULT_TIMEOUT, triage

SUFFIXES = (".json", ".jsonl", ".ndjson", ".json.gz", ".jsonl.gz", ".ndjson.gz")
INPUT_ERRORS = (ValueError, OSError, EOFError, OverflowError, RecursionError, zlib.error)


def input_paths(source: Path):
    if source.is_dir():
        return sorted(
            Path(root, name) for root, _, names in os.walk(source)
            for name in names
            if name.endswith(SUFFIXES) and not Path(root, name).is_symlink()
        )
    return [source]


def emit(findings):
    for item in findings:
        print(json.dumps(item, sort_keys=True), flush=True)


def watch(store, source, interval):
    seen = {}
    failed = set()
    while True:
        paths = input_paths(source)
        current = set(paths)
        for path in paths:
            try:
                st = path.stat()
                if not stat.S_ISREG(st.st_mode):
                    continue
                signature = (st.st_dev, st.st_ino, st.st_mtime_ns, st.st_size)
                if seen.get(path) == signature:
                    continue
                emit(store.ingest(load_events(path)))
                seen[path] = signature
                failed.discard(path)
            except INPUT_ERRORS:
                if path not in failed:
                    print("watch247: staged input unreadable or malformed; will retry",
                          file=sys.stderr, flush=True)
                    failed.add(path)
        seen = {p: signature for p, signature in seen.items() if p in current}
        failed.intersection_update(current)
        time.sleep(interval)


def main():
    parser = argparse.ArgumentParser(prog="python -m watch247")
    sub = parser.add_subparsers(dest="command", required=True)
    for command, help_text in (
        ("scan", "replay one audit export or stream file"),
        ("watch", "poll a staged file or directory"),
        ("findings", "list stored findings"),
        ("triage", "run read-only model triage over a redacted window"),
        ("capture", "opt in a redacted window for human review"),
        ("cases", "list collected training cases"),
        ("review", "add a human verdict and supporting event IDs"),
        ("export-rl", "write human-reviewed prompts and gold labels as JSONL"),
    ):
        cmd = sub.add_parser(command, help=help_text)
        cmd.add_argument("--db", type=Path, default=Path("watch247.sqlite3"))
        if command in {"scan", "watch"}:
            cmd.add_argument("source", type=Path)
        if command == "watch":
            cmd.add_argument("--interval", type=float, default=5)
        if command == "findings":
            cmd.add_argument("--limit", type=int, default=100)
        if command in {"triage", "capture"}:
            cmd.add_argument("--bucket-start", type=int,
                             help="UTC epoch seconds at a 10-minute boundary (default: latest)")
        if command == "triage":
            cmd.add_argument("--provider", choices=("local", "tinker"), default="local",
                             help="Tinker sends the redacted case to a hosted API")
            cmd.add_argument("--base-url", help="override the local loopback endpoint only")
            cmd.add_argument("--model", default=DEFAULT_MODEL)
            cmd.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT)
        if command == "capture":
            cmd.add_argument("--group", required=True, help="shared label for related cases")
        if command == "cases":
            cmd.add_argument("--pending", action="store_true")
        if command == "review":
            cmd.add_argument("case_id")
            cmd.add_argument("--verdict", required=True, choices=("suspicious", "benign", "uncertain"))
            cmd.add_argument("--evidence", type=int, nargs="*", default=[], metavar="ID")
        if command == "export-rl":
            cmd.add_argument("--split", required=True, choices=("train", "eval"))
            cmd.add_argument("--output", type=Path, required=True, help="new private JSONL file")
    args = parser.parse_args()
    if args.command == "watch" and (not math.isfinite(args.interval) or args.interval < 0.1):
        parser.error("--interval must be at least 0.1 seconds")
    if args.command == "findings" and args.limit < 1:
        parser.error("--limit must be positive")

    # New SQLite databases and journal files should not be world-readable.
    os.umask(0o077)
    try:
        with closing(Store(args.db)) as store:
            if args.command == "scan":
                emit(store.ingest(load_events(args.source)))
            elif args.command == "watch":
                watch(store, args.source, args.interval)
            elif args.command == "findings":
                emit(store.findings(args.limit))
            else:
                return model_or_training(store, args)
    except KeyboardInterrupt:
        return 130
    except sqlite3.Error:
        print("watch247: database operation failed", file=sys.stderr)
        return 1
    except INPUT_ERRORS:
        print("watch247: input unreadable or malformed", file=sys.stderr)
        return 1
    return 0


def model_or_training(store, args):
    try:
        if args.command == "triage":
            case = latest_case(store.db, args.bucket_start)
            verdict = triage(case, provider=args.provider, base_url=args.base_url,
                             model=args.model, timeout=args.timeout)
            emit([{"model": args.model, "case": case, "assessment": verdict}])
            return 0

        training = TrainingStore(store.db)
        if args.command == "capture":
            case = latest_case(store.db, args.bucket_start)
            case_id = training.capture(case, args.group)
            emit([{"case_id": case_id, "case": case}])
        elif args.command == "cases":
            emit(training.cases(pending_only=args.pending))
        elif args.command == "review":
            emit([training.review(args.case_id, args.verdict, args.evidence)])
        elif args.command == "export-rl":
            count = 0
            # Exclusive create protects existing files. main applies a private umask.
            with args.output.open("x", encoding="utf-8") as out:
                for record in training.export(args.split):
                    out.write(json.dumps(record, sort_keys=True) + "\n")
                    count += 1
            emit([{"split": args.split, "records_written": count}])
    except ValueError as exc:
        print(f"watch247: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
