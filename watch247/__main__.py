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

from .events import load_events
from .store import Store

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
    ):
        cmd = sub.add_parser(command, help=help_text)
        cmd.add_argument("--db", type=Path, default=Path("watch247.sqlite3"))
        if command != "findings":
            cmd.add_argument("source", type=Path)
        if command == "watch":
            cmd.add_argument("--interval", type=float, default=5)
        if command == "findings":
            cmd.add_argument("--limit", type=int, default=100)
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
            else:
                emit(store.findings(args.limit))
    except KeyboardInterrupt:
        return 130
    except sqlite3.Error:
        print("watch247: database operation failed", file=sys.stderr)
        return 1
    except INPUT_ERRORS:
        print("watch247: input unreadable or malformed", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
