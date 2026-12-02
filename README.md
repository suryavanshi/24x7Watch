# 24x7Watch

A self-hosted, alert-only security monitor for authorized organization telemetry, inspired by [Hugging Face Nightwatch](https://huggingface.co/docs/hub/enterprise-nightwatch). This first version works offline and requires no dependencies beyond Python 3.11+.

## Try it

```sh
db_dir="$(mktemp -d)"
python -m watch247 scan examples/synthetic.ndjson --db "$db_dir/watch.sqlite3"
python -m watch247 findings --db "$db_dir/watch.sqlite3"
python -m unittest discover -s tests -v
```

Replay the same file to see deduplication: `scan` prints only new findings, while `findings` reads the durable history.

## Use with your logs

- For manual replay, pass a [Hub audit log JSON export](https://huggingface.co/docs/hub/audit-logs), or a staged [stream file](https://huggingface.co/docs/hub/audit-logs-streaming) in NDJSON or gzip. Run `python -m watch247 watch /path/to/staging --db /private/path/watch.sqlite3` to poll staged files, optionally with `--interval SECONDS`. Atomically rename completed files into staging. There is no direct Hub or bucket connection in this version.
- Use a private database directory and one database per organization. Do not add the database or telemetry to version control. A finding may include actor and repository identifiers; restrict access to stdout and the database. The monitor does not retain raw records, paths, IPs or credential values. Token IDs used for grouping are hashed and not printed.
- Input files are capped at 32 MiB uncompressed. A malformed file is rejected rather than partially ingested, and the poller retries it. The accepted event shape uses `type`, offset-aware `time` (or `createdAt`), and preferably `id` (or `_id`). Only schema version 1 is accepted when specified. The CLI has been verified with synthetic telemetry, not a live organization export.
- Findings cover explicitly public repo settings, disabling selected organization security controls, and five distinct private repositories read with the same token ID in a fixed 10-minute UTC window. Private-repo reads require request logs; the standard audit export does not supply them.

See [the plan](docs/PLAN.md) for the roadmap, telemetry limits, and production milestones.
