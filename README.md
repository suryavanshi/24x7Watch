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

## Optional: local LLM triage

`scan`, `watch`, and `findings` remain offline and never call a model. To
triage one 10-minute window, run a trusted local OpenAI-compatible model server.
For [Inkling 2 Mini](https://huggingface.co/thinkingmachines/Inkling-2-Mini),
see the [official vLLM recipe](https://recipes.vllm.ai/thinkingmachines/Inkling-2-Mini)
for current GPU and version requirements. For example:

```sh
vllm serve thinkingmachines/Inkling-2-Mini --host 127.0.0.1 --port 8000 \
  --reasoning-parser inkling --max-model-len 8192
python -m watch247 triage --db "$db_dir/watch.sqlite3"
```

Use `--model MODEL_ID --base-url http://127.0.0.1:PORT/v1` for other
compatible servers/models. The endpoint must be an HTTP loopback IP.
The model sees at most 96 structured events, with case-local identifiers
and relative times, and returns a verdict and event-ID citations. A truncated
case is flagged. There are no tools, account changes, or automatic paging,
and the deterministic alert path is unaffected. Do not forward the model
port to an untrusted proxy or remote server when processing private data.

## Optional: Tinker-hosted inference

To use your Tinker credits instead of running a local GPU, set
`TINKER_API_KEY` in your shell or secret manager. Don't paste the key into
chat, put it on the command line, or commit it. Try a synthetic case first:

```sh
db_dir="$(mktemp -d)"
python -m watch247 scan examples/synthetic.ndjson --db "$db_dir/demo.sqlite3"
python -m watch247 triage --provider tinker --db "$db_dir/demo.sqlite3"
```

This uses the standard [Tinker inference API](https://tinker-docs.thinkingmachines.ai/inference/openai/overview/)
with `thinkingmachines/Inkling-2-Mini` by default. Use `--model` for another
supported Tinker chat model ID or your saved sampling checkpoint. Each run
makes one request with an output-token cap and no automatic retry. Tinker
usage may consume credits; see [models and pricing](https://tinker-docs.thinkingmachines.ai/tinker/models/models_and_pricing/).
If available on your account, you can explicitly choose
`--model thinkingmachines/Inkling-2-Mini:peft:65536:free`.

Selecting `--provider tinker` sends the redacted timeline to Tinker over
HTTPS: event categories, relative times, and case-local integer aliases,
not raw audit rows or names. Only use it for data you're allowed to send.
Local inference remains the default. Scanning, watching, collecting labels,
and exporting RL data still make no network calls.

## Collect reviewed data for RL

Collection is separate from inference and **opt-in per case**. Use the same
opaque `--group` for related windows or variants of the same incident so
they stay together in the deterministic train/eval split. Export files and
the SQLite database are private operational data; don't commit them.

```sh
python -m watch247 capture --db "$db_dir/watch.sqlite3" --group demo-incident-1
python -m watch247 cases --db "$db_dir/watch.sqlite3" --pending
# Substitute the case_id and the event IDs the human reviewer actually observed.
python -m watch247 review --db "$db_dir/watch.sqlite3" CASE_ID \
  --verdict suspicious --evidence 1 2
python -m watch247 export-rl --db "$db_dir/watch.sqlite3" \
  --split train --output "$db_dir/train.jsonl"
python -m watch247 export-rl --db "$db_dir/watch.sqlite3" \
  --split eval --output "$db_dir/eval.jsonl"
```

Only reviewed cases export. Human verdicts and supporting event IDs are the
gold labels; model predictions are not treated as ground truth. Each JSONL
row includes the messages for a training rollout and the gold label for
scoring, which must not be fed into the model prompt. Use
`watch247.training.reward(completion, row)` as an offline reward for correct
triage and grounded evidence. This is a portable data and reward interface,
not a trainer-specific adapter or an automatic training job. A small pilot
can leave either split empty. Review privacy and split quality before using
real cases, and validate on a held-out set before changing any alert policy.

For new logs, the bulk-read rule requires an allowed response with a
successful HTTP status, not merely allowed authorization. It does not prove
a completed file transfer or count SSH reads without a status. Replay into
a **new** database to apply the revised detection logic to old inputs;
a migration keeps previous events and findings rather than rewriting history.

## Detection benchmark

Run `python -m watch247.benchmark` for the offline rules baseline, or add
`--telemetry audit-only` to see which signals disappear without request logs.
See [Hub-defense-v1](docs/BENCHMARK.md) for results, model scoring, and limits.
