# 24x7Watch implementation plan

## Goal and coverage

Build a self-hosted, alert-only alternative to [Hugging Face Nightwatch](https://huggingface.co/docs/hub/enterprise-nightwatch) for security teams monitoring their own organizations. Take in authorized telemetry, detect suspicious activity, and explain each finding with evidence an operator can review. Do not probe targets, run code from events, or take remediation actions automatically.

| Source | What it can support | What it cannot promise |
| --- | --- | --- |
| [Hub audit export](https://huggingface.co/docs/hub/audit-logs) (Team/Enterprise) | Administrative changes such as repository settings and security controls | Request-level clone/download or per-token activity |
| [Hub audit streaming](https://huggingface.co/docs/hub/audit-logs-streaming) (Enterprise Plus add-on) | Audit and repository request logs for covered actors and repositories | Nightwatch's internal telemetry, complete anonymous visibility, or instant delivery |
| Operator-owned gateways/logs (future) | Request-level monitoring within the operator's own infrastructure | Activity that never passes through those systems |

The detector is independent of Nightwatch. Access to source telemetry still depends on the operator's Hugging Face plan and permissions. No model API is required.

## Architecture

```
Authorized export or stream files → normalize and minimize → SQLite + deterministic rules
                                                           → findings → delivery outbox (next)
```

Use one worker per organization/database for the MVP. Deduplicate using event IDs, keep only allowlisted structured fields, and write each event and its findings together. Treat input rows as untrusted data. Make the database a private service artifact with restrictive filesystem permissions. Never store raw payloads, credential values, file paths from requests, or request IP addresses in the MVP. Use JSON output locally; alerts sent off-box later should be redacted by default.

## Milestones and acceptance

1. **Replayable detector.** Ingest audit JSON arrays and staged stream NDJSON or gzip; add a polling CLI for staged files and a local findings command. Detect repository settings that explicitly set visibility to public, disabling of key org controls, and successful token-backed reads spanning multiple private repositories when request telemetry exists. Use synthetic events. Verify duplicate replay, restart persistence, benign activity, and no outbound network access.
2. **Live ingestion and delivery.** Add a least-privilege Hub export poller and an Enterprise Plus bucket reader. Track object/checkpoint progress, late arrivals and stale sources. Add Slack and generic SIEM delivery with durable outbox, backoff, redaction and delivery IDs. Validate the export schema with a redacted real sample before declaring support for it in production. Smoke-test against an authorized organization and verify alert lag separately from upstream delivery lag.
3. **Detection quality.** Add access baselines and configurable per-organization thresholds, maintenance windows and allowlists. Evaluate against labeled synthetic and redacted real timelines. Track per-rule precision, known-scenario recall, source-to-alert latency and alert volume. In shadow mode, target p95 processing under 30 seconds from ingestion, then tune to a manageable alert volume before paging operators.
4. **Production hardening.** Add retention and purging, managed secrets, deployment and recovery docs, source-health metrics, and load/restart tests. Consider optional local-model summaries only after the rules are measured; the model gets redacted evidence, no tools, and no authority to act.

## MVP tradeoffs

A `repo.update_settings` event with `data.private: false` reports a setting being set to public, not proof it transitioned from private. Bulk read detection uses fixed 10-minute UTC buckets: it is replayable and avoids alerting on repeated reads of one repository, but can miss activity split across bucket boundaries. Staged file polling is not a cloud connector or a deployed 24/7 service. Use a service supervisor and atomic file replacement if running the poller continuously. Before production, add retention, fresh-source monitoring, and a durable notification sink.

## Implemented: opt-in model triage and reviewed RL data

A local OpenAI-compatible backend supports Inkling 2 Mini and compatible
open-weight models. Model triage runs out of band and only returns a
defensive verdict with case-local evidence IDs. A separate human-review
workflow captures redacted windows, splits related cases together, and
exports training/evaluation JSONL with a deterministic reward function.
Model output never labels its own training data or takes actions.

Next, compare the deterministic rules against rules plus model triage on
held-out approved-release, CI, uncertain, access-denied and suspicious cases.
Measure new true detections, false alerts, and evidence accuracy. Use the
export format to integrate a supported training backend (e.g. SkyRL or
Tinker for Inkling 2 Mini) only after checking data-handling requirements.
Keep model rollouts isolated from credentials, tools, and live targets.
