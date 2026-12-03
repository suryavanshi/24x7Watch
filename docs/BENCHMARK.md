# Hub-defense-v1 benchmark

This is a **synthetic regression suite** for defensive detection from tenant-visible
Hub logs. It contains 14 labeled timelines, including benign look-alikes,
failed and denied requests, duplicate delivery, unknown outcomes, and a
platform-only incident with no evidence in the tenant logs. It is not a replay
of the July 2026 incident, a way to generate attacks, or a production accuracy
estimate. It makes no network requests by default.

```sh
python -m watch247.benchmark --telemetry stream
python -m watch247.benchmark --telemetry audit-only
# Optional. Uses a local model serving the OpenAI-compatible API:
python -m watch247.benchmark --model-provider local
# Optional. Requires TINKER_API_KEY and can use credits:
python -m watch247.benchmark --model-provider tinker --case unexpected_control_change
```

`--case` can be repeated. Only bundled synthetic data is sent for this benchmark.
A model run reports model-only and rules-or-model results, abstentions,
errors, and citation F1 on model alerts for positives with available evidence.
Errors are separate from abstentions and make the CLI exit nonzero after
printing the report. No live model was used to establish the rules baseline.

## Measured rules baseline

| Telemetry profile | Positive cases flagged (of 5) | Incorrect alerts on benign cases (of 7) |
| --- | ---: | ---: |
| Stream: administrative and request events | 4 | 2 |
| Audit export: administrative events only | 3 | 1 |

Two ambiguous cases are tracked separately from precision and recall. A positive
case lacking observable gold evidence counts as a miss even if a detector
raises a coincidental alert. The platform-only case is unobservable in both
profiles; the private-read-only case is unobservable in the audit-export
profile. A case with both access and an administrative change can count as
detected from the latter alone, so these are case-level metrics, not a measure
of full incident reconstruction. The reported rule alert offset is simulated
event time from the start of the window, not delivery latency.

The approved release and approved read burst intentionally match suspicious
cases at the observable-event level. Even a perfect classifier cannot
distinguish them without an additional trustworthy signal, such as a change
approval, a workload identity baseline, or organization-owned runtime telemetry.
Do not train on these public regression cases if using them to report generalization.

## Where this fits

[SecAlertBench](https://github.com/Dxsssu/SecAlertBench) evaluates triage of
network-facing alerts. [AuditBench](https://arxiv.org/abs/2606.10281) studies
investigation of system audit logs. Neither is a native replay of Hub
administrative and repository request telemetry. This suite uses published
[Hub audit](https://huggingface.co/docs/hub/audit-logs) and
[request-log](https://huggingface.co/docs/hub/audit-logs-streaming) schemas.
The `stream` profile assumes relevant events are actually visible; real
streaming coverage and delivery depend on what Hugging Face provides to the
organization.

The next step for assessing more of an infrastructure incident is a held-out,
privacy-reviewed dataset with identity, job/runtime, cloud and network audit
events from environments the operator owns. Add source attribution and timing,
and measure multi-window correlation and false alerts on normal background
traffic before making production claims. An LLM alone cannot restore absent
telemetry or prove whether an actor was AI.
