"""Replay the defensive Hub benchmark through the production detector and triage."""

import argparse
from contextlib import closing
from datetime import datetime
import json
from pathlib import Path

from .benchmark_cases import SCENARIOS, START
from .cases import latest_case
from .events import normalize
from .store import Store
from .triage import DEFAULT_MODEL, DEFAULT_TIMEOUT, triage, validate_assessment


def replay(scenario, profile, assess=None):
    if profile not in {"stream", "audit-only"}:
        raise ValueError("unknown telemetry profile")
    events = [normalize(row) for row in scenario.records
              if profile == "stream" or row["type"] != "repo_request"]
    findings = []
    with closing(Store(Path(":memory:"))) as store:
        for event in sorted(events, key=lambda e: (e.at, e.time, e.key)):
            findings.extend(store.ingest([event]))
        case = latest_case(store.db, START) if events else None

    observable = bool({event.at - START for event in events} & set(scenario.evidence_seconds))
    first = min((int(datetime.fromisoformat(f["event_time"]).timestamp()) - START
                 for f in findings), default=None)
    result = {
        "case": scenario.name, "label": scenario.label, "evidence_available": observable,
        "visible_events": len(case["events"]) if case else 0,
        "rule_alerts": sorted({f["rule"] for f in findings}),
        "rule_first_alert_seconds_from_window_start": first,
    }

    if assess is None:
        return result
    result.update(model_verdict=None, model_error=False, evidence_f1=None)
    if not case:
        return result
    try:
        prediction = validate_assessment(assess(case), case)
    except ValueError:
        result["model_error"] = True
        return result
    result["model_verdict"] = prediction["verdict"]
    if scenario.label == "suspicious" and observable and prediction["verdict"] == "suspicious":
        gold = {e["id"] for e in case["events"] if e["seconds"] in scenario.evidence_seconds}
        cited = set(prediction["evidence"])
        result["evidence_f1"] = 2 * len(cited & gold) / (len(cited) + len(gold))
    return result


def metrics(results, predicts_alert):
    tp = fp = tn = fn = observable_total = uncertain_alerts = unsupported_alerts = 0
    for row in results:
        detected = predicts_alert(row)
        if row["label"] == "suspicious":
            supported = row["evidence_available"]
            tp += int(detected and supported)
            fn += int(not (detected and supported))
            observable_total += int(supported)
            unsupported_alerts += int(detected and not supported)
        elif row["label"] == "benign":
            fp += int(detected)
            tn += int(not detected)
        else:
            uncertain_alerts += int(detected)

    def ratio(n, d):
        return n / d if d else None

    return {
        "true_positives": tp, "false_positives": fp, "true_negatives": tn, "false_negatives": fn,
        "precision": ratio(tp, tp + fp + unsupported_alerts), "recall_all": ratio(tp, tp + fn),
        "recall_evidence_available": ratio(tp, observable_total),
        "evidence_available_positive_cases": observable_total,
        "false_alert_rate_benign_windows": ratio(fp, fp + tn),
        "alerts_on_uncertain_windows": uncertain_alerts,
        "alerts_on_unobservable_positive_windows": unsupported_alerts,
    }


def evaluate(scenarios, profile, assess=None):
    results = [replay(scenario, profile, assess) for scenario in scenarios]
    rules = lambda row: bool(row["rule_alerts"])
    model = lambda row: row.get("model_verdict") == "suspicious"
    report = {
        "benchmark": "hub-defense-v1", "telemetry": profile,
        "case_count": len(results), "rules": metrics(results, rules), "cases": results,
    }
    if assess is not None:
        scores = [r["evidence_f1"] for r in results if r["evidence_f1"] is not None]
        report.update(
            model=metrics(results, model), hybrid=metrics(results, lambda row: rules(row) or model(row)),
            model_errors=sum(r["model_error"] for r in results),
            model_abstentions=sum(r["model_verdict"] == "uncertain" for r in results),
            model_windows_without_events=sum(r["visible_events"] == 0 for r in results),
            model_evidence_f1_on_observable_hits=sum(scores) / len(scores) if scores else None,
        )
    return report


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--telemetry", choices=("stream", "audit-only"), default="stream")
    p.add_argument("--case", action="append", choices=[s.name for s in SCENARIOS],
                   help="run only this case; repeat for several")
    p.add_argument("--model-provider", choices=("local", "tinker"),
                   help="opt in to model scoring; Tinker sends synthetic cases and can use credits")
    p.add_argument("--model", default=DEFAULT_MODEL)
    p.add_argument("--base-url", help="override the local model endpoint only")
    args = p.parse_args()
    if args.base_url is not None and args.model_provider != "local":
        p.error("--base-url requires --model-provider local")
    assess = None
    if args.model_provider:
        def assess(case):
            return triage(case, provider=args.model_provider, base_url=args.base_url,
                          model=args.model, timeout=DEFAULT_TIMEOUT)
    chosen = [s for s in SCENARIOS if not args.case or s.name in args.case]
    result = evaluate(chosen, args.telemetry, assess)
    if args.model_provider:
        result.update(model_id=args.model, model_provider=args.model_provider)
    print(json.dumps(result, indent=2, sort_keys=True))
    return int(result.get("model_errors", 0) != 0)


if __name__ == "__main__":
    raise SystemExit(main())
