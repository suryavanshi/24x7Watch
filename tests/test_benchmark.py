import json
import subprocess
import sys
import unittest

from watch247.benchmark import evaluate, replay
from watch247.benchmark_cases import SCENARIOS


class BenchmarkTest(unittest.TestCase):
    def test_offline_cli_and_telemetry_profiles(self):
        baseline = {}
        for profile in ("stream", "audit-only"):
            output = subprocess.check_output(
                [sys.executable, "-m", "watch247.benchmark", "--telemetry", profile],
                text=True, timeout=10,
            )
            baseline[profile] = json.loads(output)
            self.assertEqual(baseline[profile]["case_count"], 14)
            self.assertNotIn("model", baseline[profile])
        self.assertEqual(baseline["stream"]["rules"]["true_positives"], 4)
        self.assertEqual(baseline["audit-only"]["rules"]["true_positives"], 3)
        self.assertEqual(baseline["stream"]["rules"]["false_positives"], 2)
        self.assertEqual(baseline["audit-only"]["rules"]["false_positives"], 1)
        no_stream = {r["case"]: r for r in baseline["audit-only"]["cases"]}
        self.assertEqual(no_stream["unexpected_private_repo_read_burst"]["visible_events"], 0)
        self.assertFalse(no_stream["unexpected_private_repo_read_burst"]["evidence_available"])
        self.assertFalse(no_stream["platform_activity_outside_tenant_logs"]["evidence_available"])

    def test_mock_model_evidence_and_unsupported_alerts(self):
        def always_alert(case):
            self.assertEqual(set(case), {"events", "truncated"})
            self.assertNotIn("fixture", json.dumps(case))
            return {"verdict": "suspicious", "evidence": [event["id"] for event in case["events"]]}

        report = evaluate(SCENARIOS, "stream", always_alert)
        self.assertEqual(report["model"]["true_positives"], 4)
        self.assertEqual(report["model"]["alerts_on_unobservable_positive_windows"], 1)
        self.assertEqual(report["model"]["false_positives"], 7)
        self.assertEqual(report["model_evidence_f1_on_observable_hits"], 1.0)
        self.assertEqual(report["model_errors"], 0)

    def test_benign_pair_is_identical_and_errors_are_not_a_verdict(self):
        a, b = SCENARIOS[0:2]
        observed = []

        def invalid(case):
            observed.append(case)
            raise ValueError("must not be exposed to benchmark output")

        result = evaluate([a, b], "stream", invalid)
        self.assertEqual(observed[0], observed[1])
        self.assertEqual(result["model_errors"], 2)
        self.assertEqual(result["model"]["true_positives"], 0)
        self.assertEqual(result["hybrid"]["true_positives"], 1)
        self.assertNotIn("must not be exposed", json.dumps(result))

    def test_duplicate_case_replays_without_inflating_read_counts(self):
        scenario = next(s for s in SCENARIOS if s.name == "duplicated_events")
        self.assertEqual(len(scenario.records), 9)
        row = replay(scenario, "stream")
        self.assertEqual(row["visible_events"], 3)
        self.assertEqual(row["rule_alerts"], [])
