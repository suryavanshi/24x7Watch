import json
import sqlite3
import unittest

from watch247.training import TrainingStore, reward


def make_case(seconds=1):
    return {"truncated": False, "events": [
        {"id": 1, "seconds": 0, "kind": "repository_settings", "repo": 1},
        {"id": 2, "seconds": seconds, "kind": "repository_set_public", "repo": 1},
        {"id": 3, "seconds": seconds + 1, "kind": "other_audit"},
    ]}


class TrainingTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.training = TrainingStore(self.db)

    def test_grouping_and_reviewed_export_only(self):
        group = "same incident family"
        reviewed = self.training.capture(make_case(), group)
        self.assertEqual(reviewed, self.training.capture(make_case(), group))
        pending = self.training.capture(make_case(2), group)
        self.assertNotEqual(reviewed, pending)
        split = {r["split"] for r in self.training.cases()}
        self.assertEqual(len(split), 1)
        split = split.pop()
        self.assertEqual(list(self.training.export(split)), [])
        self.training.review(reviewed, "suspicious", [2])
        rows = list(self.training.export(split))
        self.assertEqual([r["case_id"] for r in rows], [reviewed])
        self.assertEqual(rows[0]["gold"], {"verdict": "suspicious", "evidence": [2]})
        self.assertEqual(rows[0]["event_ids"], [1, 2, 3])
        self.assertEqual([r["case_id"] for r in self.training.pending()], [pending])
        self.assertNotIn(group, "\n".join(self.db.iterdump()))
        self.assertNotIn(group, json.dumps(rows))

    def test_reject_cross_group_duplicates_and_raw_values(self):
        self.training.capture(make_case(), "original family")
        with self.assertRaises(ValueError):
            self.training.capture(make_case(), "different family")
        raw = make_case()
        raw["events"][0]["actor"] = "user@example.org"
        with self.assertRaises(ValueError):
            self.training.capture(raw, "original family")
        raw = make_case()
        raw["events"][0]["message"] = "raw log text"
        with self.assertRaises(ValueError):
            self.training.capture(raw, "original family")
        self.assertNotIn("user@example.org", "\n".join(self.db.iterdump()))
        self.assertNotIn("raw log text", "\n".join(self.db.iterdump()))

    def test_split_is_sticky_and_both_splits_are_available(self):
        for i in range(30):
            case = make_case(i + 1)
            case_id = self.training.capture(case, f"campaign {i}")
            self.training.review(case_id, "benign", [])
        train, evaluation = (list(self.training.export(s)) for s in ("train", "eval"))
        self.assertTrue(train)
        self.assertTrue(evaluation)
        self.assertTrue({r["case_id"] for r in train}.isdisjoint(
            r["case_id"] for r in evaluation))
        self.assertEqual(len(train) + len(evaluation), 30)

    def test_label_must_use_case_evidence(self):
        case_id = self.training.capture(make_case(), "campaign")
        with self.assertRaises(ValueError):
            self.training.review(case_id, "suspicious", [999])
        with self.assertRaises(ValueError):
            self.training.review(case_id, "benign", [True])
        with self.assertRaises(ValueError):
            self.training.review(case_id, "suspicious", [])
        self.assertEqual(len(list(self.training.pending())), 1)

    def test_deterministic_reward_for_verdict_and_evidence(self):
        case_id = self.training.capture(make_case(), "campaign")
        self.training.review(case_id, "suspicious", [1, 2])
        split = next(self.training.cases())["split"]
        row = next(self.training.export(split))
        exact = {"verdict": "suspicious", "evidence": [2, 1]}
        self.assertEqual(reward(json.dumps(exact), row), 1.0)
        self.assertAlmostEqual(reward({"verdict": "suspicious", "evidence": [1]}, row), 0.9)
        self.assertEqual(reward({"verdict": "benign", "evidence": [1, 2]}, row), 0)
        self.assertEqual(reward({"verdict": "suspicious", "evidence": [1, 999]}, row), 0)
        self.assertEqual(reward({"verdict": "suspicious", "evidence": [1, 1]}, row), 0)
        self.assertEqual(reward("not json", row), 0)
        self.assertEqual(reward('{"verdict":"benign","verdict":"suspicious","evidence":[1,2]}',
                                row), 0)
        with self.assertRaisesRegex(ValueError, "invalid training row"):
            reward(exact, dict(row, reward_version=99))
