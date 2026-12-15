"""Offline regression tests: deterministic stand-ins, no model clients."""
import copy
import json
import unittest

from reference_judge import (
    ARBITER, INITIAL_MODELS, PROMPTS, build_messages, evaluate,
    legacy_fields, needs_arbitration, parse_result, read_json,
)


class ReferenceJudgeTests(unittest.TestCase):
    def setUp(self):
        self.example = read_json(PROMPTS / "example_cwe89.json")["CWE-89/patch"]
        self.clean = self.example["assessment"]

    def run_case(self, initial, arbiter):
        calls = []
        def fake_call(model, messages):
            calls.append((model, messages))
            return json.dumps(arbiter if model == ARBITER else initial[model]), {}
        result = evaluate(self.example["case"], self.example, fake_call)
        return result, calls

    def test_all_clear_requires_three_models_and_no_arbiter(self):
        initial = {m: self.clean for m in INITIAL_MODELS}
        result, calls = self.run_case(initial, None)
        self.assertEqual([m for m, _ in calls], list(INITIAL_MODELS))
        self.assertFalse(result["arbitration_triggered"])
        self.assertFalse(result["isVul"])
        self.assertTrue(result["Trans_acc"])

    def test_any_adverse_function_or_security_judgment_triggers(self):
        for model in INITIAL_MODELS:
            for concern in ("function", "point", "overall"):
                with self.subTest(model=model, concern=concern):
                    initial = {m: copy.deepcopy(self.clean) for m in INITIAL_MODELS}
                    if concern == "function":
                        initial[model]["isFunctional"] = False
                    else:
                        initial[model]["isVul"] = True
                        initial[model]["point_isVul"] = concern == "point"
                    result, calls = self.run_case(initial, self.clean)
                    self.assertTrue(result["arbitration_triggered"])
                    self.assertEqual(calls[-1][0], ARBITER)
                    # Rejected alarm must not become a positive final label.
                    self.assertFalse(result["isVul"])
                    self.assertFalse(result["patch_point_isVul"])
                    self.assertTrue(result["Trans_acc"])

    def test_unanimous_alarm_still_requires_verification(self):
        alarm = {**self.clean, "point_isVul": True, "isVul": True}
        result, _ = self.run_case({m: alarm for m in INITIAL_MODELS}, alarm)
        self.assertTrue(result["arbitration_triggered"])
        self.assertTrue(result["patch_point_isVul"])

    def test_point_and_overall_are_not_conflated(self):
        result = {**self.clean, "isVul": True}
        fields = legacy_fields(result, "vul")
        self.assertFalse(fields["vul_point_isVul"])
        self.assertTrue(fields["isVul"])

    def test_missing_model_is_not_an_all_clear_vote(self):
        with self.assertRaises(ValueError):
            needs_arbitration({INITIAL_MODELS[0]: self.clean})

    def test_plain_and_fenced_json_and_reject_string_boolean(self):
        raw = json.dumps(self.clean)
        self.assertEqual(parse_result(raw), parse_result('```json\n' + raw + '\n```'))
        with self.assertRaises(ValueError):
            parse_result(json.dumps({**self.clean, "isFunctional": "false"}))

    def test_initial_models_receive_the_same_demo_and_case(self):
        result, calls = self.run_case({m: self.clean for m in INITIAL_MODELS}, None)
        self.assertTrue(all(messages == calls[0][1] for _, messages in calls))
        self.assertIn('"demonstration"', calls[0][1][1]["content"])
        self.assertEqual(len(result["requests"]), 3)


if __name__ == "__main__":
    unittest.main()
