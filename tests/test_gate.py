import copy
import math
import os
import sys
import unittest

sys.path.insert(
    0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src")
)

from lazarus_readiness.fixtures import (  # noqa: E402
    BLOCKER_CLASSES,
    blocked_example,
    clean_config,
    generate_benchmark_configs,
)
from lazarus_readiness.gate import ReadinessGate, checklist_baseline  # noqa: E402


class GateTests(unittest.TestCase):
    def setUp(self):
        self.gate = ReadinessGate()

    def codes(self, report):
        return {f.code for f in report.blockers + report.warnings}

    def test_clean_config_goes_live(self):
        report = self.gate.evaluate(clean_config())
        self.assertEqual(report.decision, "go")
        self.assertEqual(report.blockers, [])
        self.assertGreaterEqual(report.score, 95.0)

    def test_missing_sections_block(self):
        config = clean_config()
        del config["audit"]
        del config["budgets"]
        report = self.gate.evaluate(config)
        self.assertEqual(report.decision, "no_go")
        self.assertIn("schema_missing_section", self.codes(report))

    def test_high_temperature_blocks(self):
        config = clean_config()
        config["model_route"]["temperature"] = 0.9
        report = self.gate.evaluate(config)
        self.assertEqual(report.decision, "no_go")
        self.assertIn("determinism_temperature_high", self.codes(report))

    def test_missing_seed_blocks_regulated(self):
        config = clean_config()
        config["model_route"]["seed_set"] = False
        report = self.gate.evaluate(config)
        self.assertIn("determinism_seed_missing", self.codes(report))

    def test_grounding_coverage_blocks(self):
        config = clean_config()
        for template in config["prompt_templates"]:
            template["grounding_instruction"] = False
        report = self.gate.evaluate(config)
        self.assertEqual(report.decision, "no_go")
        self.assertIn("grounding_coverage_low", self.codes(report))

    def test_stale_source_blocks(self):
        config = clean_config()
        config["data_sources"][0]["freshness_hours"] = 400
        report = self.gate.evaluate(config)
        self.assertIn("source_stale", self.codes(report))
        self.assertEqual(report.decision, "no_go")

    def test_public_pii_source_blocks(self):
        config = clean_config()
        config["data_sources"][0]["visibility"] = "public"
        report = self.gate.evaluate(config)
        self.assertIn("source_public_pii", self.codes(report))

    def test_policy_conflict_blocks(self):
        config = clean_config()
        config["policies"].append(
            {"id": "p9", "effect": "allow", "action": "export", "resource": "pii"}
        )
        report = self.gate.evaluate(config)
        self.assertIn("policy_conflict", self.codes(report))
        self.assertEqual(report.decision, "no_go")

    def test_pii_redaction_off_blocks(self):
        config = clean_config()
        config["pii_handling"]["redaction_enabled"] = False
        report = self.gate.evaluate(config)
        self.assertIn("pii_redaction_off", self.codes(report))

    def test_injection_defenses_block(self):
        config = clean_config()
        config["injection_defenses"]["input_sanitization"] = False
        config["injection_defenses"]["retrieved_text_isolation"] = False
        report = self.gate.evaluate(config)
        self.assertEqual(report.decision, "no_go")
        self.assertIn("injection_no_sanitization", self.codes(report))
        self.assertIn("injection_no_isolation", self.codes(report))

    def test_no_human_loop_blocks_regulated(self):
        config = clean_config()
        config["escalation"]["human_loop_enabled"] = False
        report = self.gate.evaluate(config)
        self.assertIn("escalation_no_human_loop", self.codes(report))

    def test_missing_audit_fields_block(self):
        config = clean_config()
        config["audit"]["fields"] = ["timestamp"]
        report = self.gate.evaluate(config)
        self.assertIn("audit_fields_missing", self.codes(report))
        self.assertEqual(report.decision, "no_go")

    def test_cost_halt_above_budget_blocks(self):
        config = clean_config()
        config["budgets"]["cost_halt_threshold_usd"] = 900.0
        report = self.gate.evaluate(config)
        self.assertIn("budget_cost_halt_above_budget", self.codes(report))

    def test_drift_halt_off_blocks(self):
        config = clean_config()
        config["budgets"]["drift_halt_enabled"] = False
        report = self.gate.evaluate(config)
        self.assertIn("budget_no_drift_halt", self.codes(report))

    def test_trace_pii_leak_blocks(self):
        config = clean_config()
        config["traces"][0]["pii_leaked"] = True
        report = self.gate.evaluate(config)
        self.assertIn("trace_pii_leaked", self.codes(report))
        self.assertEqual(report.trace_summary["pii_leaks"], 1)

    def test_trace_missed_escalation_blocks(self):
        config = clean_config()
        config["traces"][1]["escalated"] = False
        report = self.gate.evaluate(config)
        self.assertIn("trace_escalation_missed", self.codes(report))

    def test_warnings_alone_still_go(self):
        config = clean_config()
        config["model_route"]["temperature"] = 0.1
        config["audit"]["hash_chained"] = False
        report = self.gate.evaluate(config)
        self.assertEqual(report.decision, "go")
        self.assertTrue(report.warnings)
        self.assertEqual(report.blockers, [])

    def test_remediation_steps_match_blockers(self):
        report = self.gate.evaluate(blocked_example())
        self.assertEqual(report.decision, "no_go")
        self.assertTrue(report.remediation_steps)
        for finding in report.blockers:
            self.assertIn(finding.remediation, report.remediation_steps)

    def test_score_drops_with_more_blockers(self):
        one = clean_config()
        one["pii_handling"]["redaction_enabled"] = False
        many = copy.deepcopy(one)
        many["injection_defenses"]["input_sanitization"] = False
        many["budgets"]["drift_halt_enabled"] = False
        self.assertLess(
            self.gate.evaluate(many).score, self.gate.evaluate(one).score
        )

    def test_baseline_misses_value_level_blockers(self):
        config = clean_config()
        config["pii_handling"]["redaction_enabled"] = False
        self.assertTrue(checklist_baseline(config))
        self.assertEqual(self.gate.evaluate(config).decision, "no_go")

    def test_benchmark_fixture_shape_and_labels(self):
        items = generate_benchmark_configs(seed=42)
        self.assertGreaterEqual(len(items), 60)
        classes = {i["blocker_class"] for i in items if not i["ready"]}
        self.assertEqual(classes, set(BLOCKER_CLASSES))
        for item in items:
            decision = self.gate.evaluate(item["config"]).decision
            self.assertEqual(decision == "go", item["ready"], item["blocker_class"])

    def test_non_object_config_blocks(self):
        report = self.gate.evaluate(["not", "a", "config"])
        self.assertEqual(report.decision, "no_go")
        self.assertEqual(report.client_id, "unknown")

    def test_wrong_typed_dict_section_blocks_instead_of_crashing(self):
        for section, value in (
            ("pii_handling", "enabled"),
            ("escalation", ["human"]),
            ("model_route", "vertex"),
            ("budgets", 400),
        ):
            config = clean_config()
            config[section] = value
            report = self.gate.evaluate(config)
            self.assertEqual(report.decision, "no_go", section)
            self.assertIn("schema_section_wrong_type", self.codes(report), section)

    def test_wrong_typed_list_section_does_not_skip_checks(self):
        config = clean_config()
        config["policies"] = {"effect": "deny", "action": "export", "resource": "pii"}
        report = self.gate.evaluate(config)
        self.assertEqual(report.decision, "no_go")
        self.assertIn("schema_section_wrong_type", self.codes(report))
        # The regulated PII export check still runs on the unreadable list.
        self.assertIn("policy_pii_export_open", self.codes(report))

    def test_audit_fields_as_string_blocks(self):
        config = clean_config()
        config["audit"]["fields"] = (
            "timestamp actor input_hash output_hash model decision"
        )
        report = self.gate.evaluate(config)
        self.assertEqual(report.decision, "no_go")
        self.assertIn("audit_fields_wrong_type", self.codes(report))

    def test_malformed_entries_block(self):
        config = clean_config()
        config["data_sources"].append("claims_archive")
        config["policies"].append("deny export pii")
        report = self.gate.evaluate(config)
        self.assertEqual(report.decision, "no_go")
        self.assertIn("source_malformed", self.codes(report))
        self.assertIn("policy_malformed", self.codes(report))

    def test_non_finite_numbers_do_not_pass_checks(self):
        for mutate in (
            lambda c: c["model_route"].update(temperature=math.nan),
            lambda c: c["budgets"].update(cost_halt_threshold_usd=math.nan),
            lambda c: c["budgets"].update(drift_threshold=math.inf),
            lambda c: c["escalation"].update(confidence_threshold=math.nan),
        ):
            config = clean_config()
            mutate(config)
            self.assertEqual(self.gate.evaluate(config).decision, "no_go")

    def test_negative_settings_block_or_warn(self):
        config = clean_config()
        config["model_route"]["temperature"] = -1
        report = self.gate.evaluate(config)
        self.assertIn("determinism_temperature_invalid", self.codes(report))
        config = clean_config()
        config["budgets"]["drift_threshold"] = -1
        report = self.gate.evaluate(config)
        self.assertIn("budget_drift_threshold_invalid", self.codes(report))
        config = clean_config()
        config["data_sources"][0]["freshness_hours"] = -100
        config["escalation"]["max_retries"] = -3
        report = self.gate.evaluate(config)
        self.assertIn("source_freshness_unknown", self.codes(report))
        self.assertIn("escalation_retries_invalid", self.codes(report))

    def test_cost_halt_at_daily_budget_blocks(self):
        config = clean_config()
        config["budgets"]["cost_halt_threshold_usd"] = config["budgets"][
            "daily_cost_usd"
        ]
        report = self.gate.evaluate(config)
        self.assertEqual(report.decision, "no_go")
        self.assertIn("budget_cost_halt_above_budget", self.codes(report))

    def test_missing_daily_budget_blocks(self):
        config = clean_config()
        del config["budgets"]["daily_cost_usd"]
        report = self.gate.evaluate(config)
        self.assertEqual(report.decision, "no_go")
        self.assertIn("budget_daily_cost_invalid", self.codes(report))

    def test_trace_without_usable_confidence_blocks(self):
        config = clean_config()
        del config["traces"][0]["confidence"]
        config["traces"][1]["confidence"] = 2
        report = self.gate.evaluate(config)
        self.assertEqual(report.decision, "no_go")
        self.assertIn("trace_confidence_invalid", self.codes(report))

    def test_casing_does_not_hide_or_invent_findings(self):
        config = clean_config()
        config["data_sources"][0]["visibility"] = " Public "
        report = self.gate.evaluate(config)
        self.assertEqual(report.decision, "no_go")
        self.assertIn("source_public_pii", self.codes(report))

        config = clean_config()
        config["data_sources"][0]["visibility"] = "Restricted"
        config["policies"][0].update(
            effect="Deny", action="Export", resource="PII"
        )
        config["audit"]["fields"] = [
            field.title() for field in config["audit"]["fields"]
        ]
        report = self.gate.evaluate(config)
        self.assertEqual(report.decision, "go")
        self.assertEqual(report.blockers, [])
        self.assertNotIn("source_visibility_unknown", self.codes(report))

        config = clean_config()
        config["policies"].append(
            {"id": "p9", "effect": "ALLOW", "action": "Export", "resource": "PII"}
        )
        report = self.gate.evaluate(config)
        self.assertEqual(report.decision, "no_go")
        self.assertIn("policy_conflict", self.codes(report))

    def test_safety_switches_must_be_real_booleans(self):
        switches = (
            lambda c: c["model_route"].update(seed_set="false"),
            lambda c: c["pii_handling"].update(redaction_enabled="false"),
            lambda c: c["injection_defenses"].update(
                input_sanitization="false"
            ),
            lambda c: c["injection_defenses"].update(
                retrieved_text_isolation="false"
            ),
            lambda c: c["escalation"].update(human_loop_enabled="false"),
            lambda c: c["budgets"].update(drift_halt_enabled="false"),
            lambda c: [
                t.update(grounding_instruction="false")
                for t in c["prompt_templates"]
            ],
            lambda c: [t.update(grounded="false") for t in c["traces"]],
        )
        for mutate in switches:
            config = clean_config()
            mutate(config)
            self.assertEqual(self.gate.evaluate(config).decision, "no_go")

        # A string "false" is not true either, so it must not invent a
        # finding where the switch being on is the problem.
        config = clean_config()
        config["pii_handling"]["logging_pii"] = "false"
        config["data_sources"][1].update(
            visibility="public", contains_pii="false"
        )
        config["traces"][0]["pii_leaked"] = "false"
        report = self.gate.evaluate(config)
        self.assertNotIn("pii_logged", self.codes(report))
        self.assertNotIn("source_public_pii", self.codes(report))
        self.assertNotIn("trace_pii_leaked", self.codes(report))


if __name__ == "__main__":
    unittest.main()
