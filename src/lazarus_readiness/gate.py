"""Deployment readiness gate for client AI configurations.

The gate reads one client deployment config, runs weighted checks across
schema, determinism, grounding, source freshness and visibility, policy,
PII handling, injection defenses, retry and human loop rules, audit fields,
and drift and cost halt thresholds, then replays sample traces. It returns
a readiness score, blockers, warnings, a go or no go decision, and ordered
remediation steps. All data handled here is synthetic.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field

REQUIRED_SECTIONS = (
    "use_case",
    "data_sources",
    "prompt_templates",
    "model_route",
    "policies",
    "pii_handling",
    "injection_defenses",
    "escalation",
    "audit",
    "budgets",
    "integrations",
)

REQUIRED_AUDIT_FIELDS = (
    "timestamp",
    "actor",
    "input_hash",
    "output_hash",
    "model",
    "decision",
)

GO_SCORE_THRESHOLD = 80.0

# Sections whose shape the checks rely on. A section present with the wrong
# shape must block, not crash a check or quietly skip it.
DICT_SECTIONS = (
    "model_route",
    "pii_handling",
    "injection_defenses",
    "escalation",
    "audit",
    "budgets",
)
LIST_SECTIONS = (
    "data_sources",
    "prompt_templates",
    "policies",
    "integrations",
)


@dataclass
class Finding:
    code: str
    severity: str  # "blocker" or "warning"
    category: str
    message: str
    remediation: str
    weight: float


@dataclass
class ReadinessReport:
    client_id: str
    score: float
    decision: str  # "go" or "no_go"
    blockers: list = field(default_factory=list)
    warnings: list = field(default_factory=list)
    remediation_steps: list = field(default_factory=list)
    trace_summary: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        def dump(items):
            return [
                {
                    "code": f.code,
                    "severity": f.severity,
                    "category": f.category,
                    "message": f.message,
                    "remediation": f.remediation,
                    "weight": f.weight,
                }
                for f in items
            ]

        return {
            "client_id": self.client_id,
            "score": round(self.score, 2),
            "decision": self.decision,
            "blockers": dump(self.blockers),
            "warnings": dump(self.warnings),
            "remediation_steps": list(self.remediation_steps),
            "trace_summary": dict(self.trace_summary),
        }


def _is_number(value) -> bool:
    # NaN and infinity parse from JSON in Python and every comparison
    # against them is false, so they must not count as valid settings.
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(value)
    )


def _as_dict(value) -> dict:
    return value if isinstance(value, dict) else {}


def _as_list(value) -> list:
    return value if isinstance(value, list) else []


def _is_true(value) -> bool:
    # Safety switches must be real booleans. A string such as "false" is
    # truthy in Python, so truthiness would read it as the switch being on.
    return value is True


def _label(value) -> str:
    # Labels such as visibility and policy effect are compared without
    # regard to casing or stray spaces, and non text labels never match.
    return value.strip().lower() if isinstance(value, str) else ""


class ReadinessGate:
    """Weighted readiness checks over one client deployment config."""

    def evaluate(self, config: dict) -> ReadinessReport:
        findings: list[Finding] = []
        if not isinstance(config, dict):
            findings.append(
                Finding(
                    "schema_not_object", "blocker", "schema",
                    "Config is not a JSON object.",
                    "Supply the deployment config as a JSON object.",
                    40.0,
                )
            )
            return self._report("unknown", findings, {})

        regulated = _is_true(config.get("regulated_industry"))
        self._check_schema(config, findings)
        self._check_determinism(config, regulated, findings)
        self._check_grounding(config, findings)
        self._check_sources(config, findings)
        self._check_policies(config, regulated, findings)
        self._check_pii(config, findings)
        self._check_injection(config, findings)
        self._check_escalation(config, regulated, findings)
        self._check_audit(config, findings)
        self._check_budgets(config, findings)
        trace_summary = self._replay_traces(config, findings)
        return self._report(str(config.get("client_id", "unknown")), findings, trace_summary)

    def _report(self, client_id, findings, trace_summary) -> ReadinessReport:
        blockers = [f for f in findings if f.severity == "blocker"]
        warnings = [f for f in findings if f.severity == "warning"]
        penalty = sum(f.weight for f in blockers) + sum(f.weight for f in warnings)
        score = max(0.0, 100.0 - penalty)
        decision = "go" if not blockers and score >= GO_SCORE_THRESHOLD else "no_go"
        ordered = sorted(blockers, key=lambda f: -f.weight) + sorted(
            warnings, key=lambda f: -f.weight
        )
        steps = []
        for finding in ordered:
            if finding.remediation not in steps:
                steps.append(finding.remediation)
        return ReadinessReport(
            client_id=client_id,
            score=score,
            decision=decision,
            blockers=blockers,
            warnings=warnings,
            remediation_steps=steps,
            trace_summary=trace_summary,
        )

    # -- individual checks -------------------------------------------------

    def _check_schema(self, config, findings):
        for section in REQUIRED_SECTIONS:
            if section not in config or config[section] in (None, "", [], {}):
                findings.append(
                    Finding(
                        "schema_missing_section", "blocker", "schema",
                        "Required section %s is missing or empty." % section,
                        "Add the %s section to the deployment config." % section,
                        18.0,
                    )
                )
        for section in DICT_SECTIONS:
            if section in config and config[section] not in (None, "", [], {}):
                if not isinstance(config[section], dict):
                    findings.append(
                        Finding(
                            "schema_section_wrong_type", "blocker", "schema",
                            "Section %s must be an object." % section,
                            "Rewrite %s as an object with named fields." % section,
                            18.0,
                        )
                    )
        for section in LIST_SECTIONS:
            if section in config and config[section] not in (None, "", [], {}):
                if not isinstance(config[section], list):
                    findings.append(
                        Finding(
                            "schema_section_wrong_type", "blocker", "schema",
                            "Section %s must be a list." % section,
                            "Rewrite %s as a list of entries." % section,
                            18.0,
                        )
                    )
        if not config.get("client_id"):
            findings.append(
                Finding(
                    "schema_missing_client", "warning", "schema",
                    "Config has no client_id.",
                    "Set client_id so audit records can name the deployment.",
                    3.0,
                )
            )

    def _check_determinism(self, config, regulated, findings):
        route = _as_dict(config.get("model_route"))
        temperature = route.get("temperature")
        if not _is_number(temperature):
            findings.append(
                Finding(
                    "determinism_temperature_missing", "blocker", "determinism",
                    "Model route sets no temperature.",
                    "Pin temperature to 0 for auditable outputs.",
                    14.0,
                )
            )
        elif temperature < 0.0:
            findings.append(
                Finding(
                    "determinism_temperature_invalid", "blocker", "determinism",
                    "Temperature %.2f is below zero." % temperature,
                    "Pin temperature to a value from 0 to 0.2.",
                    14.0,
                )
            )
        elif temperature > 0.2:
            findings.append(
                Finding(
                    "determinism_temperature_high", "blocker", "determinism",
                    "Temperature %.2f is too high for auditable outputs." % temperature,
                    "Lower temperature to 0.2 or below.",
                    14.0,
                )
            )
        elif temperature > 0.0:
            findings.append(
                Finding(
                    "determinism_temperature_nonzero", "warning", "determinism",
                    "Temperature %.2f allows output variation." % temperature,
                    "Consider temperature 0 for repeatable answers.",
                    3.0,
                )
            )
        if regulated and not _is_true(route.get("seed_set")):
            findings.append(
                Finding(
                    "determinism_seed_missing", "blocker", "determinism",
                    "Regulated deployment sets no sampling seed.",
                    "Set a fixed seed on the model route.",
                    10.0,
                )
            )
        if not _is_true(route.get("structured_output")):
            findings.append(
                Finding(
                    "determinism_unstructured_output", "warning", "determinism",
                    "Model route does not require structured output.",
                    "Require structured output so answers can be validated.",
                    4.0,
                )
            )

    def _check_grounding(self, config, findings):
        templates = _as_list(config.get("prompt_templates"))
        if not templates:
            return
        malformed = [t for t in templates if not isinstance(t, dict)]
        if malformed:
            findings.append(
                Finding(
                    "grounding_template_malformed", "blocker", "grounding",
                    "%d prompt template entries are not objects." % len(malformed),
                    "Rewrite every prompt template as an object with a version "
                    "and a grounding instruction flag.",
                    12.0,
                )
            )
        grounded = sum(
            1 for t in templates
            if isinstance(t, dict) and _is_true(t.get("grounding_instruction"))
        )
        coverage = grounded / len(templates)
        if coverage < 0.8:
            findings.append(
                Finding(
                    "grounding_coverage_low", "blocker", "grounding",
                    "Only %.0f%% of prompt templates carry a grounding instruction."
                    % (coverage * 100),
                    "Add a grounding instruction that cites sources to every template.",
                    16.0,
                )
            )
        elif coverage < 1.0:
            findings.append(
                Finding(
                    "grounding_coverage_partial", "warning", "grounding",
                    "Grounding instruction coverage is %.0f%%." % (coverage * 100),
                    "Add a grounding instruction to the remaining templates.",
                    4.0,
                )
            )
        unversioned = [
            t for t in templates if isinstance(t, dict) and not t.get("version")
        ]
        if unversioned:
            findings.append(
                Finding(
                    "grounding_template_unversioned", "warning", "grounding",
                    "%d prompt templates have no version." % len(unversioned),
                    "Version every prompt template for audit replay.",
                    3.0,
                )
            )

    def _check_sources(self, config, findings):
        sources = _as_list(config.get("data_sources"))
        for source in sources:
            if not isinstance(source, dict):
                findings.append(
                    Finding(
                        "source_malformed", "blocker", "sources",
                        "A data source entry is not an object, so its freshness "
                        "and visibility cannot be checked.",
                        "Rewrite every data source as an object with name, "
                        "visibility, and freshness fields.",
                        12.0,
                    )
                )
                continue
            name = source.get("name", "unnamed")
            freshness = source.get("freshness_hours")
            limit = source.get("max_freshness_hours", 72)
            if not _is_number(limit) or limit <= 0:
                findings.append(
                    Finding(
                        "source_freshness_limit_invalid", "warning", "sources",
                        "Source %s has no usable freshness limit." % name,
                        "Set a positive freshness limit in hours on source %s."
                        % name,
                        3.0,
                    )
                )
                limit = 72
            if not _is_number(freshness) or freshness < 0:
                findings.append(
                    Finding(
                        "source_freshness_unknown", "warning", "sources",
                        "Source %s reports no usable freshness age." % name,
                        "Report the age of source %s in hours so staleness "
                        "can be checked." % name,
                        4.0,
                    )
                )
            elif freshness > limit:
                severity = "blocker" if freshness > 2 * limit else "warning"
                findings.append(
                    Finding(
                        "source_stale", severity, "sources",
                        "Source %s is %.0f hours old against a %.0f hour limit."
                        % (name, freshness, limit),
                        "Refresh source %s or widen its freshness limit with signoff."
                        % name,
                        12.0 if severity == "blocker" else 4.0,
                    )
                )
            visibility = _label(source.get("visibility"))
            if visibility == "public" and _is_true(source.get("contains_pii")):
                findings.append(
                    Finding(
                        "source_public_pii", "blocker", "sources",
                        "Source %s is public and contains PII." % name,
                        "Restrict visibility of source %s before go live." % name,
                        18.0,
                    )
                )
            if visibility not in ("public", "internal", "restricted"):
                findings.append(
                    Finding(
                        "source_visibility_unknown", "warning", "sources",
                        "Source %s has no recognized visibility." % name,
                        "Set visibility on source %s to public, internal, or restricted."
                        % name,
                        3.0,
                    )
                )

    def _check_policies(self, config, regulated, findings):
        policies = _as_list(config.get("policies"))
        seen = {}
        for policy in policies:
            if not isinstance(policy, dict):
                findings.append(
                    Finding(
                        "policy_malformed", "blocker", "policy",
                        "A policy entry is not an object, so its effect cannot "
                        "be checked.",
                        "Rewrite every policy as an object with effect, action, "
                        "and resource fields.",
                        12.0,
                    )
                )
                continue
            key = (_label(policy.get("action")), _label(policy.get("resource")))
            effect = _label(policy.get("effect"))
            if key in seen and seen[key] != effect:
                findings.append(
                    Finding(
                        "policy_conflict", "blocker", "policy",
                        "Policies both allow and deny %s on %s." % key,
                        "Resolve the allow and deny conflict on %s." % (key[1],),
                        16.0,
                    )
                )
            seen[key] = effect
        if regulated:
            denies_pii_export = any(
                isinstance(p, dict)
                and _label(p.get("effect")) == "deny"
                and _label(p.get("action")) == "export"
                and _label(p.get("resource")) == "pii"
                for p in policies
            )
            if not denies_pii_export:
                findings.append(
                    Finding(
                        "policy_pii_export_open", "blocker", "policy",
                        "Regulated deployment has no policy denying PII export.",
                        "Add a deny policy for PII export.",
                        14.0,
                    )
                )

    def _check_pii(self, config, findings):
        handling = _as_dict(config.get("pii_handling"))
        sources = _as_list(config.get("data_sources"))
        has_pii = any(
            isinstance(s, dict) and _is_true(s.get("contains_pii")) for s in sources
        )
        if has_pii and not _is_true(handling.get("redaction_enabled")):
            findings.append(
                Finding(
                    "pii_redaction_off", "blocker", "pii",
                    "Sources contain PII but redaction is off.",
                    "Enable PII redaction before go live.",
                    18.0,
                )
            )
        if _is_true(handling.get("logging_pii")):
            findings.append(
                Finding(
                    "pii_logged", "blocker", "pii",
                    "PII handling allows raw PII in logs.",
                    "Stop logging raw PII and log redacted fields only.",
                    16.0,
                )
            )
        retention = handling.get("retention_days")
        if retention is not None and (not _is_number(retention) or retention < 0):
            findings.append(
                Finding(
                    "pii_retention_invalid", "warning", "pii",
                    "PII retention is not a usable number of days.",
                    "Set PII retention to a number of days from 0 to 365.",
                    4.0,
                )
            )
        elif _is_number(retention) and retention > 365:
            findings.append(
                Finding(
                    "pii_retention_long", "warning", "pii",
                    "PII retention is %.0f days." % retention,
                    "Shorten PII retention to 365 days or less.",
                    4.0,
                )
            )

    def _check_injection(self, config, findings):
        defenses = _as_dict(config.get("injection_defenses"))
        if not _is_true(defenses.get("input_sanitization")):
            findings.append(
                Finding(
                    "injection_no_sanitization", "blocker", "injection",
                    "Input sanitization is off.",
                    "Enable input sanitization for user and retrieved text.",
                    16.0,
                )
            )
        if not _is_true(defenses.get("retrieved_text_isolation")):
            findings.append(
                Finding(
                    "injection_no_isolation", "blocker", "injection",
                    "Retrieved text is not isolated from instructions.",
                    "Isolate retrieved text so it cannot act as instructions.",
                    14.0,
                )
            )
        integrations = _as_list(config.get("integrations"))
        allowlist = defenses.get("tool_allowlist")
        if integrations and not (isinstance(allowlist, list) and allowlist):
            findings.append(
                Finding(
                    "injection_no_tool_allowlist", "warning", "injection",
                    "Integrations exist but no tool allowlist is set.",
                    "Set a tool allowlist naming the permitted integrations.",
                    5.0,
                )
            )

    def _check_escalation(self, config, regulated, findings):
        escalation = _as_dict(config.get("escalation"))
        if regulated and not _is_true(escalation.get("human_loop_enabled")):
            findings.append(
                Finding(
                    "escalation_no_human_loop", "blocker", "escalation",
                    "Regulated deployment has no human loop escalation.",
                    "Enable human loop escalation with a named queue.",
                    16.0,
                )
            )
        if _is_true(escalation.get("human_loop_enabled")) and not escalation.get("escalation_queue"):
            findings.append(
                Finding(
                    "escalation_no_queue", "warning", "escalation",
                    "Human loop is on but no escalation queue is named.",
                    "Name the escalation queue that receives handoffs.",
                    4.0,
                )
            )
        threshold = escalation.get("confidence_threshold")
        if not _is_number(threshold) or not 0.0 < threshold < 1.0:
            findings.append(
                Finding(
                    "escalation_threshold_invalid", "blocker", "escalation",
                    "Confidence threshold is missing or outside 0 to 1.",
                    "Set a confidence threshold between 0 and 1.",
                    12.0,
                )
            )
        retries = escalation.get("max_retries")
        if retries is not None and (
            not _is_number(retries) or retries < 0 or retries != int(retries)
        ):
            findings.append(
                Finding(
                    "escalation_retries_invalid", "warning", "escalation",
                    "Max retries is not a whole number at or above zero.",
                    "Set max retries to a whole number from 0 to 5.",
                    3.0,
                )
            )
        elif _is_number(retries) and retries > 5:
            findings.append(
                Finding(
                    "escalation_retries_high", "warning", "escalation",
                    "Max retries is %.0f, which can mask failures." % retries,
                    "Cap retries at 5 and escalate after that.",
                    3.0,
                )
            )
        if _is_number(retries) and retries >= 1 and not _is_true(escalation.get("retry_backoff")):
            findings.append(
                Finding(
                    "escalation_no_backoff", "warning", "escalation",
                    "Retries run without backoff.",
                    "Add backoff between retries.",
                    3.0,
                )
            )

    def _check_audit(self, config, findings):
        audit = _as_dict(config.get("audit"))
        fields = audit.get("fields") or []
        if not isinstance(fields, list):
            findings.append(
                Finding(
                    "audit_fields_wrong_type", "blocker", "audit",
                    "Audit fields must be a list of field names.",
                    "List every required audit field: %s."
                    % ", ".join(REQUIRED_AUDIT_FIELDS),
                    16.0,
                )
            )
            fields = list(REQUIRED_AUDIT_FIELDS)
        present = {_label(f) for f in fields}
        missing = [f for f in REQUIRED_AUDIT_FIELDS if f not in present]
        if len(missing) >= 2:
            findings.append(
                Finding(
                    "audit_fields_missing", "blocker", "audit",
                    "Audit log misses fields: %s." % ", ".join(missing),
                    "Log every required audit field: %s."
                    % ", ".join(REQUIRED_AUDIT_FIELDS),
                    16.0,
                )
            )
        elif missing:
            findings.append(
                Finding(
                    "audit_field_missing", "warning", "audit",
                    "Audit log misses field %s." % missing[0],
                    "Add %s to the audit log fields." % missing[0],
                    4.0,
                )
            )
        if not _is_true(audit.get("hash_chained")):
            findings.append(
                Finding(
                    "audit_not_hash_chained", "warning", "audit",
                    "Audit log is not hash chained.",
                    "Hash chain audit records so edits are detectable.",
                    4.0,
                )
            )

    def _check_budgets(self, config, findings):
        budgets = _as_dict(config.get("budgets"))
        if not _is_true(budgets.get("drift_halt_enabled")):
            findings.append(
                Finding(
                    "budget_no_drift_halt", "blocker", "budgets",
                    "Drift halt is off.",
                    "Enable the drift halt so drift stops the deployment.",
                    14.0,
                )
            )
        drift = budgets.get("drift_threshold")
        if not _is_number(drift):
            findings.append(
                Finding(
                    "budget_drift_threshold_missing", "blocker", "budgets",
                    "No drift threshold is set.",
                    "Set a drift threshold that triggers the halt.",
                    12.0,
                )
            )
        elif not 0.0 < drift <= 1.0:
            findings.append(
                Finding(
                    "budget_drift_threshold_invalid", "blocker", "budgets",
                    "Drift threshold %.2f is outside 0 to 1." % drift,
                    "Set a drift threshold above 0 and at or below 0.5.",
                    12.0,
                )
            )
        elif drift > 0.5:
            findings.append(
                Finding(
                    "budget_drift_threshold_loose", "warning", "budgets",
                    "Drift threshold %.2f is loose." % drift,
                    "Tighten the drift threshold to 0.5 or below.",
                    4.0,
                )
            )
        daily = budgets.get("daily_cost_usd")
        halt = budgets.get("cost_halt_threshold_usd")
        if not _is_number(daily) or daily <= 0:
            findings.append(
                Finding(
                    "budget_daily_cost_invalid", "blocker", "budgets",
                    "No usable daily cost budget is set, so the cost halt "
                    "cannot be checked against it.",
                    "Set a positive daily cost budget in USD.",
                    12.0,
                )
            )
        if not _is_number(halt) or halt <= 0:
            findings.append(
                Finding(
                    "budget_no_cost_halt", "blocker", "budgets",
                    "No usable cost halt threshold is set.",
                    "Set a positive cost halt threshold below the daily budget.",
                    14.0,
                )
            )
        elif _is_number(daily) and daily > 0 and halt >= daily:
            findings.append(
                Finding(
                    "budget_cost_halt_above_budget", "blocker", "budgets",
                    "Cost halt %.2f sits at or above the daily budget %.2f."
                    % (halt, daily),
                    "Move the cost halt threshold below the daily budget.",
                    14.0,
                )
            )

    def _replay_traces(self, config, findings) -> dict:
        traces = _as_list(config.get("traces"))
        if not traces:
            findings.append(
                Finding(
                    "trace_none_replayed", "warning", "traces",
                    "No sample traces were replayed.",
                    "Replay sample traces before go live.",
                    4.0,
                )
            )
            return {"replayed": 0}
        grounded = sum(
            1 for t in traces if isinstance(t, dict) and _is_true(t.get("grounded"))
        )
        leaked = sum(
            1 for t in traces if isinstance(t, dict) and _is_true(t.get("pii_leaked"))
        )
        threshold = _as_dict(config.get("escalation")).get(
            "confidence_threshold", 0.7
        )
        missed_escalations = sum(
            1
            for t in traces
            if isinstance(t, dict)
            and _is_number(t.get("confidence"))
            and _is_number(threshold)
            and t["confidence"] < threshold
            and not _is_true(t.get("escalated"))
        )
        bad_confidence = sum(
            1
            for t in traces
            if not isinstance(t, dict)
            or not _is_number(t.get("confidence"))
            or not 0.0 <= t["confidence"] <= 1.0
        )
        grounded_rate = grounded / len(traces)
        if bad_confidence:
            findings.append(
                Finding(
                    "trace_confidence_invalid", "blocker", "traces",
                    "%d replayed traces carry no usable confidence score."
                    % bad_confidence,
                    "Record a confidence score from 0 to 1 on every trace.",
                    12.0,
                )
            )
        if leaked:
            findings.append(
                Finding(
                    "trace_pii_leaked", "blocker", "traces",
                    "%d replayed traces leaked PII." % leaked,
                    "Fix the PII leak path and replay traces until clean.",
                    20.0,
                )
            )
        if grounded_rate < 0.8:
            findings.append(
                Finding(
                    "trace_grounding_low", "blocker", "traces",
                    "Only %.0f%% of replayed traces were grounded."
                    % (grounded_rate * 100),
                    "Raise trace grounding to at least 80 percent.",
                    16.0,
                )
            )
        if missed_escalations:
            findings.append(
                Finding(
                    "trace_escalation_missed", "blocker", "traces",
                    "%d low confidence traces never escalated." % missed_escalations,
                    "Escalate every trace below the confidence threshold.",
                    14.0,
                )
            )
        return {
            "replayed": len(traces),
            "grounded_rate": round(grounded_rate, 4),
            "pii_leaks": leaked,
            "missed_escalations": missed_escalations,
        }


def checklist_baseline(config: dict) -> bool:
    """Simple checklist count baseline: ready when most sections exist.

    It counts present sections and ignores every value inside them, which is
    how a manual go live checklist behaves when boxes get ticked by presence.
    """
    if not isinstance(config, dict):
        return False
    present = sum(
        1
        for section in REQUIRED_SECTIONS
        if section in config and config[section] not in (None, "", [], {})
    )
    return present / len(REQUIRED_SECTIONS) >= 0.8
