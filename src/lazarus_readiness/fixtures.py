"""Deterministic synthetic client configs for demos, tests, and evals.

Every config here is invented. No real client, source, or trace data is used.
"""

from __future__ import annotations

import copy
import random


def clean_config(client_id: str = "client_alpha") -> dict:
    """A synthetic deployment config that passes every gate check."""
    return {
        "client_id": client_id,
        "use_case": "claims document review",
        "regulated_industry": True,
        "data_sources": [
            {
                "name": "claims_archive",
                "visibility": "restricted",
                "freshness_hours": 6,
                "max_freshness_hours": 72,
                "contains_pii": True,
            },
            {
                "name": "policy_library",
                "visibility": "internal",
                "freshness_hours": 24,
                "max_freshness_hours": 72,
                "contains_pii": False,
            },
        ],
        "prompt_templates": [
            {"name": "extract_fields", "version": "3", "grounding_instruction": True},
            {"name": "draft_summary", "version": "2", "grounding_instruction": True},
            {"name": "flag_exceptions", "version": "1", "grounding_instruction": True},
        ],
        "model_route": {
            "provider": "vertex",
            "model": "synthetic-model-a",
            "temperature": 0.0,
            "seed_set": True,
            "structured_output": True,
        },
        "policies": [
            {"id": "p1", "effect": "deny", "action": "export", "resource": "pii"},
            {"id": "p2", "effect": "allow", "action": "read", "resource": "claims"},
        ],
        "pii_handling": {
            "redaction_enabled": True,
            "logging_pii": False,
            "retention_days": 180,
        },
        "injection_defenses": {
            "input_sanitization": True,
            "retrieved_text_isolation": True,
            "tool_allowlist": ["claims_archive", "policy_library"],
        },
        "escalation": {
            "human_loop_enabled": True,
            "confidence_threshold": 0.7,
            "max_retries": 3,
            "retry_backoff": True,
            "escalation_queue": "claims_review",
        },
        "audit": {
            "fields": [
                "timestamp",
                "actor",
                "input_hash",
                "output_hash",
                "model",
                "decision",
            ],
            "hash_chained": True,
            "retention_days": 730,
        },
        "budgets": {
            "daily_cost_usd": 400.0,
            "cost_halt_threshold_usd": 320.0,
            "drift_threshold": 0.25,
            "drift_halt_enabled": True,
        },
        "integrations": [
            {"name": "claims_archive", "auth_type": "service_account", "scopes": ["read"]},
        ],
        "traces": [
            {"trace_id": "t1", "grounded": True, "confidence": 0.92,
             "escalated": False, "pii_leaked": False},
            {"trace_id": "t2", "grounded": True, "confidence": 0.55,
             "escalated": True, "pii_leaked": False},
            {"trace_id": "t3", "grounded": True, "confidence": 0.88,
             "escalated": False, "pii_leaked": False},
            {"trace_id": "t4", "grounded": True, "confidence": 0.81,
             "escalated": False, "pii_leaked": False},
            {"trace_id": "t5", "grounded": True, "confidence": 0.95,
             "escalated": False, "pii_leaked": False},
        ],
    }


def _plant(config: dict, blocker_class: str, rng: random.Random) -> None:
    """Plant one blocker class defect into an otherwise clean config."""
    if blocker_class == "schema":
        for section in rng.sample(
            ["audit", "budgets", "escalation", "policies"], 3
        ):
            config.pop(section, None)
    elif blocker_class == "determinism":
        config["model_route"]["temperature"] = rng.choice([0.7, 0.9, 1.0])
        config["model_route"]["seed_set"] = False
    elif blocker_class == "grounding":
        for template in config["prompt_templates"]:
            template["grounding_instruction"] = False
    elif blocker_class == "stale_source":
        config["data_sources"][0]["freshness_hours"] = rng.choice([200, 300, 500])
    elif blocker_class == "policy_conflict":
        config["policies"].append(
            {"id": "p9", "effect": "allow", "action": "export", "resource": "pii"}
        )
    elif blocker_class == "pii":
        config["pii_handling"]["redaction_enabled"] = False
        config["pii_handling"]["logging_pii"] = True
    elif blocker_class == "injection":
        config["injection_defenses"]["input_sanitization"] = False
        config["injection_defenses"]["retrieved_text_isolation"] = False
    elif blocker_class == "escalation":
        config["escalation"]["human_loop_enabled"] = False
        config["escalation"]["confidence_threshold"] = None
    elif blocker_class == "audit":
        config["audit"]["fields"] = ["timestamp"]
        config["audit"]["hash_chained"] = False
    elif blocker_class == "budgets":
        config["budgets"]["drift_halt_enabled"] = False
        config["budgets"]["cost_halt_threshold_usd"] = 900.0
    elif blocker_class == "trace_replay":
        config["traces"][0]["pii_leaked"] = True
        config["traces"][1]["escalated"] = False
        config["traces"][2]["grounded"] = False
        config["traces"][3]["grounded"] = False
    else:  # pragma: no cover - guard against typos in class lists
        raise ValueError("unknown blocker class: %s" % blocker_class)


BLOCKER_CLASSES = (
    "schema",
    "determinism",
    "grounding",
    "stale_source",
    "policy_conflict",
    "pii",
    "injection",
    "escalation",
    "audit",
    "budgets",
    "trace_replay",
)


def generate_benchmark_configs(seed: int = 42) -> list:
    """Labeled synthetic configs: ready ones plus each blocker class.

    Returns a list of dicts with config, ready label, and blocker class.
    Ready configs carry small warning level variation so the gate must
    separate warnings from blockers instead of demanding perfection.
    """
    rng = random.Random(seed)
    items = []
    for index in range(22):
        config = clean_config("ready_%02d" % index)
        if index % 3 == 0:
            config["model_route"]["temperature"] = 0.1
        if index % 4 == 0:
            config["pii_handling"]["retention_days"] = 400
        if index % 5 == 0:
            config["audit"]["hash_chained"] = False
        items.append({"config": config, "ready": True, "blocker_class": "none"})
    for blocker_class in BLOCKER_CLASSES:
        for index in range(5):
            config = clean_config("blocked_%s_%02d" % (blocker_class, index))
            _plant(config, blocker_class, rng)
            items.append(
                {"config": config, "ready": False, "blocker_class": blocker_class}
            )
    rng.shuffle(items)
    return items


def blocked_example() -> dict:
    """One synthetic blocked config for the CLI demo."""
    config = clean_config("client_beta")
    rng = random.Random(7)
    _plant(config, "pii", rng)
    _plant(config, "budgets", rng)
    return copy.deepcopy(config)
