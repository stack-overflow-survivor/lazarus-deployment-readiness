# Lazarus Deployment Readiness Gate

Scores a client AI deployment config for audit, grounding, policy, and go live readiness before a forward deployed team ships it.

## Visual Demo

![Animated workflow from client deployment config to go or no go decision](docs/demo.gif)

## Problem And Use Case

Client AI deployments in regulated industries fail late for boring reasons. A prompt template loses its grounding instruction, a source goes stale, redaction stays off, or the cost halt sits above the daily budget.

This adjacent proof of concept checks one deployment config before go live. It runs weighted checks, replays sample traces, and returns a readiness score with blockers, warnings, a go or no go decision, and remediation steps in priority order.

On 77 synthetic labeled configs the gate caught every planted blocker class. Blocker recall was 1.0000 with a false ready rate of 0.0000, against 0.0909 recall and a 0.9091 false ready rate for a simple checklist count baseline, at 0.0322 ms per config.

All configs and traces in this repo are synthetic. Nothing here claims any gap in a real product.

## System Architecture

The gate reads one JSON config, runs eleven check groups in sequence, then replays the sample traces carried in the config. Each finding carries a weight, so the score reflects severity instead of a raw count of problems.

```
[Client Config JSON] ==> [Schema And Determinism Checks] ==> [Grounding And Source Checks]
        |                                                              |
        v                                                              v
[Trace Replay] ==> [Policy PII And Injection Checks] ==> [Audit And Budget Checks]
        |                                                              |
        v                                                              v
[Score And Decision] ==> [Blockers And Warnings] ==> [Remediation Steps]
```

Any single blocker forces a no go decision. Warnings lower the score but still allow go when the score stays at or above 80.

## Core Capabilities

* **Schema validity**: every required section must exist and carry content before any other check matters.
* **Deterministic output settings**: temperature, sampling seed, and structured output are checked against auditable output needs.
* **Grounding coverage**: prompt templates must carry a grounding instruction, and unversioned templates draw a warning.
* **Source freshness and visibility**: stale sources block go live, and a public source holding PII blocks it outright.
* **Policy conflicts**: allow and deny rules on the same action and resource block, and regulated deployments must deny PII export.
* **PII handling**: redaction must be on when sources hold PII, and raw PII in logs blocks go live.
* **Injection defenses**: input sanitization and retrieved text isolation are required, with a tool allowlist when integrations exist.
* **Retry and human loop rules**: regulated deployments need human loop escalation, a valid confidence threshold, and bounded retries with backoff.
* **Audit log fields**: timestamp, actor, input hash, output hash, model, and decision must all be logged.
* **Drift and cost halt thresholds**: the drift halt must be on, and the cost halt must sit below the daily budget.
* **Trace replay**: sample traces are checked for grounding rate, PII leaks, and missed escalations below the confidence threshold.

## Failure Modes And Guardrails

* **Ticked box, bad value**: a checklist sees sections present and calls the deployment ready, so the gate reads the values inside each section.
* **Silent grounding loss**: a template edit can drop the grounding instruction, so coverage is measured across every template.
* **Stale evidence**: answers grounded in old sources look cited and still mislead, so freshness limits block beyond twice the limit.
* **Halt above budget**: a cost halt set above the daily budget never fires in time, so the gate compares the two numbers directly.
* **Escalation on paper**: a human loop with no queue or no valid threshold cannot receive handoffs, so both are checked.
* **Clean config, dirty traces**: config checks can pass while replayed traces leak PII, so trace replay can block on its own.

## Tech Stack

| Layer | Choice |
| --- | --- |
| Language | Python 3.9 or newer, standard library only |
| Input | JSON deployment config with sample traces |
| Tests | unittest, 36 tests |
| Evaluation | Seeded synthetic benchmark with a checklist count baseline |
| Visual | Animated SVG workflow with SMIL motion |

## Quickstart

### Prerequisites

Python 3.9 or newer. There are no third party dependencies to install.

### Local setup

```bash
PYTHONPATH=src python3 -m lazarus_readiness --demo
PYTHONPATH=src python3 -m lazarus_readiness examples/ready_client.json
PYTHONPATH=src python3 -m lazarus_readiness examples/blocked_client.json
PYTHONPATH=src python3 -m unittest discover -s tests
python3 evals/run_benchmark.py
```

The demo scores one synthetic ready config and one synthetic blocked config. The blocked example exits with status 1 and prints remediation steps.

## Benchmarks And Evaluation

The benchmark generates 77 synthetic labeled configs with seed 42. That set holds 22 ready configs with warning level variation and 55 blocked configs across eleven planted blocker classes, five per class.

The baseline is a simple checklist count. It calls a deployment ready when at least 80 percent of required sections exist, and it never reads the values inside them.

| Method | Blocker recall | False ready rate | Precision |
| --- | --- | --- | --- |
| Weighted gate | 1.0000 | 0.0000 | 1.0000 |
| Checklist count baseline | 0.0909 | 0.9091 | 1.0000 |

Mean latency was 0.0322 ms per config on this machine. The baseline caught only the schema class, where whole sections were missing, and missed every value level blocker.

Full per class counts live in `evals/report.json`, written by `evals/run_benchmark.py`.

## Project Structure

```
src/lazarus_readiness/gate.py       weighted checks, scoring, trace replay
src/lazarus_readiness/fixtures.py   synthetic configs and benchmark generator
src/lazarus_readiness/cli.py        command line demo
tests/test_gate.py                  gate unittest suite
tests/test_cli.py                   command line unittest suite
evals/run_benchmark.py              seeded benchmark against the baseline
evals/report.json                   measured benchmark output
examples/ready_client.json          synthetic config that passes
examples/blocked_client.json        synthetic config that blocks
docs/workflow.svg                   animated workflow visual
```

## Limits And Next Steps

The checks are rules over a config shape invented for this proof of concept. Real deployments would map these checks onto the actual config schema, source registry, and trace format of the platform in use.

Next steps would add per industry policy packs, freshness checks against live source timestamps, and score history across config revisions so a team can watch readiness move before go live.
