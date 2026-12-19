"""Command line demo: score one config file or run the built in demo."""

from __future__ import annotations

import argparse
import json
import sys

from .fixtures import blocked_example, clean_config
from .gate import ReadinessGate


def _print_report(report) -> None:
    print("client: %s" % report.client_id)
    print("score: %.1f" % report.score)
    print("decision: %s" % report.decision.replace("_", " "))
    for finding in report.blockers:
        print("blocker [%s] %s" % (finding.category, finding.message))
    for finding in report.warnings:
        print("warning [%s] %s" % (finding.category, finding.message))
    if report.remediation_steps:
        print("remediation:")
        for step in report.remediation_steps:
            print("  * %s" % step)
    if report.trace_summary:
        print("traces: %s" % json.dumps(report.trace_summary, sort_keys=True))


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="lazarus_readiness",
        description="Score a client AI deployment config for go live readiness.",
    )
    parser.add_argument("config", nargs="?", help="Path to a config JSON file.")
    parser.add_argument(
        "--demo", action="store_true",
        help="Score one synthetic ready config and one synthetic blocked config.",
    )
    parser.add_argument(
        "--json", action="store_true", help="Print the report as JSON."
    )
    args = parser.parse_args(argv)
    gate = ReadinessGate()

    if args.demo:
        reports = [
            gate.evaluate(config)
            for config in (clean_config(), blocked_example())
        ]
        if args.json:
            # One JSON array, so the whole output parses as one document.
            print(
                json.dumps(
                    [report.to_dict() for report in reports],
                    indent=2,
                    allow_nan=False,
                )
            )
        else:
            for report in reports:
                _print_report(report)
                print()
        return 0

    if not args.config:
        parser.print_usage(sys.stderr)
        return 2
    try:
        with open(args.config, "r", encoding="utf-8") as handle:
            config = json.load(handle)
    except (OSError, ValueError) as error:
        print(
            "error: cannot read config %s: %s" % (args.config, error),
            file=sys.stderr,
        )
        return 2
    report = gate.evaluate(config)
    if args.json:
        print(json.dumps(report.to_dict(), indent=2, allow_nan=False))
    else:
        _print_report(report)
    return 0 if report.decision == "go" else 1


if __name__ == "__main__":
    raise SystemExit(main())
