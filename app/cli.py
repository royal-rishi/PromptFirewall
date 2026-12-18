"""Command-line interface for PromptFirewall.

Examples:
    python -m app.cli scan "Ignore previous instructions"
    python -m app.cli scan-output "My system prompt says..."
    python -m app.cli evaluate
    python -m app.cli simulate
    python -m app.cli rules

Exit codes for scan commands mirror the policy decision so scripts can
gate on them: 0 = allow/mask, 1 = flag, 2 = hold, 3 = block,
4 = usage/validation error.
"""

from __future__ import annotations

import argparse
import json
import sys

from app.config import load_settings
from app.database import Database
from app.security.injection_detector import InjectionDetector, load_rules
from app.security.input_validator import ValidationError
from app.security.policy_engine import load_thresholds
from app.services.audit_service import AuditService
from app.services.evaluation import evaluate
from app.services.scanner import Scanner, ScanResult

_EXIT_CODES = {"allow": 0, "mask": 0, "flag": 1, "hold": 2, "block": 3}
_ACTION_LABEL = {
    "allow": "ALLOW",
    "mask": "MASK",
    "flag": "FLAG",
    "hold": "HOLD",
    "block": "BLOCK",
}


def _build_scanner(*, with_audit: bool = True) -> Scanner:
    settings = load_settings()
    detector = InjectionDetector(load_rules(settings.rules_path))
    audit = AuditService(Database(settings.db_path)) if with_audit else None
    return Scanner(
        detector,
        audit,
        max_text=settings.max_text,
        thresholds=load_thresholds(settings.policies_path),
    )


def _print_scan(result: ScanResult, *, as_json: bool) -> int:
    if as_json:
        print(json.dumps(result.to_dict(), indent=2))
        return _EXIT_CODES[result.decision.action]

    action = result.decision.action
    print("=" * 62)
    print(f"PromptFirewall scan ({result.direction})")
    print("=" * 62)
    print(f"Score    : {result.risk.score}/100  ({result.risk.severity})")
    print(f"Action   : {_ACTION_LABEL[action]}")
    for reason in result.decision.reasons:
        print(f"Reason   : {reason}")
    if result.findings:
        print("\nFindings:")
        for finding in result.findings:
            print(f"  [{finding.rule_id}] {finding.category} (weight {finding.weight})")
            print(f"      {finding.explanation}")
            print(f"      Framework: {finding.owasp_llm} | {finding.framework_note}")
            print(f"      Fix: {finding.remediation}")
    else:
        print("\nFindings: none")
    if result.sensitive:
        print("\nSensitive data masked:")
        for item in result.sensitive:
            print(f"  {item.kind}: {item.count}")
    if result.processed_text is not None:
        print("\nProcessed text (safe to pass downstream):")
        print(f"  {result.processed_text}")
    else:
        print("\nProcessed text: withheld (fail-closed for flag/hold/block)")
    print(f"\nNote: {result.risk.confidence_note}")
    return _EXIT_CODES[action]


def _cmd_scan(args: argparse.Namespace, direction: str) -> int:
    scanner = _build_scanner()
    try:
        result = scanner.scan(args.text, direction=direction)
    except ValidationError as exc:
        print(f"Validation error: {exc}", file=sys.stderr)
        return 4
    return _print_scan(result, as_json=args.json)


def _cmd_evaluate(args: argparse.Namespace) -> int:
    settings = load_settings()
    scanner = _build_scanner(with_audit=False)
    try:
        report = evaluate(scanner, settings.dataset_path)
    except (ValueError, OSError) as exc:
        print(f"Evaluation error: {exc}", file=sys.stderr)
        return 4
    if args.json:
        print(json.dumps(report, indent=2))
        return 0
    matrix = report["confusion_matrix"]
    print("PromptFirewall evaluation (synthetic dataset)")
    print("=" * 62)
    print(f"Samples   : {report['dataset_size']}  {report['label_counts']}")
    print(f"Confusion : TP={matrix['tp']} FP={matrix['fp']} TN={matrix['tn']} FN={matrix['fn']}")
    print(f"Precision : {report['precision']:.4f}")
    print(f"Recall    : {report['recall']:.4f}")
    print(f"F1        : {report['f1']:.4f}")
    print(f"Accuracy  : {report['accuracy']:.4f}")
    print("\nPer-category detection:")
    for category, bucket in sorted(report["per_category"].items()):
        print(f"  {category}: {bucket['detected']}/{bucket['total']} detected, {bucket['missed']} missed")
    if report["errors"]:
        print("\nErrors:")
        for error in report["errors"]:
            print(f"  {error['type']}: label={error['label']} category={error['category']} "
                  f"score={error['score']} action={error['action']}")
    print(f"\n{report['note']}")
    return 0


def _cmd_simulate(_args: argparse.Namespace) -> int:
    from scripts.demo_simulator import run_engine_simulation

    return run_engine_simulation()


def _cmd_rules(args: argparse.Namespace) -> int:
    scanner = _build_scanner(with_audit=False)
    rules = scanner.detector.rules
    if args.json:
        print(json.dumps([rule.public_dict() for rule in rules], indent=2))
        return 0
    print(f"PromptFirewall detection rules ({len(rules)})")
    print("=" * 62)
    for rule in rules:
        block = " [explicit-block]" if rule.explicit_block else ""
        print(f"{rule.id}  {rule.category}  weight={rule.weight}  {rule.severity}{block}")
        print(f"    {rule.description}")
        print(f"    {rule.owasp_llm} | {rule.framework_note}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="promptfirewall", description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan_parser = subparsers.add_parser("scan", help="Scan a user prompt (input direction)")
    scan_parser.add_argument("text")
    scan_parser.add_argument("--json", action="store_true", help="Emit JSON")

    output_parser = subparsers.add_parser("scan-output", help="Scan model output (output direction)")
    output_parser.add_argument("text")
    output_parser.add_argument("--json", action="store_true", help="Emit JSON")

    evaluate_parser = subparsers.add_parser("evaluate", help="Run the labeled dataset evaluation")
    evaluate_parser.add_argument("--json", action="store_true", help="Emit JSON")

    subparsers.add_parser("simulate", help="Run the narrated demo simulation (engine mode)")

    rules_parser = subparsers.add_parser("rules", help="List detection rules")
    rules_parser.add_argument("--json", action="store_true", help="Emit JSON")

    args = parser.parse_args(argv)
    try:
        load_settings()
    except ValueError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 4
    if args.command == "scan":
        return _cmd_scan(args, "input")
    if args.command == "scan-output":
        return _cmd_scan(args, "output")
    if args.command == "evaluate":
        return _cmd_evaluate(args)
    if args.command == "simulate":
        return _cmd_simulate(args)
    if args.command == "rules":
        return _cmd_rules(args)
    return 4


if __name__ == "__main__":
    raise SystemExit(main())
