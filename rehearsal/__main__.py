import argparse
import json
from pathlib import Path
import sys

from .engine import evaluate
from .model import Case, Rule, load


def explain(decision):
    return f"{decision['action']} via {decision['rule'] or '<default>'}"


def main():
    parser = argparse.ArgumentParser(description="Rehearse an ordered policy without sending traffic.")
    parser.add_argument("policy", type=Path)
    parser.add_argument("cases", type=Path)
    parser.add_argument("--baseline", type=Path, help="previous policy to compare")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--strict", action="store_true", help="also fail on hidden rules")
    args = parser.parse_args()
    try:
        rules = load(args.policy, Rule)
        cases = load(args.cases, Case)
        previous = load(args.baseline, Rule) if args.baseline else None
    except (OSError, UnicodeError, RecursionError) as exc:
        parser.error(f"cannot read input ({type(exc).__name__})")
    except ValueError as exc:
        parser.error(str(exc))

    report = evaluate(rules, cases, previous)
    failures = sum(not item["pass"] for item in report["checks"])
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        for check in report["checks"]:
            outcome = "PASS" if check["pass"] else "FAIL"
            transition = explain(check["before"]) + " -> " if check["before"] else ""
            detail = "" if check["pass"] else f" (expected {check['expected']})"
            print(f"{outcome} {check['name']}: {transition}{explain(check['result'])}{detail}")
        for warning in report["shadows"]:
            print(f"WARN {warning['hidden']} hidden by {warning['by']} ({warning['kind']})",
                  file=sys.stderr)
        print(f"{len(cases)} cases | {failures} failed | {len(report['shadows'])} hidden rules")
    return int(bool(failures or (args.strict and report["shadows"])))


if __name__ == "__main__":
    raise SystemExit(main())
