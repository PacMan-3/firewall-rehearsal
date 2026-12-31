"""Explain both the first match and the effect of changing policy order."""


def decide(rules, case):
    for rule in rules:
        if rule.matches(case):
            return {"action": rule.action, "rule": rule.name}
    return {"action": "deny", "rule": None}


def shadows(rules):
    for index, later in enumerate(rules):
        for earlier in rules[:index]:
            if earlier.covers(later):
                yield {"hidden": later.name, "by": earlier.name,
                       "kind": "redundant" if earlier.action == later.action else "conflict"}
                break


def evaluate(rules, cases, baseline=None):
    checks = []
    for case in cases:
        result = decide(rules, case)
        before = decide(baseline, case) if baseline is not None else None
        checks.append({
            "name": case.name, "expected": case.expected, "result": result,
            "pass": result["action"] == case.expected, "before": before,
            "changed": before is not None and before["action"] != result["action"],
        })
    return {"checks": checks, "shadows": list(shadows(rules))}
