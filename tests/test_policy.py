import json
from pathlib import Path
import subprocess
import sys
import unittest

from rehearsal.engine import decide, evaluate, shadows
from rehearsal.model import Case, Rule, load, rows, unique

EXAMPLES = Path("examples")
WEB = json.loads((EXAMPLES / "after.json").read_text())[1]
STAFF = json.loads((EXAMPLES / "cases.json").read_text())[0]


class PolicyTests(unittest.TestCase):
    def test_empty_policy_denies(self):
        self.assertEqual(decide([], Case.read(STAFF)), {"action": "deny", "rule": None})

    def test_first_match_changes_when_rules_move(self):
        old = load(EXAMPLES / "before.json", Rule)
        new = load(EXAMPLES / "after.json", Rule)
        cases = load(EXAMPLES / "cases.json", Case)
        report = evaluate(new, cases, old)
        self.assertEqual([r["name"] for r in report["checks"] if r["changed"]], ["quarantine"])
        self.assertTrue(all(r["pass"] for r in report["checks"]))
        self.assertFalse(report["shadows"])
        self.assertEqual(list(shadows(old)), [
            {"hidden": "hold-lab", "by": "team-web", "kind": "conflict"}
        ])

    def test_redundancy(self):
        broad = Rule.read(dict(WEB, ports="*", protocol="*"))
        narrow = Rule.read(dict(WEB, id="subset"))
        self.assertEqual(list(shadows([broad, narrow]))[0]["kind"], "redundant")
        self.assertFalse(list(shadows([narrow, broad])))

    def test_protocol_and_range(self):
        rule = Rule.read(dict(WEB, ports="400-443"))
        for number, expected in [(399, False), (400, True), (443, True), (444, False)]:
            self.assertEqual(rule.matches(Case.read(dict(STAFF, port=number))), expected)
        self.assertFalse(rule.matches(Case.read(dict(STAFF, protocol="udp"))))

    def test_destination_is_significant(self):
        self.assertFalse(Rule.read(WEB).matches(Case.read(dict(STAFF, to="198.51.100.9"))))

    def test_reject_bad_ports(self):
        for value in (True, 0, 65536, "7-6", "1:2", [1], None):
            with self.subTest(value=value), self.assertRaises(ValueError):
                Rule.read(dict(WEB, ports=value))

    def test_reject_mixed_families_and_host_bits(self):
        for value in ("2001:db8::/32", "192.0.2.3/24", "192.0.2.1", 0):
            with self.assertRaises(ValueError):
                Rule.read(dict(WEB, to=value))

    def test_no_duplicate_names_keys_or_unknown_fields(self):
        with self.assertRaises(ValueError):
            rows([WEB, WEB], Rule)
        with self.assertRaises(ValueError):
            json.loads('{"id":"first","id":"second"}', object_pairs_hook=unique)
        with self.assertRaises(ValueError):
            Case.read(dict(STAFF, typo=42))

    def test_empty_cases_rejected(self):
        with self.assertRaises(ValueError):
            rows([], Case)

    def test_cli_nonzero_on_regression(self):
        run = subprocess.run([sys.executable, "-m", "rehearsal", "examples/before.json",
                              "examples/cases.json", "--json"], capture_output=True, text=True)
        self.assertEqual(run.returncode, 1)
        self.assertFalse(json.loads(run.stdout)["checks"][1]["pass"])
