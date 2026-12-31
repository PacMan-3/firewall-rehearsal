# Firewall Rehearsal

A broad rule allows the whole team to use a web service. A narrower rule denies access from a lab subnet. The lab still gets in. Can you find the ordering mistake without touching a firewall?

This is an offline Python policy simulator. It checks expected outcomes, explains which rule won and identifies rules hidden behind a broader match. It never sends packets or changes system settings.

## Run the exercise

Use Python 3.11+ from the repository root. There are no third-party dependencies, installation steps beyond cloning, or administrator privileges required.

```sh
git clone https://github.com/PacMan-3/firewall-rehearsal.git
cd firewall-rehearsal
python -m rehearsal examples/before.json examples/cases.json
```

The first command that runs the simulator intentionally exits 1. The `quarantine` case fails because `team-web` accepts the connection before `hold-lab` can inspect it. Compare the corrected order against the first policy.

```sh
python -m rehearsal examples/after.json examples/cases.json --baseline examples/before.json --strict
```

```text
PASS staff: allow via team-web -> allow via team-web
PASS quarantine: allow via team-web -> deny via hold-lab
PASS other-port: deny via <default> -> deny via <default>
PASS dns-v6: allow via resolver -> allow via resolver
4 cases | 0 failed | 0 hidden rules
```

## Write a case

Both files contain JSON arrays. Use one or more cases, unique identifiers within each file and the exact keys below. The empty policy denies everything.

| Field | Policy rule | Test case |
| --- | --- | --- |
| Identifier | `id` | `name` |
| `from` and `to` | IPv4 or IPv6 CIDRs, with host bits cleared | Individual addresses |
| `protocol` | `tcp`, `udp` or `*` | `tcp` or `udp` |
| Destination port | `ports` as an integer, `"400-443"` or `"*"` | `port` as an integer from 1 to 65535 |
| Decision | `action` as `allow` or `deny` | `expect` as `allow` or `deny` |

Ranges are inclusive. Keep both endpoints in the same address family. For an individual host in a rule, use a /32 or /128 prefix. Identifiers accept 1–48 ASCII letters, digits, underscores or hyphens.

## How to read a result

- `rehearsal/model.py` converts input into immutable records using `json`, `dataclasses` and `ipaddress`. Duplicate keys and unexpected fields are errors.
- `rehearsal/engine.py` returns the first matching rule, falling back to deny. Its second pass compares rule pairs. Full containment with equal actions means redundancy. Opposite actions mean a conflict. This costs quadratic time in the number of rules, appropriate for small practice policies.
- `rehearsal/__main__.py` prints the result. Use `--json` for structured checks. The `changed` flag compares decisions, so rule renames alone do not count. Warnings go to stderr in text mode.
- `examples/` contains both policies and four cases. Run `python -m unittest discover -s tests -v` to exercise `tests/test_policy.py`.

Exit 0 means expectations hold. Exit 1 means an expectation failed or `--strict` found a hidden rule. Exit 2 indicates malformed input or an unreadable file. A baseline is optional and does not affect pass or fail.

## Scope and credit

This teaching format models ordered, stateless decisions. It omits vendor syntax, NAT, interface semantics, existing sessions and combined coverage by several earlier rules. Passing examples only establish the listed cases. A next step would be generating cases at subnet and port boundaries.

Inspired by the Firewall Rule Engine entry in [CarterPerez-dev’s project catalog](https://github.com/CarterPerez-dev/Cybersecurity-Projects/tree/main). The case language, policy comparison and lab examples were developed independently. [MIT license](LICENSE).
