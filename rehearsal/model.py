"""Small, explicit input language for a first-match firewall exercise."""

from dataclasses import dataclass
from ipaddress import IPv4Network, IPv6Network, IPv4Address, IPv6Address
from ipaddress import ip_address, ip_network
import json
import re

Network = IPv4Network | IPv6Network
Address = IPv4Address | IPv6Address


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def fields(item, expected):
    if not isinstance(item, dict) or item.keys() != set(expected.split()):
        raise ValueError(f"expected exactly these fields: {expected}")


def choice(value, options):
    if value not in options:
        raise ValueError(f"expected one of {', '.join(options)}")
    return value


def identifier(value):
    if not isinstance(value, str) or not re.fullmatch("[A-Za-z0-9_-]{1,48}", value):
        raise ValueError("use 1-48 letters, digits, underscores or hyphens for IDs")
    return value


def port(value):
    if type(value) is not int or not 1 <= value <= 65535:
        raise ValueError("ports must be integers in 1..65535")
    return value


def interval(value):
    if value == "*":
        return (1, 65535)
    if isinstance(value, str) and re.fullmatch("[0-9]{1,5}-[0-9]{1,5}", value):
        low, high = (port(int(part)) for part in value.split("-"))
        if low > high:
            raise ValueError("reversed port interval")
        return low, high
    return port(value), port(value)


def endpoint(value, network=False):
    if not isinstance(value, str) or "%" in value or (network and "/" not in value):
        raise ValueError("expected a plain address or network in CIDR notation")
    try:
        return ip_network(value) if network else ip_address(value)
    except ValueError:
        raise ValueError("invalid address, CIDR or nonzero host bits") from None


@dataclass(frozen=True)
class Case:
    name: str
    source: Address
    destination: Address
    protocol: str
    port: int
    expected: str

    @classmethod
    def read(cls, item):
        fields(item, "name from to protocol port expect")
        src, dst = endpoint(item["from"]), endpoint(item["to"])
        if src.version != dst.version:
            raise ValueError("mixed address families in case")
        return cls(identifier(item["name"]), src, dst,
                   choice(item["protocol"], ("tcp", "udp")), port(item["port"]),
                   choice(item["expect"], ("allow", "deny")))


@dataclass(frozen=True)
class Rule:
    name: str
    source: Network
    destination: Network
    protocol: str
    ports: tuple[int, int]
    action: str

    @classmethod
    def read(cls, item):
        fields(item, "id from to protocol ports action")
        src, dst = endpoint(item["from"], True), endpoint(item["to"], True)
        if src.version != dst.version:
            raise ValueError("mixed address families in rule")
        return cls(identifier(item["id"]), src, dst,
                   choice(item["protocol"], ("tcp", "udp", "*")),
                   interval(item["ports"]), choice(item["action"], ("allow", "deny")))

    def matches(self, case):
        return (case.source in self.source and case.destination in self.destination
                and self.protocol in ("*", case.protocol)
                and self.ports[0] <= case.port <= self.ports[1])

    def covers(self, other):
        return (self.source.version == other.source.version
                and other.source.subnet_of(self.source)
                and other.destination.subnet_of(self.destination)
                and self.protocol in ("*", other.protocol)
                and self.ports[0] <= other.ports[0] <= other.ports[1] <= self.ports[1])


def rows(data, kind):
    if not isinstance(data, list) or (kind is Case and not data):
        raise ValueError("expected an array of rules or a non-empty array of cases")
    seen = set()
    result = []
    for number, item in enumerate(data, 1):
        try:
            entry = kind.read(item)
            if entry.name in seen:
                raise ValueError("duplicate name")
            seen.add(entry.name)
            result.append(entry)
        except ValueError as exc:
            raise ValueError(f"{kind.__name__} {number}: {exc}") from None
    return result


def load(path, kind):
    return rows(json.loads(path.read_text(encoding="utf-8-sig"), object_pairs_hook=unique), kind)
