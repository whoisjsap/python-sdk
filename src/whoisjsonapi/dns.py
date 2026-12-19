"""DNS payloads retain sparse scalar records as typed mappings."""

from dataclasses import dataclass
from typing import Any, TypeAlias, TypedDict

from ._models import decode

DnsScalar: TypeAlias = str | int | float | bool | None


DnsRecord = TypedDict(
    "DnsRecord",
    {
        "name": DnsScalar,
        "type": DnsScalar,
        "class": DnsScalar,
        "ttl": DnsScalar,
        "value": DnsScalar,
        "priority": DnsScalar,
        "exchange": DnsScalar,
        "target": DnsScalar,
        "mname": DnsScalar,
        "rname": DnsScalar,
        "serial": DnsScalar,
        "refresh": DnsScalar,
        "retry": DnsScalar,
        "expire": DnsScalar,
        "minimum": DnsScalar,
        "flags": DnsScalar,
        "tag": DnsScalar,
    },
    total=False,
)


class DnsWarning(TypedDict, total=False):
    code: str
    message: str
    type: str


@dataclass(repr=False)
class DnsLookup:
    domain: str
    domain_ascii: str
    resolver_policy: str
    requested_types: list[str]
    fetched_at: str | None
    expires_at: str | None
    status: str
    records: dict[str, list[DnsRecord]]
    warnings: list[DnsWarning]


def decode_dns(value: dict[str, Any]) -> DnsLookup:
    return decode(DnsLookup, value)
