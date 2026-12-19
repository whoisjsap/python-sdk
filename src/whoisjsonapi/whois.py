"""WHOIS and activity status response models."""

from dataclasses import dataclass, field
from typing import Any, Literal

from ._models import decode, object_value


@dataclass(repr=False)
class Domain:
    domain: str
    id: str | None = None
    punycode: str | None = None
    name: str | None = None
    extension: str | None = None
    whois_server: str | None = None
    created_date: str | None = None
    updated_date: str | None = None
    expiration_date: str | None = None
    created_date_in_time: str | None = None
    updated_date_in_time: str | None = None
    expiration_date_in_time: str | None = None
    status: list[str] | None = None
    name_servers: list[str] | None = None
    dnssec: bool | None = None
    fields_present: frozenset[str] = field(default_factory=frozenset)


@dataclass(repr=False)
class Contact:
    id: str | None = None
    name: str | None = None
    organization: str | None = None
    street: str | None = None
    city: str | None = None
    province: str | None = None
    postal_code: str | None = None
    country: str | None = None
    phone: str | None = None
    phone_ext: str | None = None
    fax: str | None = None
    fax_ext: str | None = None
    email: str | None = None
    referral_url: str | None = None
    fields_present: frozenset[str] = field(default_factory=frozenset)


@dataclass(repr=False)
class WhoisRecord:
    domain: Domain
    registrar: Contact | None = None
    registrant: Contact | None = None
    administrative: Contact | None = None
    technical: Contact | None = None
    billing: Contact | None = None
    fields_present: frozenset[str] = field(default_factory=frozenset)


@dataclass(repr=False)
class BulkItemError:
    domain: str
    message: str
    code: str
    error: Literal[True] = True


@dataclass(repr=False)
class BulkWhois:
    domains: list[WhoisRecord | BulkItemError]


@dataclass(repr=False)
class DomainStatus:
    domain: str
    status: str


def decode_whois(value: dict[str, Any]) -> WhoisRecord:
    # Production v1 can serialize an empty contact object as an empty array.
    record = value.copy()
    for key in ("registrar", "registrant", "administrative", "technical", "billing"):
        if record.get(key) == []:
            record[key] = {}
    return decode(WhoisRecord, record)


def decode_bulk(value: dict[str, Any]) -> BulkWhois:
    items = value.get("domains")
    if not isinstance(items, list):
        raise ValueError("Expected domains list")  # noqa: TRY004 - invalid wire value
    result: list[WhoisRecord | BulkItemError] = []
    for item in items:
        obj = object_value(item)
        if obj.get("error") is True:
            if any(
                not isinstance(obj.get(k), str) for k in ("domain", "message", "code")
            ):
                raise ValueError("Invalid batch error")
            result.append(BulkItemError(obj["domain"], obj["message"], obj["code"]))
        else:
            result.append(decode_whois(obj))
    return BulkWhois(result)


def decode_status(value: dict[str, Any]) -> DomainStatus:
    return decode(DomainStatus, value)
