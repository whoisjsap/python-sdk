"""Synchronous WhoisJSONAPI v1 client."""

import re
from collections.abc import Sequence
from datetime import UTC, datetime
from ipaddress import ip_address
from types import TracebackType
from typing import Any, Self
from unicodedata import category
from urllib.parse import quote

import httpx

from ._transport import Transport
from .dns import DnsLookup, decode_dns
from .errors import ValidationError
from .history import HistoryPage, decode_history
from .response import Response
from .ssl import SslCertificateLookup, decode_ssl
from .whois import (
    BulkWhois,
    DomainStatus,
    WhoisRecord,
    decode_bulk,
    decode_status,
    decode_whois,
)

_DNS_TYPES = {"A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA", "CAA"}
_TIMESTAMP = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]{1,3})?(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])"
)


def _name(value: str) -> str:
    if not isinstance(value, str) or value in ("", ".", ".."):
        raise ValidationError("Expected a nonempty domain or hostname.")
    for char in value:
        kind = category(char)
        if char not in ".-" and kind[0] not in "LN" and kind not in ("Mn", "Pc"):
            raise ValidationError(
                "Pass a domain or hostname without a URL, port or path."
            )
    return value


def _sequence(values: Sequence[str], field: str) -> list[str]:
    if (
        isinstance(values, (str, bytes))
        or not isinstance(values, Sequence)
        or not values
    ):
        raise ValidationError(f"{field} must be a nonempty sequence of strings.")
    items = list(values)
    if not all(isinstance(item, str) for item in items):
        raise ValidationError(f"Each entry in {field} must be a string.")
    return items


def _instant(value: str) -> datetime:
    if isinstance(value, str) and _TIMESTAMP.fullmatch(value):
        try:
            parsed = datetime.fromisoformat(value)
            instant = parsed.astimezone(UTC)
            if parsed.year >= 1000 and instant.year >= 1000:
                return instant
        except (ValueError, OverflowError):
            pass
    raise ValidationError(
        "Use an RFC 3339 timestamp with a timezone and at most milliseconds."
    )


def _history_params(
    from_: str | None, to: str | None, limit: int | None, cursor: str | None
) -> dict[str, str]:
    params: dict[str, str] = {}
    if limit is not None:
        if (
            isinstance(limit, bool)
            or not isinstance(limit, int)
            or not 1 <= limit <= 100
        ):
            raise ValidationError("History limit must be an integer from 1 to 100.")
        params["limit"] = str(limit)
    if cursor is not None:
        if not isinstance(cursor, str) or not cursor:
            raise ValidationError("Expected a nonempty history cursor.")
        try:
            size = len(cursor.encode("utf-8"))
        except UnicodeEncodeError:
            raise ValidationError("Invalid history cursor encoding.") from None
        if size > 2048:
            raise ValidationError("History cursor exceeds 2048 bytes.")
        params["cursor"] = cursor
    start = _instant(from_) if from_ is not None else None
    if from_ is not None:
        params["from"] = from_
    if to is not None:
        end = _instant(to)
        if start is not None and start >= end:
            raise ValidationError("History start must precede the end.")
        params["to"] = to
    return params


class Client:
    """Reusable client for one API token. Close it directly or use a with block."""

    def __init__(
        self,
        token: str,
        *,
        timeout: float = 30.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._transport = Transport(token, timeout, transport)

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.close()

    def close(self) -> None:
        """Close the connection pool, including any supplied transport."""
        self._transport.close()

    def whois(self, domain: str) -> Response[WhoisRecord]:
        """Look up a single domain's registration record."""
        if _name(domain) == "domains":
            raise ValidationError("The domains path is reserved for bulk lookups.")
        return self._transport.request(quote(domain, safe=""), {}, decode_whois)

    def bulk_whois(self, domains: Sequence[str]) -> Response[BulkWhois]:
        """Return one ordered result or item error per input, including duplicates."""
        names = _sequence(domains, "domains")
        if len(names) > 20:
            raise ValidationError("A bulk lookup accepts at most 20 domains.")
        params = {"d": ",".join(_name(name) for name in names)}

        def decode(body: dict[str, Any]) -> BulkWhois:
            batch = decode_bulk(body)
            if len(batch.domains) != len(names):
                raise ValueError("Unexpected bulk result count.")
            return batch

        return self._transport.request("domains", params, decode)

    def dns(
        self, domain: str, *, types: Sequence[str] | None = None
    ) -> Response[DnsLookup]:
        """Query DNS records. Omit types to request all supported record types."""
        params = {}
        if types is not None:
            kinds = [kind.upper() for kind in _sequence(types, "types")]
            if len(set(kinds)) != len(kinds) or not set(kinds) <= _DNS_TYPES:
                raise ValidationError("Unsupported or duplicate DNS record type.")
            params["types"] = ",".join(kinds)
        return self._transport.request(
            "dns/" + quote(_name(domain), safe=""), params, decode_dns
        )

    def domain_status(self, domain: str) -> Response[DomainStatus]:
        """Return activity evidence. Inactivity does not establish registrability."""
        path = "status/" + quote(_name(domain), safe="")
        return self._transport.request(path, {}, decode_status)

    def whois_history(
        self,
        domain: str,
        *,
        from_: str | None = None,
        to: str | None = None,
        limit: int | None = None,
        cursor: str | None = None,
    ) -> Response[HistoryPage]:
        """Fetch one history page. Pass the same filters when continuing with a cursor."""
        params = _history_params(from_, to, limit, cursor)
        path = quote(_name(domain), safe="") + "/history"
        return self._transport.request(path, params, decode_history)

    def ssl_certificate(self, hostname: str) -> Response[SslCertificateLookup]:
        """Inspect the certificate served by this exact hostname on port 443."""
        host = _name(hostname)
        try:
            ip_address(host)
        except ValueError:
            pass
        else:
            raise ValidationError("SSL lookup requires a hostname.")
        return self._transport.request("ssl/" + quote(host, safe=""), {}, decode_ssl)
