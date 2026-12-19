"""Public TLS certificate lookup models."""

from dataclasses import dataclass
from typing import Any

from ._models import decode


@dataclass(repr=False)
class CertificateIssuer:
    country: str
    organization: str
    common_name: str


@dataclass(repr=False)
class Certificate:
    subject_common_name: str
    issuer: CertificateIssuer
    dns_names: list[str]
    valid_from: str
    expires_at: str
    days_remaining: int
    serial_number: str
    fingerprint_sha256: str


@dataclass(repr=False)
class SslCertificateLookup:
    hostname: str
    port: int
    checked_at: str
    status: str
    issues: list[str]
    certificate: Certificate


def decode_ssl(value: dict[str, Any]) -> SslCertificateLookup:
    return decode(SslCertificateLookup, value)
