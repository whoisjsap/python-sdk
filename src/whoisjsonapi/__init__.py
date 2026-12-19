"""Typed synchronous client for WhoisJSONAPI v1."""

from .client import (
    Client,
)
from .dns import (
    DnsLookup,
    DnsRecord,
    DnsScalar,
    DnsWarning,
)
from .errors import (
    ApiError,
    AuthenticationError,
    NetworkError,
    PermissionError,
    RateLimitError,
    ResponseError,
    TimeoutError,
    ValidationError,
    WhoisJsonApiError,
)
from .history import (
    HistoryChange,
    HistoryComparison,
    HistoryCoverage,
    HistoryEvent,
    HistoryObservation,
    HistoryPage,
    HistoryPagination,
    HistoryValue,
)
from .response import (
    Response,
    ResponseMeta,
)
from .ssl import (
    Certificate,
    CertificateIssuer,
    SslCertificateLookup,
)
from .whois import (
    BulkItemError,
    BulkWhois,
    Contact,
    Domain,
    DomainStatus,
    WhoisRecord,
)

__all__ = [
    "ApiError",
    "AuthenticationError",
    "BulkItemError",
    "BulkWhois",
    "Certificate",
    "CertificateIssuer",
    "Client",
    "Contact",
    "DnsLookup",
    "DnsRecord",
    "DnsScalar",
    "DnsWarning",
    "Domain",
    "DomainStatus",
    "HistoryChange",
    "HistoryComparison",
    "HistoryCoverage",
    "HistoryEvent",
    "HistoryObservation",
    "HistoryPage",
    "HistoryPagination",
    "HistoryValue",
    "NetworkError",
    "PermissionError",
    "RateLimitError",
    "Response",
    "ResponseError",
    "ResponseMeta",
    "SslCertificateLookup",
    "TimeoutError",
    "ValidationError",
    "WhoisJsonApiError",
    "WhoisRecord",
]
