"""One-attempt HTTP transport for the fixed public API origin."""

import json
import math
import re
from collections.abc import Callable
from typing import Any, TypeVar

import httpx

from ._models import object_value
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
from .response import Response, ResponseMeta

T = TypeVar("T")
_INVALID_CODES = frozenset(
    {
        "DOMAIN_INVALID_INFO",
        "DNS_INVALID_DOMAIN",
        "DNS_INVALID_TYPES",
        "SSL_HOST_INVALID",
        "WHOIS_HISTORY_INVALID_DOMAIN",
        "WHOIS_HISTORY_INVALID_QUERY",
        "WHOIS_HISTORY_INVALID_CURSOR",
    }
)


def _integer(value: str | None) -> int | None:
    if value is None or re.fullmatch(r"[+-]?[0-9]+", value) is None:
        return None
    try:
        return int(value)
    except ValueError:
        return None


def _meta(response: httpx.Response, path: str) -> ResponseMeta:
    remaining = response.headers.get("X-Rate-Limit-Remaining")
    if remaining is None and path.startswith("dns/"):
        remaining = response.headers.get("X-Requests-Remaining")
    return ResponseMeta(
        response.status_code,
        _integer(response.headers.get("X-Rate-Limit-Limit")),
        _integer(remaining),
        _integer(response.headers.get("X-Rate-Limit-Reset")),
        response.headers.get("Retry-After"),
    )


def _reject_constant(value: str) -> None:
    raise ValueError("Nonfinite JSON constant")


def _json(raw: bytes) -> Any:
    return json.loads(raw, parse_constant=_reject_constant)


class Transport:
    def __init__(
        self, token: str, timeout: float, transport: httpx.BaseTransport | None = None
    ) -> None:
        if (
            not isinstance(token, str)
            or not token
            or any(ord(char) < 33 or ord(char) > 126 for char in token)
        ):
            raise ValidationError(
                "Token must be nonempty printable ASCII without whitespace."
            )
        if (
            isinstance(timeout, bool)
            or not isinstance(timeout, (float, int))
            or not math.isfinite(timeout)
            or timeout <= 0
        ):
            raise ValidationError(
                "Timeout must be a finite positive number of seconds."
            )
        self._token = token
        self._closed = False
        self._client = httpx.Client(
            base_url="https://whoisjsonapi.com/v1/",
            timeout=timeout,
            headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
            verify=True,
            trust_env=False,
            follow_redirects=False,
            transport=transport,
        )

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            self._client.close()

    def _api_error(self, meta: ResponseMeta, raw: bytes | None) -> WhoisJsonApiError:
        code: str | int | None = None
        message = "API request failed."
        if raw is not None:
            try:
                body = _json(raw)
                if isinstance(body, dict):
                    candidate_message = body.get("message")
                    if isinstance(candidate_message, str):
                        message = candidate_message.replace(self._token, "[redacted]")
                    candidate = body.get("code")
                    if isinstance(candidate, (str, int)) and not isinstance(
                        candidate, bool
                    ):
                        code = candidate
            except (ValueError, UnicodeError, RecursionError):
                pass
        error_type: type[WhoisJsonApiError]
        if meta.status_code == 401:
            error_type = AuthenticationError
        elif meta.status_code == 403:
            error_type = PermissionError
        elif meta.status_code == 429:
            error_type = RateLimitError
        elif meta.status_code == 400 and code in _INVALID_CODES:
            error_type = ValidationError
        else:
            error_type = ApiError
        return error_type(message, code=code, meta=meta, raw=raw)

    def request(
        self, path: str, params: dict[str, str], decode: Callable[[dict[str, Any]], T]
    ) -> Response[T]:
        if self._closed:
            raise RuntimeError("Client is closed.")
        meta: ResponseMeta | None = None
        raw: bytes | None = None
        try:
            # Streaming captures status/headers even when reading the body fails.
            with self._client.stream("GET", path, params=params) as response:
                meta = _meta(response, path)
                raw = response.read()
        except httpx.TimeoutException:
            raise TimeoutError("Request timed out.", meta=meta) from None
        except httpx.DecodingError:
            if meta is not None and not 200 <= meta.status_code < 300:
                raise self._api_error(meta, None) from None
            raise ResponseError(
                "Response body could not be decoded.", meta=meta
            ) from None
        except httpx.RequestError:
            raise NetworkError("Response delivery failed.", meta=meta) from None
        if not 200 <= meta.status_code < 300:
            raise self._api_error(meta, raw)
        try:
            body = object_value(_json(raw))
        except (ValueError, UnicodeError, RecursionError):
            raise ResponseError(
                "Response contains invalid JSON.", meta=meta, raw=raw
            ) from None
        if (
            path.startswith("status/")
            and body.get("error") == "domain whois data is invalid"
        ):
            raise ValidationError("Domain WHOIS data is invalid.", meta=meta, raw=raw)
        try:
            data = decode(body)
        except ValueError:
            raise ResponseError(
                "Response has an invalid shape.", meta=meta, raw=raw
            ) from None
        return Response(data=data, meta=meta, raw=raw)
