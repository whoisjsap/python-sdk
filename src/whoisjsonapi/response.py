"""A typed result and metadata belonging to one HTTP call."""

from dataclasses import dataclass, field
from typing import Generic, TypeVar

T = TypeVar("T")


@dataclass(frozen=True)
class ResponseMeta:
    status_code: int
    rate_limit_limit: int | None = None
    rate_limit_remaining: int | None = None
    rate_limit_reset: int | None = None
    retry_after: str | None = None


@dataclass(frozen=True)
class Response(Generic[T]):
    data: T = field(repr=False)
    meta: ResponseMeta
    raw: bytes = field(repr=False)
