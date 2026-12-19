"""One explicit history page, including comparison and coverage evidence."""

from dataclasses import dataclass, field
from typing import Any

from ._models import decode


@dataclass(repr=False)
class HistoryValue:
    state: str
    value: str | bool | list[str] | None = None
    reason: str | None = None
    fields_present: frozenset[str] = field(default_factory=frozenset)


@dataclass(repr=False)
class HistoryChange:
    path: str
    before: HistoryValue
    after: HistoryValue


@dataclass(repr=False)
class HistoryEvent:
    source: str
    previous_source: str
    observed_at: str
    previous_observed_at: str
    changes: list[HistoryChange]


@dataclass(repr=False)
class HistoryComparison:
    state: str
    message: str


@dataclass(repr=False)
class HistoryObservation:
    source: str
    observed_at: str
    last_checked_at: str
    values: dict[str, HistoryValue]
    comparison: HistoryComparison


@dataclass(repr=False)
class HistoryCoverage:
    scope: str
    observation_count: int
    unreadable_observation_count: int
    first_observed_at: str | None
    last_observed_at: str | None
    archive_checked_at: str | None
    empty_valid_until: str | None


@dataclass(repr=False)
class HistoryPagination:
    limit: int
    has_more: bool
    next_cursor: str | None


@dataclass(repr=False)
class HistoryPage:
    domain: str
    history_status: str
    page_status: str
    events: list[HistoryEvent]
    observation: HistoryObservation | None
    coverage: HistoryCoverage
    pagination: HistoryPagination


def _validate_value(value: HistoryValue) -> None:
    if value.state == "present" and "value" not in value.fields_present:
        raise ValueError("Missing history value")
    if value.state == "unavailable" and not isinstance(value.reason, str):
        raise ValueError("Missing unavailability reason")


def decode_history(value: dict[str, Any]) -> HistoryPage:
    result = decode(HistoryPage, value)
    if result.pagination.has_more and not result.pagination.next_cursor:
        raise ValueError("Missing continuation cursor")
    for event in result.events:
        for change in event.changes:
            _validate_value(change.before)
            _validate_value(change.after)
    if result.observation is not None:
        for tagged in result.observation.values.values():
            _validate_value(tagged)
    return result
