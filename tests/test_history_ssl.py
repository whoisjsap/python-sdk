import json
from pathlib import Path

import pytest

from whoisjsonapi import ApiError, ResponseError, ValidationError

CASES = json.loads((Path(__file__).parent / "fixtures/v1.json").read_text())["cases"]

HISTORY = json.loads(
    next(c for c in CASES if c["id"] == "history-scan")["response"]["body_text"]
)


@pytest.mark.parametrize(
    "case",
    [c for c in CASES if c["operation"] in ("whois_history", "ssl_certificate")],
    ids=lambda c: c["id"],
)
def test_wire_cases(case, run_case_fixture):
    result = run_case_fixture(case)
    if case["operation"] == "ssl_certificate":
        assert result.data.hostname == "mail.example.com"
        assert result.data.certificate.issuer.organization == "Synthetic CA"
        assert (
            result.data.certificate.days_remaining
            == case["expected"]["data"]["certificate"]["days_remaining"]
        )
    else:
        assert (
            result.data.pagination.has_more
            is case["expected"]["data"]["pagination"]["has_more"]
        )


@pytest.mark.parametrize(
    "kwargs",
    [
        {"limit": 0},
        {"limit": 101},
        {"limit": True},
        {"limit": 1.0},
        {"cursor": ""},
        {"cursor": "é" * 1025},
        {"cursor": 1},
        {"from_": "2026-01-01"},
        {"from_": "2026-02-30T00:00:00Z"},
        {"from_": "0999-12-31T00:00:00Z"},
        {"from_": "2026-01-01T00:00:00.1234Z"},
        {"from_": "2026-01-01T00:00:00+24:00"},
        {"from_": "2026-01-01T00:00:00Z", "to": "2026-01-01T01:00:00+01:00"},
        {"from_": "2026-01-02T00:00:00Z", "to": "2026-01-01T00:00:00Z"},
        {"from_": "1000-01-01T00:00:00+01:00"},
        {"to": "9999-12-31T23:59:59-01:00"},
    ],
)
def test_bad_history_query_is_local(endpoint_client, kwargs):
    client, calls = endpoint_client(HISTORY)
    with pytest.raises(ValidationError):
        client.whois_history("example.com", **kwargs)
    assert calls == []


@pytest.mark.parametrize("limit", [1, 100])
def test_history_boundaries(endpoint_client, limit):
    client, calls = endpoint_client(HISTORY)
    client.whois_history("example.com", limit=limit, cursor="é" * 1024)
    assert len(calls) == 1
    assert dict(calls[0].url.params) == {"limit": str(limit), "cursor": "é" * 1024}


def test_history_continuation_is_explicit(endpoint_client):
    client, calls = endpoint_client(HISTORY)
    filters = {
        "from_": "2026-01-01T00:00:00.123+01:00",
        "to": "2026-02-01T00:00:00Z",
        "limit": 1,
    }
    first = client.whois_history("example.com", **filters)
    assert first.data.events == []
    assert first.data.page_status == "scan_limited"
    assert len(calls) == 1
    client.whois_history(
        "example.com", cursor=first.data.pagination.next_cursor, **filters
    )
    assert len(calls) == 2
    assert dict(calls[1].url.params) == dict(
        dict(calls[0].url.params), cursor="opaque-next"
    )
    assert calls[0].url.params["from"] == filters["from_"]


def test_history_requires_cursor_when_more(endpoint_client):
    body = dict(
        HISTORY, pagination={"limit": 20, "has_more": True, "next_cursor": None}
    )
    client, calls = endpoint_client(body)
    with pytest.raises(ResponseError):
        client.whois_history("example.com")
    assert len(calls) == 1


def test_expired_history_cursor(endpoint_client):
    client, calls = endpoint_client(
        {"error": "synthetic", "code": "WHOIS_HISTORY_INVALID_CURSOR"}, 400
    )
    with pytest.raises(ValidationError) as caught:
        client.whois_history("example.com", cursor="old-cursor")
    assert caught.value.code == "WHOIS_HISTORY_INVALID_CURSOR"
    assert caught.value.status_code == 400
    assert len(calls) == 1


@pytest.mark.parametrize("host", ["127.0.0.1", "2001:db8::1", "[::1]"])
def test_ssl_ip_is_local(endpoint_client, host):
    client, calls = endpoint_client({})
    with pytest.raises(ValidationError):
        client.ssl_certificate(host)
    assert calls == []


def test_ssl_target_failure(endpoint_client):
    client, calls = endpoint_client(
        {"error": "synthetic", "code": "SSL_HOST_UNREACHABLE"}, 424
    )
    with pytest.raises(ApiError) as caught:
        client.ssl_certificate("mail.example.com")
    assert not isinstance(caught.value, ValidationError)
    assert caught.value.status_code == 424
    assert len(calls) == 1


@pytest.mark.parametrize(
    "operation,body",
    [
        (
            "whois_history",
            dict(
                HISTORY,
                pagination={"limit": True, "has_more": False, "next_cursor": None},
            ),
        ),
        ("ssl_certificate", {"hostname": "mail.example.com", "port": True}),
    ],
)
def test_malformed_success(endpoint_client, operation, body):
    client, calls = endpoint_client(body)
    with pytest.raises(ResponseError):
        getattr(client, operation)("example.com")
    assert len(calls) == 1
