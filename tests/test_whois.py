import json
from pathlib import Path

import pytest

from whoisjsonapi import (
    ApiError,
    Contact,
    PermissionError,
    ResponseError,
    ValidationError,
)

CASES = json.loads((Path(__file__).parent / "fixtures/v1.json").read_text())["cases"]


@pytest.mark.parametrize(
    "case",
    [c for c in CASES if c["operation"] in ("whois", "bulk_whois")],
    ids=lambda c: c["id"],
)
def test_wire_cases(case, run_case_fixture):
    result = run_case_fixture(case)
    if case["operation"] == "whois":
        assert result.data.domain.domain == "example.com"
        assert result.data.domain.dnssec is False
        assert result.data.domain.created_date == "unusual registry date"
        assert result.data.registrar is None
        assert ("registrar" in result.data.fields_present) == (
            case["id"] == "whois-null"
        )


@pytest.mark.parametrize("code", ["DOMAIN_NOT_FOUND", "WHOIS_STORAGE_UNAVAILABLE"])
def test_service_failure_not_input_error(endpoint_client, code):
    client, calls = endpoint_client({"error": "synthetic", "code": code}, 400)
    with pytest.raises(ApiError) as caught:
        client.whois("example.com")
    assert not isinstance(caught.value, ValidationError)
    assert caught.value.code == code
    assert len(calls) == 1


@pytest.mark.parametrize(
    "domains",
    [
        [],
        ["example.com"] * 21,
        ["a.example,b.example"],
        "example.com",
        b"example.com",
        [None],
    ],
)
def test_bad_bulk_is_local(endpoint_client, domains):
    client, calls = endpoint_client({})
    with pytest.raises(ValidationError):
        client.bulk_whois(domains)
    assert calls == []


@pytest.mark.parametrize("count", [1, 20])
def test_bulk_boundaries(endpoint_client, count):
    client, calls = endpoint_client(
        {"domains": [{"domain": {"domain": "example.com"}}] * count}
    )
    assert len(client.bulk_whois(["example.com"] * count).data.domains) == count
    assert calls[0].url.params.get_list("d") == [",".join(["example.com"] * count)]


def test_bulk_whole_permission_error(endpoint_client):
    client, calls = endpoint_client({"error": "denied"}, 403)
    with pytest.raises(PermissionError):
        client.bulk_whois(["example.com"])
    assert len(calls) == 1


def test_bulk_wrong_length(endpoint_client):
    client, calls = endpoint_client({"domains": []})
    with pytest.raises(ResponseError):
        client.bulk_whois(["example.com"])
    assert len(calls) == 1


@pytest.mark.parametrize(
    "body",
    [
        {"domain": {"domain": 7}},
        {"domain": {"domain": "example.com", "dnssec": 0}},
        {"domain": {"domain": "example.com"}, "registrar": ["invalid"]},
    ],
)
def test_malformed_whois_success(endpoint_client, body):
    client, calls = endpoint_client(body)
    with pytest.raises(ResponseError):
        client.whois("example.com")
    assert len(calls) == 1


@pytest.mark.parametrize(
    "field", ["registrar", "registrant", "administrative", "technical", "billing"]
)
@pytest.mark.parametrize("bulk", [False, True])
def test_empty_contact_arrays_in_production_v1(endpoint_client, field, bulk):
    record = {"domain": {"domain": "example.com"}, field: []}
    body = {"domains": [record]} if bulk else record
    client, calls = endpoint_client(body)
    if bulk:
        result = client.bulk_whois(["example.com"])
        data = result.data.domains[0]
    else:
        result = client.whois("example.com")
        data = result.data
    assert len(calls) == 1
    assert field in data.fields_present
    contact = getattr(data, field)
    assert isinstance(contact, Contact)
    assert contact.fields_present == frozenset()
    assert contact.email is None
    assert json.loads(result.raw) == body
