import json
from pathlib import Path

import pytest

from whoisjsonapi import ValidationError

CASES = json.loads((Path(__file__).parent / "fixtures/v1.json").read_text())["cases"]


@pytest.mark.parametrize(
    "case",
    [c for c in CASES if c["operation"] in ("dns", "domain_status")],
    ids=lambda c: c["id"],
)
def test_wire_cases(case, run_case_fixture):
    result = run_case_fixture(case)
    assert result.data.domain == "example.com"
    assert result.data.status == case["expected"]["data"]["status"]


@pytest.mark.parametrize("types", [[], ["A", "a"], ["BOGUS"], "A", b"A", [None]])
def test_bad_dns_types_is_local(endpoint_client, types):
    client, calls = endpoint_client({})
    with pytest.raises(ValidationError):
        client.dns("example.com", types=types)
    assert calls == []


def test_status_error_in_200(endpoint_client):
    client, calls = endpoint_client({"error": "domain whois data is invalid"})
    with pytest.raises(ValidationError) as caught:
        client.domain_status("example.com")
    assert caught.value.status_code == 200
    assert caught.value.code is None
    assert len(calls) == 1


@pytest.mark.parametrize(
    "operation,body",
    [
        ("domain_status", {"domain": "example.com", "status": False}),
        ("dns", {"domain": "example.com"}),
    ],
)
def test_malformed_success(endpoint_client, operation, body):
    from whoisjsonapi import ResponseError

    client, calls = endpoint_client(body)
    with pytest.raises(ResponseError):
        getattr(client, operation)("example.com")
    assert len(calls) == 1
