import dataclasses
import json
from pathlib import Path

import httpx
import pytest

from whoisjsonapi import Client

CASES = json.loads((Path(__file__).parent / "fixtures/v1.json").read_text())["cases"]


def assert_typed(actual, expected):
    """Compare every supplied wire field and its scalar type, including omissions."""
    if isinstance(expected, dict):
        if dataclasses.is_dataclass(actual):
            present = getattr(actual, "fields_present", None)
            if present is not None:
                assert set(expected).intersection(
                    f.name for f in dataclasses.fields(actual)
                ) == set(present).intersection(
                    f.name for f in dataclasses.fields(actual)
                )
            for key, value in expected.items():
                if hasattr(actual, key):
                    assert_typed(getattr(actual, key), value)
        else:
            assert isinstance(actual, dict)
            assert set(actual) == set(expected)
            for key, value in expected.items():
                assert_typed(actual[key], value)
    elif isinstance(expected, list):
        assert isinstance(actual, list)
        assert len(actual) == len(expected)
        for a, e in zip(actual, expected):
            assert_typed(a, e)
    else:
        assert type(actual) is type(expected)
        assert actual == expected


@pytest.fixture
def endpoint_client():
    clients = []

    def make(body, status=200, headers=None):
        calls = []

        def handle(request):
            calls.append(request)
            return httpx.Response(status, json=body, headers=headers)

        client = Client("synthetic-token", transport=httpx.MockTransport(handle))
        clients.append(client)
        return client, calls

    yield make
    for client in clients:
        client.close()


def run_case(case):
    calls = []
    raw = case["response"]["body_text"].encode()

    def handle(request):
        calls.append(request)
        assert request.method == case["request"]["method"]
        assert request.url.path == case["request"]["path"]
        assert dict(request.url.params) == case["request"]["query"]
        assert request.headers["Authorization"] == "Bearer synthetic-token"
        return httpx.Response(
            case["response"]["status"], headers=case["response"]["headers"], content=raw
        )

    with Client("synthetic-token", transport=httpx.MockTransport(handle)) as client:
        result = getattr(client, case["operation"])(
            case["input"]["argument"], **case["input"]["kwargs"]
        )
    assert len(calls) == case["expected"]["attempts"]
    assert result.raw == raw
    assert result.meta.status_code == case["response"]["status"]
    assert result.meta.rate_limit_remaining == 0
    assert dataclasses.is_dataclass(result.data)
    assert_typed(result.data, case["expected"]["data"])
    return result


@pytest.fixture
def run_case_fixture():
    return run_case
