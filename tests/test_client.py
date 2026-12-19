from concurrent.futures import ThreadPoolExecutor

import httpx
import pytest

from whoisjsonapi import Client
from whoisjsonapi._transport import Transport
from whoisjsonapi.errors import (
    ApiError,
    AuthenticationError,
    NetworkError,
    PermissionError,
    RateLimitError,
    ResponseError,
    TimeoutError,
    ValidationError,
)

TOKEN = "synthetic-secret-token"


def test_request_raw_metadata_and_lifecycle():
    calls = []
    raw = ' {"name": "é", "extra": 7}\n'.encode()

    class Mock(httpx.MockTransport):
        closes = 0

        def close(self):
            self.closes += 1

    def handler(request):
        calls.append(request)
        assert (
            str(request.url)
            == "https://whoisjsonapi.com/v1/%C3%A9.example?types=MX%2CA"
        )
        assert request.headers["Authorization"] == f"Bearer {TOKEN}"
        assert request.headers["Accept"] == "application/json"
        assert request.extensions["timeout"] == dict.fromkeys(
            ["connect", "read", "write", "pool"], 2.5
        )
        return httpx.Response(
            200,
            content=raw,
            headers={
                "x-RaTe-LiMiT-Remaining": "0",
                "X-Rate-Limit-Limit": "100",
                "X-Rate-Limit-Reset": "oops",
                "Retry-After": "later",
            },
        )

    mock = Mock(handler)
    transport = Transport(TOKEN, 2.5, mock)
    result = transport.request("%C3%A9.example", {"types": "MX,A"}, lambda body: body)
    assert result.data == {"name": "é", "extra": 7}
    assert result.raw == raw
    assert result.meta.status_code == 200
    assert result.meta.rate_limit_remaining == 0
    assert result.meta.rate_limit_limit == 100
    assert result.meta.rate_limit_reset is None
    assert result.meta.retry_after == "later"
    assert "extra" not in repr(result)
    transport.close()
    transport.close()
    assert mock.closes == 1
    with pytest.raises(RuntimeError, match="closed"):
        transport.request("example.com", {}, lambda body: body)
    assert len(calls) == 1


@pytest.mark.parametrize("token", ["", " ", "has space", "a\tb", "a\nb", "é", None, 7])
def test_invalid_token(token):
    with pytest.raises(ValidationError) as exc:
        Transport(token, 30)
    assert exc.value.meta is None
    assert exc.value.raw is None


@pytest.mark.parametrize(
    "timeout", [True, False, 0, -1, float("inf"), float("nan"), "30", None]
)
def test_invalid_timeout(timeout):
    with pytest.raises(ValidationError):
        Transport(TOKEN, timeout)


@pytest.mark.parametrize(
    "path,headers,expected",
    [
        ("dns/example.com", {"X-Requests-Remaining": "0"}, 0),
        ("example.com", {"X-Requests-Remaining": "3"}, None),
        (
            "dns/example.com",
            {"X-Requests-Remaining": "3", "X-Rate-Limit-Remaining": "bad"},
            None,
        ),
        (
            "dns/example.com",
            {"X-Requests-Remaining": "3", "X-Rate-Limit-Remaining": "4"},
            4,
        ),
    ],
)
def test_dns_metadata_fallback(path, headers, expected):
    transport = Transport(
        TOKEN,
        30,
        httpx.MockTransport(lambda _: httpx.Response(200, json={}, headers=headers)),
    )
    assert (
        transport.request(path, {}, lambda b: b).meta.rate_limit_remaining == expected
    )
    transport.close()


@pytest.mark.parametrize(
    "status,body,cls,code",
    [
        (
            401,
            '{"name":"Unauthorized","message":"private","code":0}',
            AuthenticationError,
            0,
        ),
        (403, "<html>private</html>", PermissionError, None),
        (429, "{}", RateLimitError, None),
        (503, "broken", ApiError, None),
        (302, "{}", ApiError, None),
        (
            400,
            '{"error":true,"message":"private","code":"DOMAIN_INVALID_INFO"}',
            ValidationError,
            "DOMAIN_INVALID_INFO",
        ),
        (
            400,
            '{"code":"WHOIS_HISTORY_INVALID_CURSOR"}',
            ValidationError,
            "WHOIS_HISTORY_INVALID_CURSOR",
        ),
        (400, '{"code":"DOMAIN_NOT_FOUND"}', ApiError, "DOMAIN_NOT_FOUND"),
        (
            400,
            '{"code":"WHOIS_STORAGE_UNAVAILABLE"}',
            ApiError,
            "WHOIS_STORAGE_UNAVAILABLE",
        ),
        (424, '{"code":"SSL_HOST_UNREACHABLE"}', ApiError, "SSL_HOST_UNREACHABLE"),
    ],
)
def test_http_errors(status, body, cls, code):
    calls = []

    def handler(request):
        calls.append(request)
        return httpx.Response(
            status,
            text=body,
            headers={"Retry-After": "10", "Location": "https://elsewhere.example"},
        )

    transport = Transport(TOKEN, 30, httpx.MockTransport(handler))
    with pytest.raises(cls) as exc:
        transport.request("example.com", {}, lambda b: b)
    assert type(exc.value) is cls
    assert exc.value.code == code
    assert exc.value.status_code == status
    assert exc.value.meta.retry_after == "10"
    assert exc.value.raw == body.encode()
    assert "private" not in str(exc.value)
    assert TOKEN not in repr(exc.value)
    assert len(calls) == 1
    transport.close()


@pytest.mark.parametrize(
    "body", [b"{", b'{"value":NaN}', b'{"value":Infinity}', b"[]", b"null"]
)
def test_bad_success_json(body):
    transport = Transport(
        TOKEN, 30, httpx.MockTransport(lambda _: httpx.Response(200, content=body))
    )
    with pytest.raises(ResponseError) as exc:
        transport.request("example.com", {}, lambda b: b)
    assert exc.value.raw == body
    assert exc.value.status_code == 200
    transport.close()


def test_shape_and_status_errors():
    transport = Transport(
        TOKEN,
        30,
        httpx.MockTransport(
            lambda _: httpx.Response(
                200, json={"error": "domain whois data is invalid"}
            )
        ),
    )
    with pytest.raises(ValidationError) as exc:
        transport.request("status/example.com", {}, lambda b: b)
    assert exc.value.code is None
    assert exc.value.status_code == 200

    def invalid(body):
        raise ValueError(TOKEN)

    with pytest.raises(ResponseError) as exc:
        transport.request("example.com", {}, invalid)
    assert TOKEN not in str(exc.value)
    assert exc.value.__suppress_context__
    transport.close()


@pytest.mark.parametrize(
    "exception,expected",
    [(httpx.ReadTimeout, TimeoutError), (httpx.ConnectError, NetworkError)],
)
def test_network_errors(exception, expected):
    calls = []

    def handler(request):
        calls.append(request)
        raise exception(TOKEN, request=request)

    transport = Transport(TOKEN, 30, httpx.MockTransport(handler))
    with pytest.raises(expected) as exc:
        transport.request("example.com", {}, lambda b: b)
    assert exc.value.meta is None
    assert exc.value.raw is None
    assert TOKEN not in repr(exc.value)
    assert exc.value.__suppress_context__
    assert len(calls) == 1
    transport.close()


@pytest.mark.parametrize(
    "status,error,expected",
    [
        (200, httpx.ReadError, NetworkError),
        (200, httpx.ReadTimeout, TimeoutError),
        (200, httpx.DecodingError, ResponseError),
        (503, httpx.DecodingError, ApiError),
    ],
)
def test_interrupted_body(status, error, expected):
    class Broken(httpx.SyncByteStream):
        closed = False

        def __iter__(self):
            yield b"{"
            raise error(TOKEN)

        def close(self):
            self.closed = True

    stream = Broken()
    transport = Transport(
        TOKEN,
        30,
        httpx.MockTransport(
            lambda _: httpx.Response(
                status, stream=stream, headers={"X-Rate-Limit-Remaining": "0"}
            )
        ),
    )
    with pytest.raises(expected) as exc:
        transport.request("example.com", {}, lambda b: b)
    assert exc.value.status_code == status
    assert exc.value.meta.rate_limit_remaining == 0
    assert exc.value.raw is None
    assert stream.closed
    transport.close()


def test_cancellation_preserved():
    def handler(request):
        raise KeyboardInterrupt()

    transport = Transport(TOKEN, 30, httpx.MockTransport(handler))
    with pytest.raises(KeyboardInterrupt):
        transport.request("example.com", {}, lambda b: b)
    transport.close()


def test_parallel_metadata_is_per_call():
    transport = Transport(
        TOKEN,
        30,
        httpx.MockTransport(
            lambda req: httpx.Response(
                200,
                json={},
                headers={"X-Rate-Limit-Remaining": req.url.params["remaining"]},
            )
        ),
    )
    with ThreadPoolExecutor(2) as pool:
        results = list(
            pool.map(
                lambda remaining: transport.request(
                    "example.com", {"remaining": str(remaining)}, lambda b: b
                ),
                [0, 86],
            )
        )
    assert [r.meta.rate_limit_remaining for r in results] == [0, 86]
    transport.close()


def test_server_message_redacted_and_5xx_classification():
    transport = Transport(
        TOKEN,
        30,
        httpx.MockTransport(
            lambda _: httpx.Response(
                503, json={"message": "failure " + TOKEN, "code": "DOMAIN_INVALID_INFO"}
            )
        ),
    )
    with pytest.raises(ApiError) as exc:
        transport.request("example.com", {}, lambda b: b)
    assert type(exc.value) is ApiError
    assert exc.value.message == "failure [redacted]"
    assert exc.value.code == "DOMAIN_INVALID_INFO"
    assert "failure" not in repr(exc.value)
    transport.close()


def test_deeply_nested_json_is_response_error(monkeypatch):
    def recursion_error(*args, **kwargs):
        raise RecursionError()

    monkeypatch.setattr("whoisjsonapi._transport.json.loads", recursion_error)
    raw = b'{"a":' + b"[" * 2000 + b"0" + b"]" * 2000 + b"}"
    transport = Transport(
        TOKEN, 30, httpx.MockTransport(lambda _: httpx.Response(200, content=raw))
    )
    with pytest.raises(ResponseError):
        transport.request("example.com", {}, lambda b: b)
    transport.close()


def test_short_token_does_not_change_service_code():
    transport = Transport(
        "A",
        30,
        httpx.MockTransport(
            lambda _: httpx.Response(400, json={"code": "DOMAIN_NOT_FOUND"})
        ),
    )
    with pytest.raises(ApiError) as exc:
        transport.request("example.com", {}, lambda b: b)
    assert exc.value.code == "DOMAIN_NOT_FOUND"
    transport.close()


@pytest.mark.parametrize(
    "name",
    [
        "",
        ".",
        "..",
        "domains",
        "https://example.com",
        "host:443",
        "../example.com",
        "example.com?apiKey=bad",
        "example.com#part",
        "example%2Fcom",
        "a\\b",
        "a b",
    ],
)
def test_whois_rejects_unsafe_paths_before_sending(name, endpoint_client):
    client, calls = endpoint_client({})
    with pytest.raises(ValidationError) as exc:
        client.whois(name)
    assert exc.value.meta is None
    assert calls == []


@pytest.mark.parametrize(
    "method,path",
    [
        ("whois", "%C3%A9.example"),
        ("domain_status", "status/%C3%A9.example"),
        ("dns", "dns/%C3%A9.example"),
        ("whois_history", "%C3%A9.example/history"),
        ("ssl_certificate", "ssl/%C3%A9.example"),
        ("bulk_whois", "domains?d=%C3%A9.example"),
    ],
)
def test_public_client_encodes_idn_once(method, path):
    requests = []

    def handle(request):
        requests.append(request)
        return httpx.Response(401)

    argument = ["é.example"] if method == "bulk_whois" else "é.example"
    with (
        Client(TOKEN, timeout=3.5, transport=httpx.MockTransport(handle)) as client,
        pytest.raises(AuthenticationError),
    ):
        getattr(client, method)(argument)
    assert len(requests) == 1
    request = requests[0]
    assert str(request.url) == "https://whoisjsonapi.com/v1/" + path
    assert request.headers["Authorization"] == f"Bearer {TOKEN}"
    assert request.extensions["timeout"]["read"] == 3.5
    with pytest.raises(RuntimeError, match="closed"):
        client.whois("example.com")
