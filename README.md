# WhoisJSONAPI for Python

[![Python SDK CI](https://github.com/whoisjsap/python-sdk/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/whoisjsap/python-sdk/actions/workflows/ci.yml)
[![SDK version 0.1.0](https://img.shields.io/badge/SDK_version-0.1.0-blue)](https://github.com/whoisjsap/python-sdk/blob/main/pyproject.toml)

Look up domain registration, DNS records, domain activity, WHOIS history and TLS certificates with one synchronous client. Requires Python 3.11 or later.

## Install and run

From this checkout, run `python -m pip install .` in a virtual environment. Set `WHOISJSONAPI_TOKEN` in your environment using your [account](https://whoisjsonapi.com/). Pass the token explicitly to the client. The examples make real requests when run with your account.

```python
import os
from whoisjsonapi import Client, WhoisJsonApiError

try:
    with Client(os.environ["WHOISJSONAPI_TOKEN"]) as client:
        result = client.whois("example.com")
        print(result.data.domain.domain)
        print(result.meta.rate_limit_remaining)
except WhoisJsonApiError as error:
    print(type(error).__name__, error.status_code, error.code)
```

Every successful call returns a typed `Response[T]` with three attributes.

- `data` contains the operation's typed result. Optional WHOIS fields can be `None`. Use `"registrar" in result.data.fields_present` to distinguish an explicit null from an omitted key. An empty contact array in a WHOIS response becomes a Contact with an empty `fields_present` set.
- `meta` belongs to this request. It has `status_code`, `rate_limit_limit`, `rate_limit_remaining`, `rate_limit_reset` and `retry_after`. Missing quota values are `None`. Zero is a real value. The reported reset timestamp may be the server's current time.
- `raw` holds the original decompressed response bytes. Use `json.loads(result.raw)` to inspect additional fields. Responses can contain personal information, so keep them out of logs.

## Bulk WHOIS, DNS, activity and certificates

```python
import os
from whoisjsonapi import BulkItemError, Client

with Client(os.environ["WHOISJSONAPI_TOKEN"], timeout=30.0) as client:
    batch = client.bulk_whois(["example.com", "bad.example", "example.com"])
    for item in batch.data.domains:
        if isinstance(item, BulkItemError):
            print(item.domain, item.code)
        else:
            print(item.domain.domain)

    dns = client.dns("example.com", types=["A", "MX"])
    print(dns.data.status, dns.data.records.get("MX", []))
    print(client.domain_status("example.com").data.status)
    tls = client.ssl_certificate("mail.example.com")
    print(tls.data.certificate.days_remaining, tls.data.issues)
```

- Bulk accepts 1–20 names in one request. Results retain order and duplicates. A failed item has its own error. A failure of the whole request raises an exception.
- Omit `types` to request all supported DNS types (A, AAAA, MX, NS, TXT, CNAME, SOA, CAA). Inspect records and warnings even for `partial`, `no_data` or `nxdomain`.
- An `inactive` status can mean missing DNS evidence. It does not guarantee a domain is available to register.
- Supply the exact TLS hostname without a scheme or port. An invalid certificate returns its details. An unreachable host can raise `ApiError` with HTTP 424.

## History and costs

Each successful history page currently consumes **50 credits**. This example explicitly requests a second page if available. Even an empty event list may have a continuation cursor.

```python
import os
from whoisjsonapi import Client

with Client(os.environ["WHOISJSONAPI_TOKEN"]) as client:
    start = "2025-01-01T00:00:00Z"
    page = client.whois_history("example.com", from_=start, limit=20).data
    print(page.page_status, page.coverage.observation_count)
    if page.pagination.has_more:
        page = client.whois_history(
            "example.com", from_=start, limit=20, cursor=page.pagination.next_cursor
        ).data
        print(page.page_status)
```

Keep the domain and filters unchanged when continuing. Use timezone-qualified timestamps with up to three fractional digits for `from_` and `to`. The start must precede the end. The default page size is 20 and the allowed range is 1–100.

Each call makes one attempt. There are no automatic retries, redirects, background lookups or additional pages. Requests can consume credits even when a lookup fails or delivery is interrupted. A retry is a separate request. Check [API documentation](https://whoisjsonapi.com/page/documentation) for plan details.

## Errors and connection management

Catch `WhoisJsonApiError` or a specific subclass from `whoisjsonapi`.

| Exception | Meaning |
| --- | --- |
| ValidationError | Local rejection or a recognized invalid input response, including the domain status error returned with HTTP 200 |
| ApiError | API failure, including AuthenticationError (401), PermissionError (403) and RateLimitError (429) |
| NetworkError | Transport failure, including TimeoutError |
| ResponseError | Unreadable or malformed success response |

Inspect `error.code`, `error.message`, `error.status_code`, `error.meta` and `error.raw` as needed. Local errors have no HTTP response. The client sends the token as a bearer header over HTTPS. Reuse a client per token and close it with a context manager or `close()`. The positive `timeout` defaults to 30 seconds per connection, read, write or pool operation. The client owns and closes any trusted HTTPX transport supplied via `transport=`.

## Development

Install with `python -m pip install -e '.[dev]'`. Run `python -m pytest -q` for the offline suite, `python -m mypy --strict src/whoisjsonapi` for typing and `python -m build` for distributions. Synthetic HTTP examples are versioned in `tests/fixtures/v1.json`.

Licensed under [Apache 2.0](LICENSE).
