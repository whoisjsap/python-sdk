"""Run every README snippet with the public client and synthetic HTTP replies."""

import json
import re
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]


def test_readme(monkeypatch, capsys):
    cases = json.loads((ROOT / "tests/fixtures/v1.json").read_text())["cases"]
    responses = {case["id"]: case["response"] for case in cases}
    sequence = [
        "whois-missing",
        "bulk-mixed",
        "dns-partial",
        "status-active",
        "ssl-expired",
        "history-scan",
        "history-none",
    ]

    def handle(request):
        assert request.headers["Authorization"] == "Bearer example-token"
        response = responses[sequence.pop(0)]
        return httpx.Response(
            response["status"],
            content=response["body_text"],
            headers=response["headers"],
        )

    monkeypatch.setenv("WHOISJSONAPI_TOKEN", "example-token")
    monkeypatch.setattr(
        httpx.HTTPTransport, "handle_request", lambda self, req: handle(req)
    )
    examples = re.findall(
        r"```python\n(.*?)```", (ROOT / "README.md").read_text(), re.DOTALL
    )
    assert len(examples) == 3
    for snippet in examples:
        exec(compile(snippet, "README.md", "exec"), {})  # noqa: S102 - run checked-in examples
    assert not sequence
    output = capsys.readouterr().out
    assert output.startswith("example.com\n0\n")
    assert "scan_limited" in output and "no_history" in output
