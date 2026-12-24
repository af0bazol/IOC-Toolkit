import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from ioc_toolkit.enrich import (
    AbuseIPDB,
    Cache,
    ProviderError,
    VirusTotal,
    enrich,
    http_get,
    private_reason,
    verdict,
)

KEY = "test-key-not-real"


def vt_body(malicious: int = 0, suspicious: int = 0) -> bytes:
    stats = {"malicious": malicious, "suspicious": suspicious, "undetected": 60, "harmless": 10}
    return json.dumps({"data": {"attributes": {"last_analysis_stats": stats}}}).encode()


def abuse_body(score: int) -> bytes:
    record = {"abuseConfidenceScore": score, "totalReports": 7, "countryCode": "NL", "isp": "X"}
    return json.dumps({"data": record}).encode()


class FakeWeb:
    def __init__(self, *answers: tuple[int, bytes]) -> None:
        self.answers = list(answers)
        self.calls: list[tuple[str, dict]] = []

    def __call__(self, url: str, headers: dict) -> tuple[int, bytes]:
        self.calls.append((url, headers))
        return self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]


@pytest.fixture
def cache():
    store = Cache(None)
    yield store
    store.close()


@pytest.mark.parametrize(
    ("kind", "value", "path"),
    [
        ("ipv4", "8.8.8.8", "/ip_addresses/8.8.8.8"),
        ("domain", "evil.com", "/domains/evil.com"),
        ("sha256", "a" * 64, "/files/" + "a" * 64),
        ("url", "http://evil.com/", "/urls/aHR0cDovL2V2aWwuY29tLw"),
    ],
)
def test_virustotal_request(kind: str, value: str, path: str) -> None:
    web = FakeWeb((200, vt_body(6)))
    answer = VirusTotal(KEY, get=web).lookup(kind, value)
    assert web.calls == [("https://www.virustotal.com/api/v3" + path, {"x-apikey": KEY})]
    assert answer == {"malicious": 6, "suspicious": 0, "engines": 76}


def test_abuseipdb_request() -> None:
    web = FakeWeb((200, abuse_body(90)))
    answer = AbuseIPDB(KEY, get=web).lookup("ipv6", "2606:4700::1")
    url, headers = web.calls[0]
    assert url.endswith("/check?ipAddress=2606%3A4700%3A%3A1&maxAgeInDays=90")
    assert headers == {"Key": KEY}
    assert answer == {"score": 90, "reports": 7, "country": "NL", "isp": "X"}


@pytest.mark.parametrize(
    ("kind", "value"),
    [
        ("ipv4", "10.0.0.1"),
        ("ipv4", "127.0.0.1"),
        ("ipv4", "100.64.0.1"),
        ("ipv4", "198.51.100.7"),
        ("ipv6", "fe80::1"),
        ("url", "http://192.168.1.1/admin"),
        ("url", "http://portal.corp/login"),
        ("url", "https://user:pass@evil.com/"),
        ("domain", "host.invalid"),
        ("email", "someone@evil.com"),
    ],
)
def test_internal_data_never_leaves(cache, kind: str, value: str) -> None:
    web = FakeWeb((200, vt_body()))
    (item,) = enrich([(kind, value)], [VirusTotal(KEY, get=web), AbuseIPDB(KEY, get=web)], cache)
    assert web.calls == []
    assert item.verdict == "skipped"
    assert private_reason(kind, value) in item.notes[0]


@pytest.mark.parametrize(
    ("vt", "abuse", "expected"),
    [
        (None, None, "unknown"),
        ((0, 0), None, "no detections"),
        ((1, 0), None, "suspicious"),
        ((0, 1), None, "suspicious"),
        ((5, 0), None, "malicious"),
        ((0, 0), 25, "suspicious"),
        (None, 75, "malicious"),
        (None, 0, "no detections"),
    ],
)
def test_verdict(vt, abuse, expected: str) -> None:
    left = {"malicious": vt[0], "suspicious": vt[1], "engines": 70} if vt else None
    right = {"score": abuse} if abuse is not None else None
    assert verdict(left, right) == expected


def test_not_found_is_unknown_not_clean(cache) -> None:
    (item,) = enrich([("domain", "evil.com")], [VirusTotal(KEY, get=FakeWeb((404, b"")))], cache)
    assert (item.verdict, item.failed) == ("unknown", False)
    assert item.notes == ["virustotal: not found"]


@pytest.mark.parametrize("status", [401, 403, 429])
def test_rejected_provider_is_not_asked_again(cache, status: int) -> None:
    vt, abuse = FakeWeb((status, b"")), FakeWeb((200, abuse_body(80)))
    items = enrich(
        [("ipv4", "8.8.8.8"), ("ipv4", "1.1.1.1")],
        [VirusTotal(KEY, get=vt), AbuseIPDB(KEY, get=abuse)],
        cache,
    )
    assert len(vt.calls) == 1
    assert len(abuse.calls) == 2
    assert [item.verdict for item in items] == ["malicious", "malicious"]
    assert all(item.failed for item in items)


@pytest.mark.parametrize("answer", [(500, b""), (200, b"<html>"), (200, b"{}"), (200, b"[]")])
def test_temporary_error_is_reported_and_not_cached(cache, answer) -> None:
    web = FakeWeb(answer, (200, vt_body(9)))
    provider = VirusTotal(KEY, get=web)
    (first,) = enrich([("domain", "evil.com")], [provider], cache)
    (second,) = enrich([("domain", "evil.com")], [provider], cache)
    assert (first.verdict, first.failed) == ("unknown", True)
    assert (second.verdict, second.failed) == ("malicious", False)
    assert KEY not in str(first)


def test_cache_saves_requests_and_expires(tmp_path) -> None:
    now = [1000.0]
    path = tmp_path / "sub" / "cache.sqlite"
    web = FakeWeb((200, vt_body(9)))

    for moment, calls in ((1000.0, 1), (2000.0, 1), (1000.0 + 25 * 3600, 2)):
        now[0] = moment
        store = Cache(path, clock=lambda: now[0])
        (item,) = enrich([("domain", "evil.com")], [VirusTotal(KEY, get=web)], store)
        store.close()
        assert item.verdict == "malicious"
        assert len(web.calls) == calls

    assert KEY.encode() not in path.read_bytes()


def test_rate_limit_waits_between_calls() -> None:
    now, pauses = [0.0], []

    def sleep(seconds: float) -> None:
        pauses.append(seconds)
        now[0] += seconds

    web = FakeWeb((200, vt_body()))
    provider = VirusTotal(KEY, per_minute=4, get=web, clock=lambda: now[0], sleep=sleep)

    for _ in range(3):
        provider.lookup("ipv4", "8.8.8.8")

    assert pauses == [15.0, 15.0]


class Handler(BaseHTTPRequestHandler):
    seen: list[tuple[str, str | None]] = []

    def do_GET(self) -> None:
        self.seen.append((self.path, self.headers.get("x-apikey")))
        self.send_response(302 if "redirect" in self.path else 200)
        self.send_header("Location", "/stolen")
        self.end_headers()
        self.wfile.write(vt_body(3))

    def log_message(self, *args) -> None:
        pass


def test_real_http_and_no_redirect_with_key() -> None:
    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_port}"

    try:
        provider = VirusTotal(KEY, base_url=base)
        assert provider.lookup("domain", "evil.com")["malicious"] == 3

        with pytest.raises(ProviderError, match="302"):
            VirusTotal(KEY, base_url=base + "/redirect").lookup("domain", "evil.com")
    finally:
        server.shutdown()
        server.server_close()

    assert Handler.seen == [("/domains/evil.com", KEY), ("/redirect/domains/evil.com", KEY)]

    with pytest.raises(ProviderError, match="network error"):
        http_get(base, {})
