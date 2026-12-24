"""Look indicators up in VirusTotal and AbuseIPDB.

Rules this module follows:
- only lookups, nothing is ever uploaded or submitted for scanning;
- private, reserved and documentation addresses never leave the machine;
- "no detections" is never reported as "clean";
- an API key goes only into a request header and never into output, errors or the cache.
"""

import base64
import ipaddress
import json
import sqlite3
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Iterable
from contextlib import closing
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlencode, urlsplit

from .normalizer import SPECIAL_TLDS, ip_version, known_tlds, tld

CACHE_TTL = 24 * 3600
TIMEOUT = 15
MAX_RESPONSE = 5_000_000

# Triage heuristics, not a verdict about the indicator. Tune them for your own environment.
VT_MALICIOUS, VT_SUSPICIOUS = 5, 1
ABUSE_MALICIOUS, ABUSE_SUSPICIOUS = 75, 25


class ProviderError(Exception):
    """One lookup failed; ``fatal`` means the provider should not be asked again."""

    def __init__(self, message: str, *, fatal: bool = False) -> None:
        super().__init__(message)
        self.fatal = fatal


@dataclass(slots=True)
class Enrichment:
    type: str
    value: str
    verdict: str = "unknown"
    virustotal: dict | None = None
    abuseipdb: dict | None = None
    notes: list[str] = field(default_factory=list)
    failed: bool = False


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect would resend the API key to another host."""

    def redirect_request(self, *args, **kwargs):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def http_get(url: str, headers: dict[str, str]) -> tuple[int, bytes]:
    # The address is always built from a fixed provider URL, never from report text.
    request = urllib.request.Request(  # noqa: S310
        url, headers={"Accept": "application/json", **headers}
    )

    try:
        with _OPENER.open(request, timeout=TIMEOUT) as response:
            return response.status, response.read(MAX_RESPONSE)
    except urllib.error.HTTPError as error:
        with error:
            return error.code, b""
    except (OSError, ValueError) as error:
        raise ProviderError(f"network error: {type(error).__name__}") from None


class Provider:
    name = ""
    types: frozenset[str] = frozenset()

    def __init__(
        self,
        key: str,
        *,
        per_minute: float = 0,
        base_url: str | None = None,
        get: Callable[[str, dict[str, str]], tuple[int, bytes]] = http_get,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._key = key
        self._interval = 60 / per_minute if per_minute else 0
        self._next_call = 0.0
        self._base_url = (base_url or self.default_url).rstrip("/")
        self._get, self._clock, self._sleep = get, clock, sleep

    default_url = ""

    def request(self, kind: str, value: str) -> tuple[str, dict[str, str]]:
        raise NotImplementedError

    def parse(self, data: dict) -> dict:
        raise NotImplementedError

    def lookup(self, kind: str, value: str) -> dict | None:
        """Return a short summary, or None when the provider does not know the indicator."""

        delay = self._next_call - self._clock()

        if delay > 0:
            self._sleep(delay)

        self._next_call = self._clock() + self._interval
        status, body = self._get(*self.request(kind, value))

        if status == 404:
            return None

        if status in {401, 403}:
            raise ProviderError("API key was rejected", fatal=True)

        if status == 429:
            raise ProviderError("request quota is exhausted", fatal=True)

        if status != 200:
            raise ProviderError(f"unexpected HTTP status {status}")

        try:
            return self.parse(json.loads(body))
        except (ValueError, KeyError, TypeError, AttributeError):
            raise ProviderError("unexpected response format") from None


class VirusTotal(Provider):
    name = "virustotal"
    types = frozenset({"ipv4", "ipv6", "domain", "url", "md5", "sha1", "sha256"})
    default_url = "https://www.virustotal.com/api/v3"

    def request(self, kind: str, value: str) -> tuple[str, dict[str, str]]:
        if kind == "url":
            identifier = base64.urlsafe_b64encode(value.encode()).decode().rstrip("=")
            path = f"urls/{identifier}"
        elif kind == "domain":
            path = f"domains/{value}"
        elif kind in {"ipv4", "ipv6"}:
            path = f"ip_addresses/{value}"
        else:
            path = f"files/{value}"

        return f"{self._base_url}/{path}", {"x-apikey": self._key}

    def parse(self, data: dict) -> dict:
        stats = data["data"]["attributes"]["last_analysis_stats"]
        engines = ("malicious", "suspicious", "undetected", "harmless")
        return {
            "malicious": int(stats.get("malicious", 0)),
            "suspicious": int(stats.get("suspicious", 0)),
            "engines": sum(int(stats.get(name, 0)) for name in engines),
        }


class AbuseIPDB(Provider):
    name = "abuseipdb"
    types = frozenset({"ipv4", "ipv6"})
    default_url = "https://api.abuseipdb.com/api/v2"

    def request(self, kind: str, value: str) -> tuple[str, dict[str, str]]:
        query = urlencode({"ipAddress": value, "maxAgeInDays": 90})
        return f"{self._base_url}/check?{query}", {"Key": self._key}

    def parse(self, data: dict) -> dict:
        record = data["data"]
        return {
            "score": int(record["abuseConfidenceScore"]),
            "reports": int(record["totalReports"]),
            "country": record.get("countryCode"),
            "isp": record.get("isp"),
        }


class Cache:
    """Small SQLite cache. It stores indicators and summaries, never keys."""

    def __init__(self, path: Path | None, *, clock: Callable[[], float] = time.time) -> None:
        self._clock = clock

        if path is not None:
            path.parent.mkdir(parents=True, exist_ok=True)

        self._db = sqlite3.connect(path or ":memory:")
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS lookups (provider TEXT, type TEXT, value TEXT, "
            "saved REAL, result TEXT, PRIMARY KEY (provider, type, value))"
        )

    def get(self, provider: str, kind: str, value: str) -> tuple[bool, dict | None]:
        query = "SELECT saved, result FROM lookups WHERE provider=? AND type=? AND value=?"

        with closing(self._db.execute(query, (provider, kind, value))) as cursor:
            row = cursor.fetchone()

        if row is None or self._clock() - row[0] > CACHE_TTL:
            return False, None

        return True, json.loads(row[1])

    def put(self, provider: str, kind: str, value: str, result: dict | None) -> None:
        with self._db:
            self._db.execute(
                "INSERT OR REPLACE INTO lookups VALUES (?, ?, ?, ?, ?)",
                (provider, kind, value, self._clock(), json.dumps(result)),
            )

    def close(self) -> None:
        self._db.close()


def private_reason(kind: str, value: str) -> str | None:
    """Explain why an indicator must not be sent to a third party."""

    host = value

    if kind == "url":
        parsed = urlsplit(value)
        host = parsed.hostname or ""

        if parsed.username or parsed.password:
            return "URL contains credentials"

    if kind == "email":
        return "personal data"

    if ip_version(host):
        return None if ipaddress.ip_address(host).is_global else "address is not public"

    if kind in {"url", "domain"}:
        zone = tld(host)

        if zone == "onion":
            return None

        if zone in SPECIAL_TLDS or zone not in known_tlds():
            return "internal or reserved name"

    return None


def verdict(virustotal: dict | None, abuseipdb: dict | None) -> str:
    if virustotal is None and abuseipdb is None:
        return "unknown"

    detections = virustotal["malicious"] if virustotal else 0
    weak = virustotal["suspicious"] if virustotal else 0
    score = abuseipdb["score"] if abuseipdb else 0

    if detections >= VT_MALICIOUS or score >= ABUSE_MALICIOUS:
        return "malicious"

    if detections + weak >= VT_SUSPICIOUS or score >= ABUSE_SUSPICIOUS:
        return "suspicious"

    return "no detections"


def enrich(
    indicators: Iterable[tuple[str, str]],
    providers: list[Provider],
    cache: Cache,
) -> list[Enrichment]:
    """Query every suitable provider. A failed provider never hides the other one's answer."""

    disabled: dict[str, str] = {}
    results: list[Enrichment] = []

    for kind, value in indicators:
        item = Enrichment(kind, value)
        results.append(item)

        if reason := private_reason(kind, value):
            item.verdict = "skipped"
            item.notes.append(f"not sent: {reason}")
            continue

        suitable = [provider for provider in providers if kind in provider.types]

        if not suitable:
            item.verdict = "skipped"
            item.notes.append("no configured provider supports this type")
            continue

        for provider in suitable:
            hit, answer = cache.get(provider.name, kind, value)

            if not hit:
                if provider.name in disabled:
                    item.notes.append(f"{provider.name}: {disabled[provider.name]}")
                    item.failed = True
                    continue

                try:
                    answer = provider.lookup(kind, value)
                except ProviderError as error:
                    item.notes.append(f"{provider.name}: {error}")
                    item.failed = True

                    if error.fatal:
                        disabled[provider.name] = str(error)

                    continue

                cache.put(provider.name, kind, value, answer)

            if answer is None:
                item.notes.append(f"{provider.name}: not found")
            else:
                setattr(item, provider.name, answer)

        item.verdict = verdict(item.virustotal, item.abuseipdb)

    return results
