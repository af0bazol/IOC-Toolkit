import re
from collections.abc import Callable
from urllib.parse import urlsplit

from .context import build_context, deduplicate_iocs, spans_overlap
from .defang import refang
from .models import Candidate, ExtractedIOC, Location
from .normalizer import normalize_ioc

DOT_TOKEN = r"(?:\.|\[\.\]|\(\.\))"
COLON_TOKEN = r"(?::|\[:\])"

URL_PATTERN = re.compile(
    rf"\b(?:https?|hxxps?){COLON_TOKEN}//[^\s<>\"']+",
    re.IGNORECASE,
)
HASH_PATTERN = re.compile(
    r"(?<![0-9a-f])(?:[0-9a-f]{64}|[0-9a-f]{40}|[0-9a-f]{32})(?![0-9a-f])",
    re.IGNORECASE,
)
IPV4_PATTERN = re.compile(
    rf"(?<![\w.\]\)])(?:\d{{1,3}}{DOT_TOKEN}){{3}}\d{{1,3}}"
    r"(?![\w]|\.\d|\[\.\]\d|\(\.\)\d)",
)
IPV6_PATTERN = re.compile(
    rf"(?<![0-9a-f\w])(?:[0-9a-f]{{0,4}}{COLON_TOKEN}){{2,7}}[0-9a-f]{{0,4}}"
    r"(?![0-9a-f\w])",
    re.IGNORECASE,
)
DOMAIN_PATTERN = re.compile(
    rf"(?<![\w-])(?:[a-z0-9\u0080-\uffff-]{{1,63}}{DOT_TOKEN})+"
    r"[a-z0-9\u0080-\uffff-]{2,63}(?![\w-])",
    re.IGNORECASE,
)

HASH_TYPES = {"md5", "sha1", "sha256"}
TRAILING_URL_PUNCTUATION = ".,;!?)}>”’"


def _validated_candidate(
    raw: str,
    start: int,
    expected_types: set[str],
) -> Candidate | None:
    result = normalize_ioc(refang(raw))

    if not result.valid or result.type not in expected_types:
        return None

    return Candidate(raw=raw, type=result.type, start=start, end=start + len(raw))


def _trim_url(raw: str) -> str:
    trimmed = raw.rstrip(TRAILING_URL_PUNCTUATION)

    if not trimmed.endswith("]"):
        return trimmed

    live_value = refang(trimmed)

    if live_value.startswith(("http://[", "https://[")):
        try:
            parsed = urlsplit(live_value)
        except ValueError:
            parsed = None

        if (
            parsed is not None
            and parsed.hostname is not None
            and ":" in parsed.hostname
            and not parsed.path
            and not parsed.query
            and not parsed.fragment
        ):
            return trimmed

    return trimmed[:-1]


def extract_urls(line: str) -> list[Candidate]:
    """Extract validated HTTP/HTTPS URLs, including supported defanged forms."""

    candidates: list[Candidate] = []

    for match in URL_PATTERN.finditer(line):
        raw = _trim_url(match.group(0))
        candidate = _validated_candidate(raw, match.start(), {"url"})

        if candidate is not None:
            candidates.append(candidate)

    return candidates


def extract_hashes(line: str) -> list[Candidate]:
    """Extract MD5, SHA-1, and SHA-256 values."""

    candidates: list[Candidate] = []

    for match in HASH_PATTERN.finditer(line):
        candidate = _validated_candidate(match.group(0), match.start(), HASH_TYPES)

        if candidate is not None:
            candidates.append(candidate)

    return candidates


def extract_ipv4(line: str) -> list[Candidate]:
    """Extract validated IPv4 addresses in ordinary or defanged notation."""

    candidates: list[Candidate] = []

    for match in IPV4_PATTERN.finditer(line):
        candidate = _validated_candidate(match.group(0), match.start(), {"ipv4"})

        if candidate is not None:
            candidates.append(candidate)

    return candidates


def extract_ipv6(line: str) -> list[Candidate]:
    """Extract validated IPv6 addresses in ordinary or defanged notation."""

    candidates: list[Candidate] = []

    for match in IPV6_PATTERN.finditer(line):
        candidate = _validated_candidate(match.group(0), match.start(), {"ipv6"})

        if candidate is not None:
            candidates.append(candidate)

    return candidates


def extract_domains(line: str) -> list[Candidate]:
    """Extract domains and reject regex matches that fail internal validation."""

    candidates: list[Candidate] = []

    for match in DOMAIN_PATTERN.finditer(line):
        candidate = _validated_candidate(match.group(0), match.start(), {"domain"})

        if candidate is not None:
            candidates.append(candidate)

    return candidates


LINE_EXTRACTORS: tuple[Callable[[str], list[Candidate]], ...] = (
    extract_urls,
    extract_hashes,
    extract_ipv4,
    extract_ipv6,
    extract_domains,
)


def _extract_line(line: str) -> list[Candidate]:
    accepted: list[Candidate] = []

    for extractor in LINE_EXTRACTORS:
        for candidate in extractor(line):
            overlaps = any(
                spans_overlap(candidate.start, candidate.end, item.start, item.end)
                for item in accepted
            )

            if not overlaps:
                accepted.append(candidate)

    return sorted(accepted, key=lambda item: (item.start, item.end))


def extract_iocs(
    text: str,
    *,
    deduplicate: bool = False,
    context_radius: int = 40,
) -> list[ExtractedIOC]:
    """Extract, refang for analysis, normalize, and attach source provenance."""

    if context_radius < 0:
        raise ValueError("context_radius must not be negative")

    extracted: list[ExtractedIOC] = []

    for line_number, line in enumerate(text.splitlines(), start=1):
        for candidate in _extract_line(line):
            result = normalize_ioc(refang(candidate.raw))

            if not result.valid:
                continue

            context = build_context(
                line,
                candidate.start,
                candidate.end,
                radius=context_radius,
            )
            location = Location(
                raw=candidate.raw,
                line=line_number,
                start=candidate.start,
                end=candidate.end,
                context=context,
            )
            extracted.append(
                ExtractedIOC(
                    raw=candidate.raw,
                    normalized=result.normalized,
                    type=result.type,
                    line=line_number,
                    start=candidate.start,
                    end=candidate.end,
                    context=context,
                    locations=(location,),
                )
            )

    if deduplicate:
        return deduplicate_iocs(extracted)

    return extracted
