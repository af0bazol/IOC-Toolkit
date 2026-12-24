"""Find indicators in free text and keep the exact place of every occurrence.

Each pattern consumes a maximal run with possessive quantifiers ("++"), and Python code
decides whether the run is an indicator. That keeps scanning linear on hostile input.
"""

import re
from collections.abc import Iterator
from dataclasses import dataclass, replace
from ipaddress import ip_address

from .defang import AT, COLON, DOT, SCHEME, SCHEME_SEPARATOR, refang
from .models import ExtractedIOC, Location
from .normalizer import (
    ascii_domain,
    hash_type,
    ip_version,
    known_tlds,
    normalize_email,
    normalize_ioc,
    normalize_url,
    tld,
)

URL_RE = re.compile(
    rf"(?<!\w){SCHEME}{SCHEME_SEPARATOR}[^\s<>\"'`|«»“”‘’]++",
    re.IGNORECASE,
)
EMAIL_RE = re.compile(
    rf"(?<![\w.+\])}}\\%-])[\w%+-]++(?:{DOT}[\w%+-]++)*+{AT}[\w-]++(?:{DOT}[\w-]++)++",
    re.IGNORECASE,
)
HASH_RE = re.compile(r"(?<!\w)[0-9a-f]{32,128}+(?!\w)", re.IGNORECASE)
IPV6_RE = re.compile(
    rf"(?<![\w:.\]])(?:[0-9a-f]{{0,4}}+{COLON}){{2,}}+[0-9a-f]{{0,4}}+(?:{DOT}\d{{1,3}}+)*+(?!\w)",
    re.IGNORECASE,
)
IPV4_RE = re.compile(
    rf"(?<![\w.\])}}])\d++(?:{DOT}\d++)++(?!\w|{DOT}\w)",
    re.IGNORECASE,
)
DOMAIN_RE = re.compile(rf"(?<![\w-])[\w-]++(?:{DOT}[\w-]++)++", re.IGNORECASE)

TRAILING_DOT_RE = re.compile(rf"{DOT}$", re.IGNORECASE)
CLOSERS = {")": "(", "]": "[", "}": "{"}

# Extensions that are not top-level domains. They matter only for defanged text, where
# unknown suffixes such as .bazar are otherwise accepted.
FILE_EXTENSIONS = frozenset(
    """
    7z apk asp aspx bak bat bin bmp cfg chm class cmd conf config cpl csv dat db dex dll dmp doc
    docm docx dylib elf eml env exe gif gz hta htm html ico img ini iso jar jpeg jpg js json jsp
    lnk log msi ocx pdb pdf php pkl plist png ppt pptx ps1 psm1 pyc rar rb reg rtf scr sct svg sys
    tar tgz tmp ttf txt vbe vbs vhd vhdx wasm wsf xls xlsm xlsx xml xz yar yaml yml
    """.split()
)
# Extensions that are also real top-level domains: they count only when the author defanged them.
FILE_TLDS = frozenset("app cab md mov pl ps py rs sh so zip".split())
# "user.name", "window.open": attribute access rather than a two-label domain.
CODE_TLDS = frozenset("call host id open read run".split())
# First words of log field names and script objects: "process.parent.name", "System.Web".
CODE_ROOTS = frozenset(
    "agent destination dns event logs-endpoint network os process registry source subprocess "
    "system tcp this udp window winlog wscript".split()
)
PLATFORM_NAMES = frozenset({"ado.net", "asp.net", "microsoft.net", "ml.net", "vb.net"})
COUNTRY_IDN_TLDS = frozenset({"xn--p1ai", "xn--p1acf", "xn--90ais", "xn--j1amh", "xn--80ao21a"})
DETECTION_NAME_RE = re.compile(
    r"(?:heur|not-a-virus|trojan|backdoor|exploit|worm|virus|ransom|rootkit|hacktool|riskware|"
    r"adware|packed|downloader|dropper)\b",
    re.IGNORECASE,
)
VERSION_BEFORE_RE = re.compile(
    r"(?:\b(?:versions?|ver|v|build|release|oid|верси[ияюей]+|сборк[аиуе])[\s:.=]*|[a-z]/)$",
    re.IGNORECASE,
)


@dataclass(frozen=True, slots=True)
class _Match:
    type: str
    normalized: str
    start: int
    end: int
    note: str | None = None


def _trim_url(raw: str) -> str:
    """Drop sentence punctuation and brackets that belong to the surrounding text."""

    while raw:
        if raw[-1] in CLOSERS and raw.count(raw[-1]) <= raw.count(CLOSERS[raw[-1]]):
            # A balanced "[.]" at the very end is a defanged full stop, not part of the URL.
            dot = TRAILING_DOT_RE.search(raw)

            if dot is None:
                return raw

            raw = raw[: dot.start()]
        elif raw[-1] in CLOSERS or raw[-1] in ".,;:!?\\*":
            raw = raw[:-1]
        else:
            return raw

    return raw


def _domain_note(line: str, raw: str, domain: str, start: int, end: int) -> str | None:
    """Explain why an undefanged domain is doubtful, or return None."""

    suffix = tld(domain)
    labels = domain.split(".")
    before = line[start - 1] if start else ""

    if suffix in FILE_TLDS:
        return "looks like a file name"

    if before in {"/", "\\"} and line[max(0, start - 2) : start] != "//":
        return "part of a path"

    if (
        line[end : end + 1] == "("
        or suffix == "name"
        or labels[0] in CODE_ROOTS
        or (len(labels) == 2 and (suffix in CODE_TLDS or len(labels[0]) == 1 and len(suffix) > 5))
    ):
        return "looks like code"

    if domain in PLATFORM_NAMES:
        return "platform name"

    if labels[0] in {"com", "org", "net"}:
        return "looks like a package name"

    if DETECTION_NAME_RE.match(raw):
        return "looks like a detection name"

    if suffix.startswith("xn--") and suffix not in COUNTRY_IDN_TLDS:
        return "missing space between sentences"

    if len(labels) == 2 and re.search(r"\.[A-Z][a-z]+$", raw):
        return "missing space between sentences"

    return None


def _urls(line: str) -> Iterator[_Match]:
    for match in URL_RE.finditer(line):
        raw = _trim_url(match.group())
        url = normalize_url(refang(raw))

        if url is None:
            continue

        host = url.split("://", 1)[1].split("/", 1)[0].rpartition("@")[2]
        name = host.split(":", 1)[0]
        public = host.startswith("[") or ip_version(name) or tld(name) in known_tlds()
        note = None if public or _is_defanged(raw) else "internal host name"
        yield _Match("url", url, match.start(), match.start() + len(raw), note)


def _emails(line: str) -> Iterator[_Match]:
    for match in EMAIL_RE.finditer(line):
        email = normalize_email(refang(match.group()))

        if email and tld(email) in known_tlds():
            yield _Match("email", email, *match.span())


def _hashes(line: str) -> Iterator[_Match]:
    for match in HASH_RE.finditer(line):
        if kind := hash_type(match.group()):
            yield _Match(kind, match.group().lower(), *match.span())


def _ipv6(line: str) -> Iterator[_Match]:
    for match in IPV6_RE.finditer(line):
        result = normalize_ioc(match.group())

        if result.type != "ipv6" or result.normalized == "::":
            continue

        plain_word = not _is_defanged(match.group()) and not re.search(r"\d", match.group())
        note = "looks like code" if plain_word else None
        yield _Match("ipv6", result.normalized, *match.span(), note)


def _ipv4(line: str) -> Iterator[_Match]:
    for match in IPV4_RE.finditer(line):
        value = refang(match.group())

        if len(value) > 15 or ip_version(value) != 4:
            continue

        note = None

        if not _is_defanged(match.group()):
            before = line[max(0, match.start() - 24) : match.start()]

            if ip_address(value).is_unspecified:
                note = "unspecified address"
            elif VERSION_BEFORE_RE.search(before) or value.endswith(".0.0.0"):
                note = "looks like a version number"

        yield _Match("ipv4", value, *match.span(), note)


def _domains(line: str) -> Iterator[_Match]:
    for match in DOMAIN_RE.finditer(line):
        raw = match.group().rstrip("-_")
        live = refang(raw)
        domain = ascii_domain(live) if len(live) <= 253 else None

        if domain is None:
            continue

        start, end, suffix = match.start(), match.start() + len(raw), tld(domain)

        if _is_defanged(raw):
            # Brackets are deliberate, so alternative roots such as .bazar are accepted.
            # A lone backslash may be a path or a regular expression and proves less.
            deliberate = not re.search(r"\\\.|_", raw) and suffix not in FILE_EXTENSIONS

            if suffix in known_tlds() or deliberate:
                yield _Match("domain", domain, start, end)
        elif suffix in known_tlds():
            note = _domain_note(line, raw, domain, start, end)

            # "<hash>.zip" is a sample named after its hash; "<hash>.evil.com" is a host.
            if note is None or HASH_RE.search(raw) is None:
                yield _Match("domain", domain, start, end, note)


def _is_defanged(raw: str) -> bool:
    return refang(raw).lower() != raw.lower()


FINDERS = (_urls, _emails, _domains, _hashes, _ipv6, _ipv4)


def _line_matches(line: str) -> list[_Match]:
    """Run finders from the most to the least specific; a taken character stays taken."""

    taken = bytearray(len(line))
    accepted: list[_Match] = []

    for finder in FINDERS:
        for match in finder(line):
            if any(taken[match.start : match.end]):
                continue

            taken[match.start : match.end] = b"\x01" * (match.end - match.start)
            accepted.append(match)

    return sorted(accepted, key=lambda item: item.start)


def build_context(line: str, start: int, end: int, radius: int) -> str:
    left, right = max(0, start - radius), min(len(line), end + radius)
    return ("..." if left else "") + line[left:right] + ("..." if right < len(line) else "")


def deduplicate(items: list[ExtractedIOC]) -> list[ExtractedIOC]:
    """Merge by (type, normalized) and keep every location.

    One confident occurrence is enough to make the merged indicator confident.
    """

    groups: dict[tuple[str, str], list[ExtractedIOC]] = {}

    for item in items:
        groups.setdefault((item.type, item.normalized), []).append(item)

    return [
        replace(
            group[0],
            locations=tuple(place for item in group for place in item.locations),
            note=None if any(item.note is None for item in group) else group[0].note,
        )
        for group in groups.values()
    ]


def extract_iocs(
    text: str,
    *,
    unique: bool = True,
    include_ambiguous: bool = False,
    context_radius: int = 40,
) -> list[ExtractedIOC]:
    """Return indicators in reading order."""

    if context_radius < 0:
        raise ValueError("context_radius must not be negative")

    found = [
        ExtractedIOC(
            type=match.type,
            normalized=match.normalized,
            locations=(
                Location(
                    raw=line[match.start : match.end],
                    line=number,
                    start=match.start,
                    end=match.end,
                    context=build_context(line, match.start, match.end, context_radius),
                ),
            ),
            note=match.note,
        )
        for number, line in enumerate(text.splitlines(), start=1)
        for match in _line_matches(line)
    ]

    if unique:
        found = deduplicate(found)

    return [item for item in found if include_ambiguous or not item.ambiguous]
