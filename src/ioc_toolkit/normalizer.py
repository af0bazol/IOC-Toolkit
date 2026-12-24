"""Validate and normalize single values. Standard library only, no DNS."""

import ipaddress
import re
from functools import cache
from importlib.resources import files
from urllib.parse import urlsplit, urlunsplit

from .defang import refang
from .models import CheckedIOC

MAX_LENGTH = 8192
HASH_TYPES = {32: "md5", 40: "sha1", 64: "sha256", 128: "sha512"}
URL_SCHEMES = {"http", "https", "ftp", "ftps"}
# Not in the IANA root zone, but legitimate in reports and documentation.
SPECIAL_TLDS = {"onion", "example", "invalid", "test"}

_HEX_RE = re.compile(r"[0-9a-f]+", re.IGNORECASE)
_LABEL_RE = re.compile(r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?")
_TLD_RE = re.compile(r"[a-z]{2,63}|xn--[a-z0-9-]{1,59}")
_LOCAL_PART_RE = re.compile(r"[\w%+-]+(?:\.[\w%+-]+)*")


@cache
def known_tlds() -> frozenset[str]:
    """IANA top-level domains bundled with the package, plus reserved names."""

    text = files("ioc_toolkit").joinpath("data/tlds.txt").read_text(encoding="ascii")
    listed = {line.strip().lower() for line in text.splitlines() if not line.startswith("#")}
    return frozenset(listed | SPECIAL_TLDS)


def ip_version(value: str) -> int | None:
    try:
        return ipaddress.ip_address(value).version
    except ValueError:
        return None


def hash_type(value: str) -> str | None:
    if _HEX_RE.fullmatch(value) is None:
        return None

    return HASH_TYPES.get(len(value))


def ascii_domain(value: str) -> str | None:
    """Return the lowercase ASCII form of a syntactically valid domain, otherwise None."""

    cleaned = value.removesuffix(".").lower()

    if not 3 < len(cleaned) <= 253 or "." not in cleaned:
        return None

    try:
        encoded = cleaned if cleaned.isascii() else cleaned.encode("idna").decode("ascii")
    except UnicodeError:
        return None

    labels = encoded.split(".")

    if len(encoded) > 253 or any(_LABEL_RE.fullmatch(label) is None for label in labels):
        return None

    # Underscores are real in subdomains (_dmarc, DGA names), but cannot be registered.
    if _TLD_RE.fullmatch(labels[-1]) is None or "_" in labels[-2]:
        return None

    return encoded


def tld(domain: str) -> str:
    return domain.rpartition(".")[2]


def normalize_url(value: str) -> str | None:
    """Lowercase scheme and host. Path, query, port and credentials are evidence: keep them."""

    if any(character.isspace() for character in value):
        return None

    try:
        parsed = urlsplit(value)
        port = parsed.port
        host = parsed.hostname
    except ValueError:
        return None

    if parsed.scheme not in URL_SCHEMES or not host:
        return None

    version = ip_version(host)

    if version == 6:
        host = f"[{ipaddress.ip_address(host).compressed}]"
    elif version is None:
        host = ascii_domain(host)

        if host is None:
            return None

    credentials, separator, _ = parsed.netloc.rpartition("@")
    netloc = credentials + separator + host + (f":{port}" if port is not None else "")
    return urlunsplit((parsed.scheme, netloc, parsed.path, parsed.query, parsed.fragment))


def normalize_email(value: str) -> str | None:
    local, separator, host = value.rpartition("@")
    domain = ascii_domain(host)

    if not separator or domain is None or _LOCAL_PART_RE.fullmatch(local) is None:
        return None

    return f"{local}@{domain}"


def normalize_ioc(value: str) -> CheckedIOC:
    """Classify one live or defanged value and return its canonical form."""

    cleaned = refang(value.strip())

    def ok(kind: str, normalized: str) -> CheckedIOC:
        return CheckedIOC(value, kind, normalized, True)

    def bad(reason: str) -> CheckedIOC:
        return CheckedIOC(value, "unknown", cleaned, False, reason)

    if len(cleaned) > MAX_LENGTH:
        return bad("value is too long")

    if version := ip_version(cleaned):
        return ok(f"ipv{version}", ipaddress.ip_address(cleaned).compressed)

    if kind := hash_type(cleaned):
        return ok(kind, cleaned.lower())

    if "://" in cleaned:
        url = normalize_url(cleaned)
        return ok("url", url) if url else bad("malformed or unsupported URL")

    if "@" in cleaned:
        email = normalize_email(cleaned)
        return ok("email", email) if email else bad("malformed e-mail address")

    domain = ascii_domain(cleaned)

    if domain is None:
        return bad("not a supported indicator")

    if tld(domain) not in known_tlds():
        return bad(f"unknown top-level domain: {tld(domain)}")

    return ok("domain", domain)
