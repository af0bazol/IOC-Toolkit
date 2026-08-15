import ipaddress
import re
import string
from urllib.parse import urlsplit, urlunsplit

from .models import NormalizedIOC

DOMAIN_LABEL_PATTERN = re.compile(r"^[a-z0-9-]+$")
HASH_TYPES = {
    32: "md5",
    40: "sha1",
    64: "sha256",
}


def is_ipv4(value: str) -> bool:
    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError:
        return False

    return address.version == 4


def is_ipv6(value: str) -> bool:
    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError:
        return False

    return address.version == 6


def hash_type(value: str) -> str | None:
    cleaned = value.strip()

    if not cleaned:
        return None

    if not all(character in string.hexdigits for character in cleaned):
        return None

    return HASH_TYPES.get(len(cleaned))


def is_domain(value: str) -> bool:
    cleaned = value.strip().lower().rstrip(".")

    if not cleaned or "." not in cleaned or any(character.isspace() for character in cleaned):
        return False

    try:
        ascii_domain = cleaned.encode("idna").decode("ascii")
    except UnicodeError:
        return False

    if len(ascii_domain) > 253:
        return False

    labels = ascii_domain.split(".")

    if all(label.isdigit() for label in labels):
        return False

    for label in labels:
        if not 1 <= len(label) <= 63:
            return False

        if label.startswith("-") or label.endswith("-"):
            return False

        if DOMAIN_LABEL_PATTERN.fullmatch(label) is None:
            return False

    return True


def is_url(value: str) -> bool:
    cleaned = value.strip()

    if not cleaned or any(character.isspace() for character in cleaned):
        return False

    try:
        parsed = urlsplit(cleaned)
        _ = parsed.port
    except ValueError:
        return False

    if parsed.scheme.lower() not in {"http", "https"}:
        return False

    if parsed.hostname is None:
        return False

    return is_ipv4(parsed.hostname) or is_ipv6(parsed.hostname) or is_domain(parsed.hostname)


def classify_ioc(value: str) -> str | None:
    if is_ipv4(value):
        return "ipv4"

    if is_ipv6(value):
        return "ipv6"

    detected_hash_type = hash_type(value)

    if detected_hash_type is not None:
        return detected_hash_type

    if is_url(value):
        return "url"

    if is_domain(value):
        return "domain"

    return None


def normalize_ipv4(value: str) -> str:
    return str(ipaddress.ip_address(value.strip()))


def normalize_ipv6(value: str) -> str:
    return ipaddress.ip_address(value.strip()).compressed


def normalize_domain(value: str) -> str:
    cleaned = value.strip().lower().rstrip(".")
    return cleaned.encode("idna").decode("ascii")


def normalize_hash(value: str) -> str:
    return value.strip().lower()


def normalize_url(value: str) -> str:
    parsed = urlsplit(value.strip())
    scheme = parsed.scheme.lower()
    hostname = parsed.hostname or ""

    if ":" in hostname:
        hostname = f"[{normalize_ipv6(hostname)}]"
    else:
        hostname = normalize_domain(hostname)

    netloc = hostname

    if parsed.port is not None:
        netloc += f":{parsed.port}"

    return urlunsplit(
        (
            scheme,
            netloc,
            parsed.path,
            parsed.query,
            parsed.fragment,
        )
    )


def normalize_ioc(value: str) -> NormalizedIOC:
    raw = value
    cleaned = value.strip()
    ioc_type = classify_ioc(cleaned)

    if ioc_type is None:
        return NormalizedIOC(
            raw=raw,
            type="unknown",
            normalized=cleaned,
            valid=False,
            reason="Unable to determine IOC type",
        )

    if ioc_type == "ipv4":
        normalized = normalize_ipv4(cleaned)
    elif ioc_type == "ipv6":
        normalized = normalize_ipv6(cleaned)
    elif ioc_type == "domain":
        normalized = normalize_domain(cleaned)
    elif ioc_type == "url":
        normalized = normalize_url(cleaned)
    else:
        normalized = normalize_hash(cleaned)

    return NormalizedIOC(
        raw=raw,
        type=ioc_type,
        normalized=normalized,
        valid=True,
        reason=None,
    )
