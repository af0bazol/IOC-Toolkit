"""Convert indicators between live and defanged notation. Text only, no network."""

import re

# Longer alternatives go first, so "[.]" is never read as "[." followed by "]".
DOT = r"(?:\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)|\{dot\}|\[\.|\.\]|\\\.|\.)"
COLON = r"(?:\[:\]|:)"
AT = r"(?:\[@\]|\(@\)|\[at\]|\(at\)|@)"
SCHEME = r"(?:https?|hxxps?|ftps?|fxps?)"
SCHEME_SEPARATOR = r"(?:\[://\]|\[:\]\[//\]|\[:\]//|:\[//\]|://)"

_DOT_RE = re.compile(DOT, re.IGNORECASE)
_AT_RE = re.compile(AT, re.IGNORECASE)
_SCHEME_RE = re.compile(rf"(?<!\w)({SCHEME}){SCHEME_SEPARATOR}", re.IGNORECASE)
_INNER_DOT_RE = re.compile(r"(?<=\w)\.(?=\w)")
_INNER_AT_RE = re.compile(r"(?<=\w)@(?=\w)")

_LIVE_SCHEME = {"hxxp": "http", "hxxps": "https", "fxp": "ftp", "fxps": "ftps"}
_SAFE_SCHEME = {live: safe for safe, live in _LIVE_SCHEME.items()}


def refang(value: str) -> str:
    """Return ordinary syntax for one defanged indicator."""

    def live(match: re.Match[str]) -> str:
        scheme = match.group(1).lower()
        return f"{_LIVE_SCHEME.get(scheme, scheme)}://"

    result = _SCHEME_RE.sub(live, value)
    result = _DOT_RE.sub(".", result)
    result = result.replace("[:]", ":")
    return _AT_RE.sub("@", result)


def _safe_scheme(match: re.Match[str]) -> str:
    scheme = match.group(1).lower()
    return f"{_SAFE_SCHEME.get(scheme, scheme)}[:]//"


def defang(value: str) -> str:
    """Return a stable, non-clickable form of one indicator. Idempotent."""

    scheme, separator, rest = refang(value).partition("://")

    if separator:
        prefix = f"{_SAFE_SCHEME.get(scheme.lower(), scheme)}[:]//"
    else:
        prefix, rest = "", scheme

    return prefix + rest.replace(":", "[:]").replace(".", "[.]").replace("@", "[@]")


def defang_text(text: str) -> str:
    """Make every link, host and address inside free text non-clickable. Idempotent.

    Works on the surrounding context of an indicator, where neighbouring indicators may be
    cut in half. It deliberately over-escapes ("10.2.3" becomes "10[.]2[.]3").
    """

    result = _SCHEME_RE.sub(_safe_scheme, text)
    result = _INNER_DOT_RE.sub("[.]", result)
    return _INNER_AT_RE.sub("[@]", result)
