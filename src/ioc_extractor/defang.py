import re

DEFANGED_DOT_PATTERN = re.compile(r"\[\.\]|\(\.\)")
DEFANGED_COLON_PATTERN = re.compile(r"\[:\]")
DEFANGED_HTTPS_PATTERN = re.compile(r"\bhxxps://", re.IGNORECASE)
DEFANGED_HTTP_PATTERN = re.compile(r"\bhxxp://", re.IGNORECASE)
HTTPS_PATTERN = re.compile(r"\bhttps://", re.IGNORECASE)
HTTP_PATTERN = re.compile(r"\bhttp://", re.IGNORECASE)


def refang(value: str) -> str:
    """Convert supported defanged notation back to ordinary syntax.

    This function only changes text. It never opens a URL or performs a network request.
    """

    result = DEFANGED_DOT_PATTERN.sub(".", value)
    result = DEFANGED_COLON_PATTERN.sub(":", result)
    result = DEFANGED_HTTPS_PATTERN.sub("https://", result)
    return DEFANGED_HTTP_PATTERN.sub("http://", result)


def defang(value: str) -> str:
    """Return a stable, non-clickable representation of an IOC."""

    result = refang(value)
    result = HTTPS_PATTERN.sub("hxxps://", result)
    result = HTTP_PATTERN.sub("hxxp://", result)
    result = result.replace(":", "[:]")
    return result.replace(".", "[.]")
