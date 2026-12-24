import pytest

from ioc_toolkit import normalize_ioc


@pytest.mark.parametrize(
    ("value", "kind", "normalized"),
    [
        (" 8.8.8[.]8 ", "ipv4", "8.8.8.8"),
        ("2001:0DB8:0:0::1", "ipv6", "2001:db8::1"),
        ("EXAMPLE.COM.", "domain", "example.com"),
        ("münich.example", "domain", "xn--mnich-kva.example"),
        ("пример[.]рф", "domain", "xn--e1afmkfd.xn--p1ai"),
        ("_dmarc.evil.com", "domain", "_dmarc.evil.com"),
        ("HXXPS://Evil[.]COM:8443/Path?Q=A#F", "url", "https://evil.com:8443/Path?Q=A#F"),
        ("http://paypal.com@Evil.com/x", "url", "http://paypal.com@evil.com/x"),
        ("http://[2001:DB8::1]:80/", "url", "http://[2001:db8::1]:80/"),
        ("User@Evil.com", "email", "User@evil.com"),
        ("A" * 32, "md5", "a" * 32),
        ("B" * 40, "sha1", "b" * 40),
        ("C" * 64, "sha256", "c" * 64),
        ("D" * 128, "sha512", "d" * 128),
    ],
)
def test_valid(value: str, kind: str, normalized: str) -> None:
    result = normalize_ioc(value)
    assert (result.type, result.normalized, result.valid) == (kind, normalized, True)
    assert result.raw == value


@pytest.mark.parametrize(
    "value",
    [
        "",
        "ordinary text",
        "999.999.999.999",
        "1.2.3",
        "localhost",
        "powershell.exe",
        "T1059.004",
        "-example.com",
        "example-.com",
        "example..com",
        "bad_name.com",
        "a" * 33,
        "gopher://example.com",
        "http://",
        "http://exa mple.com/",
        "http://evil.com:99999/",
        "http://[::1",
        "@evil.com",
        "a.com" * 5000,
        "x" * 300 + ".com",
    ],
)
def test_invalid(value: str) -> None:
    result = normalize_ioc(value)
    assert not result.valid
    assert result.reason
