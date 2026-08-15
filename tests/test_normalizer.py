import pytest

from ioc_extractor.normalizer import (
    classify_ioc,
    hash_type,
    is_domain,
    is_ipv4,
    is_ipv6,
    is_url,
    normalize_domain,
    normalize_hash,
    normalize_ioc,
    normalize_ipv4,
    normalize_ipv6,
    normalize_url,
)


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("198.51.100.23", True),
        (" 192.0.2.44 ", True),
        ("999.999.999.999", False),
        ("2001:db8::5", False),
        ("not-an-address", False),
    ],
)
def test_is_ipv4(value: str, expected: bool) -> None:
    assert is_ipv4(value) is expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("2001:db8::5", True),
        (" 2001:db8:1::10 ", True),
        ("2001:db8::zz", False),
        ("198.51.100.23", False),
    ],
)
def test_is_ipv6(value: str, expected: bool) -> None:
    assert is_ipv6(value) is expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("d41d8cd98f00b204e9800998ecf8427e", "md5"),
        ("da39a3ee5e6b4b0d3255bfef95601890afd80709", "sha1"),
        (
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "sha256",
        ),
        ("", None),
        ("abc", None),
        ("g" * 32, None),
    ],
)
def test_hash_type(value: str, expected: str | None) -> None:
    assert hash_type(value) == expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("example.invalid", True),
        ("EXAMPLE.INVALID.", True),
        ("münich.example", True),
        ("", False),
        ("localhost", False),
        ("example .invalid", False),
        ("10.2.3", False),
        ("example..invalid", False),
        ("-example.invalid", False),
        ("example-.invalid", False),
        ("exam_ple.invalid", False),
        (f"{'a' * 64}.invalid", False),
        (".".join(["a" * 63] * 4), False),
        ("\ud800.invalid", False),
    ],
)
def test_is_domain(value: str, expected: bool) -> None:
    assert is_domain(value) is expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("https://example.invalid/path", True),
        ("HTTP://198.51.100.23:8080/a", True),
        ("https://[2001:db8::5]/", True),
        ("", False),
        ("https://example.invalid/a b", False),
        ("ftp://example.invalid/file", False),
        ("https:///missing-host", False),
        ("https://example.invalid:bad/path", False),
        ("https://[invalid]/path", False),
    ],
)
def test_is_url(value: str, expected: bool) -> None:
    assert is_url(value) is expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("198.51.100.23", "ipv4"),
        ("2001:db8::5", "ipv6"),
        ("example.invalid", "domain"),
        ("https://example.invalid/a", "url"),
        ("d41d8cd98f00b204e9800998ecf8427e", "md5"),
        ("da39a3ee5e6b4b0d3255bfef95601890afd80709", "sha1"),
        ("0" * 64, "sha256"),
        ("ordinary text", None),
    ],
)
def test_classify_ioc(value: str, expected: str | None) -> None:
    assert classify_ioc(value) == expected


def test_individual_normalizers() -> None:
    assert normalize_ipv4(" 198.51.100.23 ") == "198.51.100.23"
    assert normalize_ipv6("2001:0db8:0:0:0:0:0:5") == "2001:db8::5"
    assert normalize_domain(" MÜNICH.EXAMPLE. ") == "xn--mnich-kva.example"
    assert normalize_hash(" D41D8CD98F00B204E9800998ECF8427E ") == (
        "d41d8cd98f00b204e9800998ecf8427e"
    )


def test_normalize_url_preserves_non_host_components() -> None:
    assert normalize_url("HTTPS://MÜNICH.EXAMPLE:8443/A?Q=1#Part") == (
        "https://xn--mnich-kva.example:8443/A?Q=1#Part"
    )


def test_normalize_url_keeps_brackets_around_ipv6_host() -> None:
    assert normalize_url("HTTP://[2001:0DB8::5]:8080/path") == ("http://[2001:db8::5]:8080/path")


@pytest.mark.parametrize(
    ("value", "expected_type", "expected_normalized"),
    [
        ("198.51.100.23", "ipv4", "198.51.100.23"),
        ("2001:0db8::5", "ipv6", "2001:db8::5"),
        ("MÜNICH.EXAMPLE.", "domain", "xn--mnich-kva.example"),
        (
            "HTTPS://EXAMPLE.INVALID/Path",
            "url",
            "https://example.invalid/Path",
        ),
        (
            "D41D8CD98F00B204E9800998ECF8427E",
            "md5",
            "d41d8cd98f00b204e9800998ecf8427e",
        ),
    ],
)
def test_normalize_ioc_valid_values(
    value: str,
    expected_type: str,
    expected_normalized: str,
) -> None:
    result = normalize_ioc(value)

    assert result.raw == value
    assert result.type == expected_type
    assert result.normalized == expected_normalized
    assert result.valid is True
    assert result.reason is None


def test_normalize_ioc_invalid_value_returns_reason() -> None:
    result = normalize_ioc(" ordinary text ")

    assert result.raw == " ordinary text "
    assert result.type == "unknown"
    assert result.normalized == "ordinary text"
    assert result.valid is False
    assert result.reason == "Unable to determine IOC type"
