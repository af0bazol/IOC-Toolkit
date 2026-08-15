import pytest

from ioc_extractor.extractors import (
    extract_domains,
    extract_hashes,
    extract_iocs,
    extract_ipv4,
    extract_ipv6,
    extract_urls,
)


@pytest.mark.parametrize(
    ("extractor", "line", "expected_raw", "expected_type"),
    [
        (extract_ipv4, "Source 198[.]51[.]100[.]23 observed", "198[.]51[.]100[.]23", "ipv4"),
        (extract_ipv6, "Source 2001[:]db8[:][:]5 observed", "2001[:]db8[:][:]5", "ipv6"),
        (
            extract_hashes,
            "MD5 d41d8cd98f00b204e9800998ecf8427e",
            "d41d8cd98f00b204e9800998ecf8427e",
            "md5",
        ),
        (
            extract_domains,
            "Host portal[.]example[.]invalid",
            "portal[.]example[.]invalid",
            "domain",
        ),
        (
            extract_urls,
            "Visit hxxps[:]//portal[.]example[.]invalid/login",
            "hxxps[:]//portal[.]example[.]invalid/login",
            "url",
        ),
    ],
)
def test_per_type_extractors(extractor, line: str, expected_raw: str, expected_type: str) -> None:
    candidates = extractor(line)

    assert len(candidates) == 1
    assert candidates[0].raw == expected_raw
    assert candidates[0].type == expected_type


@pytest.mark.parametrize(
    "suffix",
    [".", ",", ";", "!", "?", ")", ">", "}"],
)
def test_url_extractor_removes_trailing_punctuation(suffix: str) -> None:
    value = "hxxps[:]//example[.]invalid/path"
    candidates = extract_urls(f"Indicator: {value}{suffix}")

    assert [candidate.raw for candidate in candidates] == [value]


def test_url_with_ipv6_host_keeps_required_closing_bracket() -> None:
    candidates = extract_urls("Endpoint https://[2001:db8::5]")

    assert [candidate.raw for candidate in candidates] == ["https://[2001:db8::5]"]


def test_url_with_ipv6_host_removes_unbalanced_path_bracket() -> None:
    candidates = extract_urls("Endpoint https://[2001:db8::5]/path]")

    assert [candidate.raw for candidate in candidates] == ["https://[2001:db8::5]/path"]


def test_malformed_bracketed_url_is_rejected() -> None:
    assert extract_urls("Endpoint https://[invalid]") == []


def test_url_extractor_removes_non_ipv6_closing_bracket() -> None:
    candidates = extract_urls("Endpoint https://example.invalid/path]")

    assert [candidate.raw for candidate in candidates] == ["https://example.invalid/path"]


def test_defanged_ipv4_allows_sentence_period() -> None:
    candidates = extract_ipv4("Source 198[.]51[.]100[.]23.")

    assert [candidate.raw for candidate in candidates] == ["198[.]51[.]100[.]23"]


def test_orchestrator_extracts_normalizes_and_preserves_line_numbers() -> None:
    text = "\n".join(
        [
            "Version 10.2.3 was installed.",
            "Source 198[.]51[.]100[.]23 contacted the host.",
            "URL hxxps[:]//EXAMPLE[.]INVALID/Login was recorded.",
            "Hash D41D8CD98F00B204E9800998ECF8427E was attached.",
        ]
    )

    results = extract_iocs(text)

    assert [(item.type, item.normalized, item.line) for item in results] == [
        ("ipv4", "198.51.100.23", 2),
        ("url", "https://example.invalid/Login", 3),
        ("md5", "d41d8cd98f00b204e9800998ecf8427e", 4),
    ]


def test_url_prevents_nested_domain_and_ip_matches() -> None:
    text = "hxxp[:]//198[.]51[.]100[.]23/path and hxxps[:]//example[.]invalid/a"

    results = extract_iocs(text)

    assert [item.type for item in results] == ["url", "url"]


@pytest.mark.parametrize(
    "text",
    [
        "Software version 10.2.3 is not an address.",
        "The value 999.999.999.999 is invalid.",
        "A single label example is not a domain.",
    ],
)
def test_false_candidates_are_rejected(text: str) -> None:
    assert extract_iocs(text) == []


def test_unsupported_url_scheme_still_yields_its_valid_domain() -> None:
    results = extract_iocs("The ftp://example.invalid scheme is out of URL scope.")

    assert [(item.type, item.normalized) for item in results] == [("domain", "example.invalid")]


def test_context_contains_match_and_requested_neighbors() -> None:
    result = extract_iocs("prefix-198.51.100.23-suffix", context_radius=3)[0]

    assert result.context == "...ix-198.51.100.23-su..."


def test_negative_context_radius_is_rejected() -> None:
    with pytest.raises(ValueError, match="context_radius"):
        extract_iocs("198.51.100.23", context_radius=-1)
