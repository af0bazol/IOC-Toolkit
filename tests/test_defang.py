import pytest

from ioc_extractor.defang import defang, refang


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("hxxp[:]//example[.]invalid/path", "http://example.invalid/path"),
        ("hxxps://example(.)invalid", "https://example.invalid"),
        ("198[.]51[.]100[.]23", "198.51.100.23"),
        ("2001[:]db8[:][:]5", "2001:db8::5"),
        ("ordinary text", "ordinary text"),
    ],
)
def test_refang_supported_notation(value: str, expected: str) -> None:
    assert refang(value) == expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (
            "https://example.invalid:443/a.b",
            "hxxps[:]//example[.]invalid[:]443/a[.]b",
        ),
        ("198.51.100.23", "198[.]51[.]100[.]23"),
        ("2001:db8::5", "2001[:]db8[:][:]5"),
        (
            "D41D8CD98F00B204E9800998ECF8427E",
            "D41D8CD98F00B204E9800998ECF8427E",
        ),
    ],
)
def test_defang(value: str, expected: str) -> None:
    assert defang(value) == expected


@pytest.mark.parametrize(
    "value",
    [
        "https://example.invalid/path",
        "hxxps[:]//example[.]invalid/path",
        "198.51.100.23",
        "198[.]51[.]100[.]23",
        "2001:db8::5",
    ],
)
def test_defang_is_idempotent(value: str) -> None:
    assert defang(defang(value)) == defang(value)


@pytest.mark.parametrize(
    "value",
    [
        "https://example.invalid/path",
        "198.51.100.23",
        "2001:db8::5",
        "example.invalid",
    ],
)
def test_defang_refang_round_trip(value: str) -> None:
    assert refang(defang(value)) == value
