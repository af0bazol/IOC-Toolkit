import pytest

from ioc_extractor.context import build_context, deduplicate_iocs, spans_overlap
from ioc_extractor.extractors import extract_iocs
from ioc_extractor.models import ExtractedIOC, Location


def test_build_context_keeps_at_most_radius_on_each_side() -> None:
    line = "0123456789MATCHabcdefghij"

    assert build_context(line, 10, 15, radius=4) == "...6789MATCHabcd..."


@pytest.mark.parametrize(
    ("start", "end", "radius"),
    [(-1, 2, 1), (3, 2, 1), (0, 99, 1), (0, 1, -1)],
)
def test_build_context_rejects_invalid_arguments(start: int, end: int, radius: int) -> None:
    with pytest.raises(ValueError):
        build_context("text", start, end, radius)


@pytest.mark.parametrize(
    ("first", "second", "expected"),
    [
        ((0, 5), (4, 8), True),
        ((0, 5), (5, 8), False),
        ((3, 9), (0, 4), True),
        ((3, 9), (10, 12), False),
    ],
)
def test_spans_overlap(first: tuple[int, int], second: tuple[int, int], expected: bool) -> None:
    assert spans_overlap(*first, *second) is expected


def test_deduplication_preserves_count_and_all_locations() -> None:
    text = "\n".join(
        [
            "First 198.51.100.23",
            "Second 198[.]51[.]100[.]23",
            "Other example[.]invalid",
        ]
    )

    results = extract_iocs(text, deduplicate=True)

    assert len(results) == 2
    assert results[0].normalized == "198.51.100.23"
    assert results[0].count == 2
    assert [location.line for location in results[0].locations] == [1, 2]
    assert [location.raw for location in results[0].locations] == [
        "198.51.100.23",
        "198[.]51[.]100[.]23",
    ]


def test_deduplicate_function_keeps_first_occurrence_order() -> None:
    items = extract_iocs("b.example\na.example\nb.example")
    results = deduplicate_iocs(items)

    assert [item.normalized for item in results] == ["b.example", "a.example"]
    assert [item.count for item in results] == [2, 1]


@pytest.mark.parametrize(
    "changes",
    [
        {"line": 0},
        {"start": -1},
        {"start": 5, "end": 4},
        {"count": 0},
    ],
)
def test_model_rejects_invalid_provenance(changes: dict) -> None:
    values = {
        "raw": "example.invalid",
        "normalized": "example.invalid",
        "type": "domain",
        "line": 1,
        "start": 0,
        "end": 15,
        "context": "example.invalid",
    }
    values.update(changes)

    with pytest.raises(ValueError):
        ExtractedIOC(**values)


def test_model_creates_default_location() -> None:
    result = ExtractedIOC(
        raw="example.invalid",
        normalized="example.invalid",
        type="domain",
        line=2,
        start=4,
        end=19,
        context="See example.invalid now",
    )

    assert result.locations == (
        Location(
            raw="example.invalid",
            line=2,
            start=4,
            end=19,
            context="See example.invalid now",
        ),
    )


def test_model_rejects_count_location_mismatch() -> None:
    location = Location("example.invalid", 1, 0, 15, "example.invalid")

    with pytest.raises(ValueError, match="count must equal"):
        ExtractedIOC(
            raw="example.invalid",
            normalized="example.invalid",
            type="domain",
            line=1,
            start=0,
            end=15,
            context="example.invalid",
            count=2,
            locations=(location,),
        )
