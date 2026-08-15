from dataclasses import replace

from .models import ExtractedIOC


def build_context(line: str, start: int, end: int, radius: int = 40) -> str:
    """Return the match with at most ``radius`` source characters on each side."""

    if radius < 0:
        raise ValueError("radius must not be negative")

    if start < 0 or end < start or end > len(line):
        raise ValueError("start/end must describe a valid span inside line")

    left = max(0, start - radius)
    right = min(len(line), end + radius)
    prefix = "..." if left > 0 else ""
    suffix = "..." if right < len(line) else ""
    return f"{prefix}{line[left:right]}{suffix}"


def spans_overlap(first_start: int, first_end: int, second_start: int, second_end: int) -> bool:
    """Return True when two zero-based half-open spans intersect."""

    return first_start < second_end and second_start < first_end


def deduplicate_iocs(items: list[ExtractedIOC]) -> list[ExtractedIOC]:
    """Deduplicate by (type, normalized) while retaining every occurrence."""

    positions: dict[tuple[str, str], int] = {}
    deduplicated: list[ExtractedIOC] = []

    for item in items:
        key = (item.type, item.normalized)
        existing_index = positions.get(key)

        if existing_index is None:
            positions[key] = len(deduplicated)
            deduplicated.append(item)
            continue

        existing = deduplicated[existing_index]
        locations = existing.locations + item.locations
        deduplicated[existing_index] = replace(
            existing,
            count=len(locations),
            locations=locations,
        )

    return deduplicated
