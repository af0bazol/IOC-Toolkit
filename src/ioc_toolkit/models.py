from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class CheckedIOC:
    """Result of validating and normalizing one value."""

    raw: str
    type: str
    normalized: str
    valid: bool
    reason: str | None = None


@dataclass(frozen=True, slots=True)
class Location:
    """One occurrence: one-based line, zero-based half-open span."""

    raw: str
    line: int
    start: int
    end: int
    context: str


@dataclass(frozen=True, slots=True)
class ExtractedIOC:
    """One indicator with every place it was found.

    ``note`` explains why the match is ambiguous; ``None`` means a confident match.
    """

    type: str
    normalized: str
    locations: tuple[Location, ...]
    note: str | None = None

    @property
    def raw(self) -> str:
        return self.locations[0].raw

    @property
    def line(self) -> int:
        return self.locations[0].line

    @property
    def count(self) -> int:
        return len(self.locations)

    @property
    def ambiguous(self) -> bool:
        return self.note is not None
