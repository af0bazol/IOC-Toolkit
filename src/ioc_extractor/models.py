from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class NormalizedIOC:
    """Internal validation and normalization result for one candidate."""

    raw: str
    type: str
    normalized: str
    valid: bool
    reason: str | None = None


@dataclass(frozen=True, slots=True)
class Candidate:
    """A validated match on one source line before provenance is attached."""

    raw: str
    type: str
    start: int
    end: int


@dataclass(frozen=True, slots=True)
class Location:
    """One exact occurrence of an IOC in the input."""

    raw: str
    line: int
    start: int
    end: int
    context: str


@dataclass(frozen=True, slots=True)
class ExtractedIOC:
    """Normalized IOC plus its first occurrence and every known location."""

    raw: str
    normalized: str
    type: str
    line: int
    start: int
    end: int
    context: str
    count: int = 1
    locations: tuple[Location, ...] = ()

    def __post_init__(self) -> None:
        if self.line < 1:
            raise ValueError("line must be one-based and greater than zero")

        if self.start < 0 or self.end < self.start:
            raise ValueError("start/end must be a valid zero-based half-open span")

        if self.count < 1:
            raise ValueError("count must be greater than zero")

        if not self.locations:
            location = Location(
                raw=self.raw,
                line=self.line,
                start=self.start,
                end=self.end,
                context=self.context,
            )
            object.__setattr__(self, "locations", (location,))

        if len(self.locations) != self.count:
            raise ValueError("count must equal the number of locations")
