import json
from collections import Counter
from pathlib import Path

from ioc_extractor.extractors import extract_iocs

ROOT = Path(__file__).resolve().parents[1]
REPORT_PATH = ROOT / "samples" / "report.txt"
EXPECTED_PATH = ROOT / "samples" / "expected.json"


def expected_occurrences(records: list[dict]) -> Counter[tuple[str, str, int]]:
    occurrences: Counter[tuple[str, str, int]] = Counter()

    for record in records:
        for line in record["lines"]:
            occurrences[(record["type"], record["normalized"], line)] += 1

    return occurrences


def predicted_occurrences(report: str) -> Counter[tuple[str, str, int]]:
    occurrences: Counter[tuple[str, str, int]] = Counter()

    for result in extract_iocs(report):
        occurrences[(result.type, result.normalized, result.line)] += 1

    return occurrences


def percentage(numerator: int, denominator: int) -> float:
    return 100.0 if denominator == 0 else numerator / denominator * 100


def main() -> int:
    report = REPORT_PATH.read_text(encoding="utf-8")
    expected_records = json.loads(EXPECTED_PATH.read_text(encoding="utf-8"))
    expected = expected_occurrences(expected_records)
    predicted = predicted_occurrences(report)
    true_positive = sum((predicted & expected).values())
    false_positive = predicted - expected
    false_negative = expected - predicted
    precision = percentage(true_positive, sum(predicted.values()))
    recall = percentage(true_positive, sum(expected.values()))

    print(f"Expected occurrences: {sum(expected.values())}")
    print(f"Predicted occurrences: {sum(predicted.values())}")
    print(f"True positives: {true_positive}")
    print(f"False positives: {sum(false_positive.values())}")
    print(f"False negatives: {sum(false_negative.values())}")
    print(f"Precision: {precision:.1f}%")
    print(f"Recall: {recall:.1f}%")

    if false_positive:
        print(f"False-positive details: {list(false_positive.elements())}")

    if false_negative:
        print(f"False-negative details: {list(false_negative.elements())}")

    return 0 if not false_positive and not false_negative else 1


if __name__ == "__main__":
    raise SystemExit(main())
