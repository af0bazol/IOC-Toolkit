import csv
import json
import sys
from io import StringIO

import pytest

from ioc_extractor.cli import (
    build_parser,
    create_csv,
    create_json,
    create_table,
    main,
)
from ioc_extractor.extractors import extract_iocs


def test_json_output_defangs_values() -> None:
    results = extract_iocs("https://example.invalid/path")
    data = json.loads(
        create_json(
            results,
            "defang",
            details=True,
        )
    )

    assert data[0]["raw"] == "hxxps[:]//example[.]invalid/path"
    assert data[0]["normalized"] == "hxxps[:]//example[.]invalid/path"
    assert data[0]["locations"][0]["raw"] == ("hxxps[:]//example[.]invalid/path")


def test_csv_output_contains_provenance() -> None:
    results = extract_iocs("198.51.100.23")

    content = create_csv(
        results,
        "unchanged",
        details=True,
    )

    row = next(csv.DictReader(StringIO(content)))

    assert row["type"] == "ipv4"
    assert row["line"] == "1"
    assert row["start"] == "0"
    assert json.loads(row["locations"])[0]["raw"] == "198.51.100.23"


def test_simple_outputs_contain_only_raw_and_normalized() -> None:
    results = extract_iocs("EXAMPLE.INVALID")

    json_data = json.loads(create_json(results, "unchanged"))

    csv_row = next(csv.DictReader(StringIO(create_csv(results, "unchanged"))))

    table = create_table(results, "unchanged")

    assert json_data == [
        {
            "raw": "EXAMPLE.INVALID",
            "normalized": "example.invalid",
        }
    ]

    assert csv_row == {
        "raw": "EXAMPLE.INVALID",
        "normalized": "example.invalid",
    }

    assert "Raw" in table
    assert "Normalized" in table
    assert "Type" not in table
    assert "Location" not in table
    assert "Count" not in table


def test_detailed_table_contains_metadata_columns() -> None:
    content = create_table(
        extract_iocs("example.invalid"),
        "defang",
        details=True,
    )

    assert "Type" in content
    assert "Location" in content
    assert "Count" in content


def test_invalid_display_mode_is_rejected() -> None:
    with pytest.raises(
        ValueError,
        match="Unsupported output mode",
    ):
        create_json(
            extract_iocs("example.invalid"),
            "unsafe",
        )


def test_parser_rejects_negative_context_radius() -> None:
    parser = build_parser()

    with pytest.raises(SystemExit):
        parser.parse_args(
            [
                "--context-radius",
                "-1",
            ]
        )


def test_cli_reads_file_and_writes_deduplicated_json(
    tmp_path,
    monkeypatch,
) -> None:
    input_file = tmp_path / "report.txt"
    output_file = tmp_path / "result.json"

    input_file.write_text(
        "198.51.100.23\n198[.]51[.]100[.]23\n",
        encoding="utf-8",
    )

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "ioc-extract",
            str(input_file),
            "--output",
            str(output_file),
            "--format",
            "json",
            "--deduplicate",
            "--defang",
            "--details",
        ],
    )

    assert main() == 0

    data = json.loads(output_file.read_text(encoding="utf-8"))

    assert len(data) == 1
    assert data[0]["count"] == 2
    assert data[0]["normalized"] == "198[.]51[.]100[.]23"


def test_cli_refang_is_explicit_and_prints_warning(
    monkeypatch,
    capsys,
) -> None:
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "ioc-extract",
            "--format",
            "json",
            "--refang",
        ],
    )

    monkeypatch.setattr(
        sys,
        "stdin",
        StringIO("hxxps[:]//example[.]invalid\n"),
    )

    assert main() == 0

    captured = capsys.readouterr()

    assert "https://example.invalid" in captured.out
    assert "WARNING: refanged output" in captured.err


def test_cli_missing_input_returns_two(
    monkeypatch,
    capsys,
) -> None:
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "ioc-extract",
            "missing-file.txt",
        ],
    )

    assert main() == 2
    assert "Failed to read input" in capsys.readouterr().err


def test_cli_output_write_error_returns_two(
    tmp_path,
    monkeypatch,
    capsys,
) -> None:
    input_file = tmp_path / "input.txt"

    input_file.write_text(
        "198.51.100.23\n",
        encoding="utf-8",
    )

    output_file = tmp_path / "missing-directory" / "output.json"

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "ioc-extract",
            str(input_file),
            "--output",
            str(output_file),
            "--format",
            "json",
        ],
    )

    assert main() == 2
    assert "Failed to write output" in capsys.readouterr().err
