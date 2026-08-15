import argparse
import csv
import json
import sys
from dataclasses import asdict
from io import StringIO
from pathlib import Path
from typing import TextIO

from .defang import defang, refang
from .extractors import extract_iocs
from .models import ExtractedIOC

OUTPUT_MODES = {"unchanged", "defang", "refang"}


def read_input(input_path: str) -> str:
    """Read UTF-8 text from a file or standard input."""

    if input_path == "-":
        return sys.stdin.read()

    return Path(input_path).read_text(encoding="utf-8")


def write_output(output_path: str, content: str) -> None:
    """Write UTF-8 text to a file or standard output."""

    if output_path == "-":
        print(content)
        return

    Path(output_path).write_text(f"{content}\n", encoding="utf-8")


def _display_value(value: str, mode: str) -> str:
    if mode not in OUTPUT_MODES:
        raise ValueError(f"Unsupported output mode: {mode}")

    if mode == "defang":
        return defang(value)

    if mode == "refang":
        return refang(value)

    return value


def result_to_dict(result: ExtractedIOC, mode: str) -> dict:
    """Convert a result to a serializable dictionary and apply display safety mode."""

    data = asdict(result)
    data["raw"] = _display_value(data["raw"], mode)
    data["normalized"] = _display_value(data["normalized"], mode)

    for location in data["locations"]:
        location["raw"] = _display_value(location["raw"], mode)

    return data


def create_json(
    results: list[ExtractedIOC],
    mode: str,
    *,
    details: bool = False,
) -> str:
    if details:
        data = [result_to_dict(result, mode) for result in results]
    else:
        data = [
            {
                "raw": _display_value(result.raw, mode),
                "normalized": _display_value(result.normalized, mode),
            }
            for result in results
        ]

    return json.dumps(data, ensure_ascii=False, indent=2)


def create_csv(
    results: list[ExtractedIOC],
    mode: str,
    *,
    details: bool = False,
) -> str:
    output = StringIO(newline="")

    fieldnames = (
        [
            "type",
            "raw",
            "normalized",
            "line",
            "start",
            "end",
            "count",
            "context",
            "locations",
        ]
        if details
        else ["raw", "normalized"]
    )

    writer = csv.DictWriter(output, fieldnames=fieldnames)
    writer.writeheader()

    for result in results:
        data = result_to_dict(result, mode)

        if details:
            data["locations"] = json.dumps(
                data["locations"],
                ensure_ascii=False,
            )

        writer.writerow({field: data[field] for field in fieldnames})

    return output.getvalue().rstrip("\r\n")


def create_table(
    results: list[ExtractedIOC],
    mode: str,
    *,
    details: bool = False,
    file: TextIO | None = None,
) -> str:
    """Render a readable table."""

    from rich import box
    from rich.console import Console
    from rich.table import Table

    output = StringIO()
    destination = file or output

    console = Console(
        file=destination,
        force_terminal=False,
        color_system=None,
        width=140,
    )

    table = Table(
        title="Extracted IOCs",
        box=box.SIMPLE_HEAVY,
        show_lines=False,
    )

    table.add_column("Raw", overflow="fold")
    table.add_column("Normalized", overflow="fold")

    if details:
        table.add_column("Type", no_wrap=True)
        table.add_column("Location", no_wrap=True)
        table.add_column(
            "Count",
            justify="right",
            no_wrap=True,
        )

    for result in results:
        data = result_to_dict(result, mode)

        row = [
            data["raw"],
            data["normalized"],
        ]

        if details:
            row.extend(
                [
                    data["type"],
                    f"{data['line']}:{data['start']}-{data['end']}",
                    str(data["count"]),
                ]
            )

        table.add_row(*row)

    console.print(table)

    if file is not None:
        return ""

    return output.getvalue().rstrip("\n")


def _non_negative_integer(value: str) -> int:
    parsed = int(value)

    if parsed < 0:
        raise argparse.ArgumentTypeError("must not be negative")

    return parsed


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ioc-extract",
        description=("Extract, normalize, defang, and trace IOCs without network requests."),
    )

    parser.add_argument(
        "input",
        nargs="?",
        default="-",
        help="Input UTF-8 file or - for stdin (default: -)",
    )

    parser.add_argument(
        "--output",
        "-o",
        default="-",
        help="Output UTF-8 file or - for stdout (default: -)",
    )

    parser.add_argument(
        "--format",
        choices=("table", "json", "csv"),
        default="table",
        help="Output format (default: table)",
    )

    safety_group = parser.add_mutually_exclusive_group()

    safety_group.add_argument(
        "--defang",
        action="store_true",
        help="Render IOC values in a stable non-clickable form",
    )

    safety_group.add_argument(
        "--refang",
        action="store_true",
        help=(
            "WARNING: render ordinary IOC syntax only when "
            "explicitly requested; the program still never opens URLs"
        ),
    )

    parser.add_argument(
        "--deduplicate",
        action="store_true",
        help=("Deduplicate by (type, normalized) while retaining all locations"),
    )

    parser.add_argument(
        "--context-radius",
        type=_non_negative_integer,
        default=40,
        help=("Characters of source context kept on each side (default: 40)"),
    )

    parser.add_argument(
        "--details",
        action="store_true",
        help="Include type, provenance, count, and location metadata",
    )

    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    try:
        text = read_input(args.input)
    except OSError as error:
        print(
            f"Failed to read input: {error}",
            file=sys.stderr,
        )
        return 2

    results = extract_iocs(
        text,
        deduplicate=args.deduplicate,
        context_radius=args.context_radius,
    )

    mode = "refang" if args.refang else "defang" if args.defang else "unchanged"

    if args.refang:
        print(
            "WARNING: refanged output may contain clickable URLs. "
            "This program never opens them or performs network requests.",
            file=sys.stderr,
        )

    if args.format == "json":
        content = create_json(
            results,
            mode,
            details=args.details,
        )
    elif args.format == "csv":
        content = create_csv(
            results,
            mode,
            details=args.details,
        )
    else:
        content = create_table(
            results,
            mode,
            details=args.details,
        )

    try:
        write_output(args.output, content)
    except OSError as error:
        print(
            f"Failed to write output: {error}",
            file=sys.stderr,
        )
        return 2

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
