import argparse
import csv
import json
import os
import sys
from dataclasses import asdict
from io import StringIO
from pathlib import Path

from .defang import defang, defang_text
from .enrich import AbuseIPDB, Cache, Enrichment, Provider, VirusTotal, enrich, private_reason
from .extractor import extract_iocs
from .models import CheckedIOC, ExtractedIOC
from .normalizer import normalize_ioc

FORMATS = ("table", "json", "csv")
BOMS = ((b"\xef\xbb\xbf", "utf-8-sig"), (b"\xff\xfe", "utf-16"), (b"\xfe\xff", "utf-16"))
DEFAULT_CACHE = Path.home() / ".cache" / "ioc-toolkit" / "lookups.sqlite"


def warn(message: str) -> None:
    print(f"ioc: {message}", file=sys.stderr)


def decode(data: bytes) -> str:
    """Decode a report saved by Windows or Linux tools."""

    for bom, encoding in BOMS:
        if data.startswith(bom):
            return data.decode(encoding, errors="replace")

    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        warn("input is not UTF-8, reading it as Windows-1251")
        return data.decode("cp1251", errors="replace")


def read_input(path: str) -> str:
    return decode(sys.stdin.buffer.read() if path == "-" else Path(path).read_bytes())


def write_output(path: str, content: str) -> None:
    data = (content.rstrip("\n") + "\n").encode("utf-8")

    if path != "-":
        Path(path).write_bytes(data)
    elif sys.stdout.isatty():
        print(content.rstrip("\n"))
    else:
        # Redirected output stays UTF-8 whatever the Windows code page is.
        sys.stdout.buffer.write(data)
        sys.stdout.buffer.flush()


def _cell(value: object) -> str:
    """Stop spreadsheet programs from running text taken from a hostile report."""

    text = "" if value is None else str(value)
    return f"'{text}" if text.startswith(("=", "+", "-", "@", "\t", "\r")) else text


def render(rows: list[dict], columns: list[str], output_format: str, title: str) -> str:
    if output_format == "json":
        return json.dumps(rows, ensure_ascii=False, indent=2)

    flat = [
        {
            name: json.dumps(row[name], ensure_ascii=False)
            if isinstance(row[name], (list, dict))
            else row[name]
            for name in columns
        }
        for row in rows
    ]

    if output_format == "csv":
        buffer = StringIO(newline="")
        writer = csv.writer(buffer, lineterminator="\n")
        writer.writerow(columns)
        writer.writerows([_cell(row[name]) for name in columns] for row in flat)
        return buffer.getvalue()

    from rich import box
    from rich.console import Console
    from rich.table import Table
    from rich.text import Text

    buffer = StringIO()
    table = Table(title=title, box=box.SIMPLE_HEAVY)

    for name in columns:
        table.add_column(name, overflow="fold")

    for row in flat:
        # Text() keeps "[.]" and "[bold]" from being parsed as Rich markup.
        table.add_row(*(Text("" if row[name] is None else str(row[name])) for name in columns))

    Console(file=buffer, color_system=None, width=140).print(table)
    return buffer.getvalue()


def extracted_row(item: ExtractedIOC, *, safe: bool, details: bool) -> dict:
    show = defang if safe else str
    row = {"type": item.type, "value": show(item.normalized), "count": item.count}

    if item.note:
        row["note"] = item.note

    if details:
        row["locations"] = [
            {
                **asdict(place),
                "raw": show(place.raw),
                "context": defang_text(place.context) if safe else place.context,
            }
            for place in item.locations
        ]

    return row


def run_extract(args: argparse.Namespace) -> int:
    found = extract_iocs(
        read_input(args.input),
        unique=not args.keep_duplicates,
        include_ambiguous=True,
    )
    kept = [item for item in found if args.all or not item.ambiguous]
    rows = [extracted_row(item, safe=args.defang, details=args.details) for item in kept]
    columns = ["type", "value", "count"]
    columns += ["note"] if args.all else []
    columns += ["locations"] if args.details else []

    for row in rows:
        if args.all:
            row.setdefault("note", None)

    write_output(args.output, render(rows, columns, args.format, "Extracted indicators"))

    if hidden := len(found) - len(kept):
        warn(f"{hidden} ambiguous match(es) hidden, use --all to see them")

    return 0


def run_check(args: argparse.Namespace) -> int:
    lines = [line.strip() for line in read_input(args.input).splitlines() if line.strip()]
    results: list[CheckedIOC] = [normalize_ioc(line) for line in lines]
    rows = [asdict(result) for result in results]
    columns = ["raw", "type", "normalized", "valid", "reason"]
    write_output(args.output, render(rows, columns, args.format, "Checked values"))
    return 1 if args.strict and not all(result.valid for result in results) else 0


def _providers(vt_per_minute: float) -> list[Provider]:
    providers: list[Provider] = []

    if key := os.environ.get("VT_API_KEY", "").strip():
        providers.append(VirusTotal(key, per_minute=vt_per_minute))

    if key := os.environ.get("ABUSEIPDB_API_KEY", "").strip():
        providers.append(AbuseIPDB(key))

    return providers


def enriched_row(item: Enrichment, *, safe: bool, flat: bool) -> dict:
    vt, abuse = item.virustotal, item.abuseipdb
    row = {"type": item.type, "value": defang(item.value) if safe else item.value}
    row["verdict"] = item.verdict

    if flat:
        row["virustotal"] = f"{vt['malicious']}/{vt['engines']}" if vt else None
        row["abuseipdb"] = f"{abuse['score']}% ({abuse['reports']} reports)" if abuse else None
        row["notes"] = "; ".join(item.notes)
    else:
        row.update(virustotal=vt, abuseipdb=abuse, notes=item.notes)

    return row


def run_enrich(args: argparse.Namespace) -> int:
    found = extract_iocs(read_input(args.input))
    indicators = [(item.type, item.normalized) for item in found]
    providers = _providers(args.vt_per_minute)
    columns = ["type", "value", "verdict", "virustotal", "abuseipdb", "notes"]

    if args.dry_run:
        rows = []

        for kind, value in indicators:
            reason = private_reason(kind, value)
            shown = defang(value) if args.defang else value
            rows.append({"type": kind, "value": shown, "send": reason is None, "reason": reason})

        columns = ["type", "value", "send", "reason"]
        write_output(args.output, render(rows, columns, args.format, "Dry run: nothing was sent"))
        return 0

    if not providers:
        warn("set VT_API_KEY and/or ABUSEIPDB_API_KEY, or use --dry-run")
        return 2

    if len(indicators) > args.limit:
        warn(f"{len(indicators)} indicators found, only the first {args.limit} are checked")
        indicators = indicators[: args.limit]

    cache = Cache(None if args.no_cache else args.cache)

    try:
        results = enrich(indicators, providers, cache)
    finally:
        cache.close()

    flat = args.format != "json"
    rows = [enriched_row(item, safe=args.defang, flat=flat) for item in results]
    write_output(args.output, render(rows, columns, args.format, "Enriched indicators"))
    return 1 if any(item.failed for item in results) else 0


def _positive(value: str) -> int:
    number = int(value)

    if number < 1:
        raise argparse.ArgumentTypeError("must be a positive integer")

    return number


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ioc", description="Work with indicators of compromise from threat reports"
    )
    commands = parser.add_subparsers(dest="command", required=True)

    def command(name: str, handler, summary: str) -> argparse.ArgumentParser:
        sub = commands.add_parser(name, help=summary, description=summary)
        sub.add_argument("input", nargs="?", default="-", help="text file, or - for stdin")
        sub.add_argument("-o", "--output", default="-", help="output file, or - for stdout")
        sub.add_argument("-f", "--format", choices=FORMATS, default="table")
        sub.set_defaults(handler=handler)
        return sub

    sub = command("extract", run_extract, "Find indicators in a report (offline)")
    sub.add_argument("--defang", action="store_true", help="print values in non-clickable form")
    sub.add_argument("--details", action="store_true", help="add line, position and context")
    sub.add_argument("--all", action="store_true", help="also show ambiguous matches and why")
    sub.add_argument("--keep-duplicates", action="store_true", help="one row per occurrence")

    sub = command("check", run_check, "Validate a list with one value per line (offline)")
    sub.add_argument("--strict", action="store_true", help="exit with 1 if any value is invalid")

    sub = command("enrich", run_enrich, "Look up indicators in VirusTotal and AbuseIPDB")
    sub.add_argument("--defang", action="store_true", help="print values in non-clickable form")
    sub.add_argument("--dry-run", action="store_true", help="show what would be sent, send nothing")
    sub.add_argument("--limit", type=_positive, default=100, help="maximum indicators per run")
    sub.add_argument("--vt-per-minute", type=_positive, default=4, help="VirusTotal rate limit")
    sub.add_argument("--cache", type=Path, default=DEFAULT_CACHE, help="cache file, kept for 24 h")
    sub.add_argument("--no-cache", action="store_true", help="do not read or write the cache")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    try:
        return args.handler(args)
    except OSError as error:
        warn(str(error))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
