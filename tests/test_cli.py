import csv
import io
import json
import subprocess
import sys

import pytest

from ioc_toolkit import cli
from ioc_toolkit.enrich import VirusTotal


def run(*args: object, data: bytes = b"") -> tuple[int, str, str]:
    """Run the real process: encodings and newlines depend on it."""

    command = [sys.executable, "-m", "ioc_toolkit.cli", *map(str, args)]
    done = subprocess.run(command, input=data, capture_output=True, timeout=30)
    return done.returncode, done.stdout.decode("utf-8"), done.stderr.decode("utf-8", "replace")


@pytest.mark.parametrize("encoding", ["utf-8", "utf-8-sig", "utf-16", "cp1251"])
def test_windows_encodings(tmp_path, encoding: str) -> None:
    path = tmp_path / "report.txt"
    path.write_bytes("Источник\r\n8.8.8.8\r\n".encode(encoding))
    code, out, _ = run("extract", path, "-f", "json")
    assert code == 0
    assert json.loads(out) == [{"type": "ipv4", "value": "8.8.8.8", "count": 1}]


def test_defanged_details_contain_no_live_link() -> None:
    text = b"Seen https://evil.com/x next to http://other.org/y and 1.2.3.4"

    for output_format in ("json", "csv", "table"):
        _, out, _ = run("extract", "--defang", "--details", "-f", output_format, data=text)
        assert "://" not in out
        assert "evil.com" not in out
        assert "1.2.3.4" not in out


def test_ambiguous_matches_are_counted_and_shown_on_request() -> None:
    _, out, err = run("extract", "-f", "json", data=b"archive.zip")
    assert json.loads(out) == []
    assert "1 ambiguous" in err
    _, out, _ = run("extract", "--all", "-f", "json", data=b"archive.zip")
    assert json.loads(out)[0]["note"] == "looks like a file name"


def test_csv_file_has_clean_rows_and_no_formulas(tmp_path) -> None:
    target = tmp_path / "out.csv"
    code, _, _ = run("check", "-f", "csv", "-o", target, data=b"8.8.8.8\n=cmd|calc\n")
    data = target.read_bytes()
    assert code == 0
    assert b"\r" not in data
    rows = list(csv.DictReader(io.StringIO(data.decode("utf-8"))))
    assert [row["raw"] for row in rows] == ["8.8.8.8", "'=cmd|calc"]


def test_check_strict() -> None:
    assert run("check", "--strict", data=b"8.8.8[.]8")[0] == 0
    code, out, _ = run("check", "--strict", "-f", "json", data=b"8.8.8.8\npowershell.exe")
    assert code == 1
    assert json.loads(out)[1]["reason"] == "unknown top-level domain: exe"


def test_missing_file_is_a_short_error() -> None:
    code, _, err = run("extract", "no-such-file.txt")
    assert code == 2
    assert err.startswith("ioc: ")
    assert "Traceback" not in err


@pytest.fixture
def report(tmp_path, monkeypatch):
    monkeypatch.delenv("VT_API_KEY", raising=False)
    monkeypatch.delenv("ABUSEIPDB_API_KEY", raising=False)
    path = tmp_path / "report.txt"
    path.write_text("evil[.]com 10.0.0.1 other[.]com", encoding="utf-8")
    return path


def test_enrich_needs_a_key(report, capsys) -> None:
    assert cli.main(["enrich", str(report)]) == 2
    assert "VT_API_KEY" in capsys.readouterr().err


def test_dry_run_sends_nothing(report, tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(VirusTotal, "lookup", lambda *_: pytest.fail("network used"))
    target = tmp_path / "plan.json"
    assert cli.main(["enrich", str(report), "--dry-run", "-f", "json", "-o", str(target)]) == 0
    plan = json.loads(target.read_text(encoding="utf-8"))
    assert [(row["value"], row["send"]) for row in plan] == [
        ("evil.com", True),
        ("10.0.0.1", False),
        ("other.com", True),
    ]


def test_enrich_output_and_limit(report, tmp_path, monkeypatch, capsys) -> None:
    monkeypatch.setenv("VT_API_KEY", "secret-value")
    answer = {"malicious": 7, "suspicious": 0, "engines": 70}
    monkeypatch.setattr(VirusTotal, "lookup", lambda *_: answer)
    target = tmp_path / "out.csv"
    options = ["--no-cache", "--defang", "--limit", "2", "-f", "csv", "-o", str(target)]
    assert cli.main(["enrich", str(report), *options]) == 0
    text = target.read_text(encoding="utf-8")
    assert "evil[.]com,malicious,7/70" in text
    assert "not sent: address is not public" in text
    assert "other" not in text
    errors = capsys.readouterr().err
    assert "only the first 2" in errors
    assert "secret-value" not in text + errors
