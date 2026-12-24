import json
import time
from pathlib import Path

import pytest

from ioc_toolkit import extract_iocs
from ioc_toolkit.extractor import FILE_EXTENSIONS, FILE_TLDS
from ioc_toolkit.normalizer import known_tlds

SAMPLES = Path(__file__).parents[1] / "samples"


def found(text: str, **options) -> list[tuple[str, str]]:
    return [(item.type, item.normalized) for item in extract_iocs(text, **options)]


@pytest.mark.parametrize(
    "text",
    [
        "powershell.exe spawned cmd.exe and loaded kernel32.dll",
        "saved as invoice.zip, setup.sh, loader.py and /usr/lib/libx.so",
        "builtins.exec, os.system(cmd), window.open(url) and user.name",
        "techniques T1059.004 and T1027.013",
        "detected as Backdoor.Linux.Rekoobe.gen and HEUR:Trojan.Win32.Agent.top",
        "ASP.NET, System.IO, Node.js",
        "Chrome/120.0.0.0 and version 10.2.3.4, build 6.1.7601.1",
        "OID 1.3.6.1.4.1.311 and 999.1.1.1 and 1.2.3",
        "listens on 0.0.0.0",
        "время 12:30:45, соотношение :: и std::string",
        "Файл запущен.Далее процесс завершён, г.Москва и т.д.",
        "The host was cleaned.In the end nothing was found",
        "module\\update.com",
        "dead::beef",
        "process.parent.name, dns.question.name, System.Web, WScript.Shell.Run, tcp.stream",
        "defanged by mistake: cmd[.]exe and web[.]config",
        r"C:\Users\Public\Windsurf\.env",
        "contract 0x" + "ab" * 20 + " and serial 0x" + "cd" * 20,
        "fingerprint 45:FD:83:A2:38:2C:DD:70:2A:97:1D:E4:66:57:7D:E9:",
        "payload[::-1]",
        "com.apple.Terminal, org.python, window.navigator.chrome, Code.app",
        "https_web.site[.]com_0.indexeddb.leveldb",
        "",
    ],
)
def test_ordinary_text_is_not_reported(text: str) -> None:
    assert found(text) == []


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("hxxp[://]evil[.]com/a", ("url", "http://evil.com/a")),
        ("(hxxps://evil[.]com/a(1)/b).", ("url", "https://evil.com/a(1)/b")),
        ("«http://evil.com/x»", ("url", "http://evil.com/x")),
        ("hxxp://evil[.]com[.]", ("url", "http://evil.com")),
        ("http://[2001:db8::1]:80/a", ("url", "http://[2001:db8::1]:80/a")),
        ("https://user:pass@evil.com/x", ("url", "https://user:pass@evil.com/x")),
        ("evil[dot]com", ("domain", "evil.com")),
        ("evil[.com", ("domain", "evil.com")),
        (r"evil\.com", ("domain", "evil.com")),
        ("*.evil.com", ("domain", "evil.com")),
        ("payload[.]zip", ("domain", "payload.zip")),
        ("c2[.]bazar", ("domain", "c2.bazar")),
        ("(c2=b'static4.evil[.]one:443',", ("domain", "static4.evil.one")),
        ("uploaded to file.io", ("domain", "file.io")),
        ("a" * 32 + ".evil.com", ("domain", "a" * 32 + ".evil.com")),
        ("a" * 32 + ".zip", ("md5", "a" * 32)),
        ("a" * 32 + ".exe", ("md5", "a" * 32)),
        ("сайт пример.рф", ("domain", "xn--e1afmkfd.xn--p1ai")),
        ("[1.2.3.4]:8080", ("ipv4", "1.2.3.4")),
        ("1[.]2[.]3[.]4/24", ("ipv4", "1.2.3.4")),
        ("version 1[.]2[.]3[.]4", ("ipv4", "1.2.3.4")),
        ("2001[:]db8[:][:]1", ("ipv6", "2001:db8::1")),
        ("mail admin[@]evil[.]com", ("email", "admin@evil.com")),
        ("sha512 " + "a" * 128, ("sha512", "a" * 128)),
    ],
)
def test_real_indicator_is_found_once(text: str, expected: tuple[str, str]) -> None:
    assert found(text) == [expected]


def test_file_extension_lists_agree_with_the_root_zone() -> None:
    assert not FILE_EXTENSIONS & known_tlds()
    assert FILE_TLDS <= known_tlds()


def test_address_range_keeps_both_ends() -> None:
    assert found("1.2.3.4-1.2.3.10") == [("ipv4", "1.2.3.4"), ("ipv4", "1.2.3.10")]


def test_ambiguous_match_is_available_with_a_reason() -> None:
    (item,) = extract_iocs("open archive.zip", include_ambiguous=True)
    assert item.ambiguous
    assert item.note == "looks like a file name"


def test_one_defanged_occurrence_confirms_the_plain_ones() -> None:
    (item,) = extract_iocs("archive.zip was hosted on archive[.]zip")
    assert item.count == 2
    assert not item.ambiguous


def test_locations_point_to_the_source() -> None:
    text = "first line\nhost evil[.]com and EVIL.com"
    (item,) = extract_iocs(text)
    lines = text.splitlines()
    assert [lines[p.line - 1][p.start : p.end] for p in item.locations] == [
        "evil[.]com",
        "EVIL.com",
    ]
    assert [p.raw for p in item.locations] == ["evil[.]com", "EVIL.com"]


def test_keep_duplicates_and_context() -> None:
    items = extract_iocs("x" * 50 + " evil.com evil.com", unique=False, context_radius=5)
    assert len(items) == 2
    assert items[0].locations[0].context == "...xxxx evil.com evil..."

    with pytest.raises(ValueError, match="negative"):
        extract_iocs("", context_radius=-1)


def test_sample_report_matches_hand_written_list() -> None:
    records = json.loads((SAMPLES / "expected.json").read_text(encoding="utf-8"))
    expected = sorted((r["type"], r["normalized"], line) for r in records for line in r["lines"])
    text = (SAMPLES / "report.txt").read_text(encoding="utf-8")
    actual = sorted((i.type, i.normalized, p.line) for i in extract_iocs(text) for p in i.locations)
    assert actual == expected


@pytest.mark.parametrize(
    "piece",
    [
        "a.",
        "a[.]",
        "1.",
        "1[.]",
        "a:",
        "a[:]",
        ":",
        "a-",
        "a@",
        "a.a@",
        "http://",
        "[",
        "(",
        "f" * 31 + " ",
    ],
)
def test_hostile_input_is_processed_in_linear_time(piece: str) -> None:
    started = time.perf_counter()
    extract_iocs(piece * (100_000 // len(piece)))
    assert time.perf_counter() - started < 5
