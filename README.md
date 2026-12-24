# IOC Toolkit

[![CI](https://github.com/af0bazol/IOC-Toolkit/actions/workflows/ci.yml/badge.svg)](https://github.com/af0bazol/IOC-Toolkit/actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)

[Русская версия](README.ru.md)

Command-line tool that turns a threat report into a clean list of indicators and looks them up in VirusTotal and AbuseIPDB. Built for SOC and threat intelligence work.

```console
$ ioc extract samples/short.txt --defang

  type     value                                   count
 ────────────────────────────────────────────────────────
  url      hxxps[:]//login[.]evil[.]example/auth   1
  domain   login[.]evil[.]example                  1
  ipv4     203[.]0[.]113[.]7                       1
  md5      d41d8cd98f00b204e9800998ecf8427e        1

ioc: 2 ambiguous match(es) hidden, use --all to see them
```

## Why

A regular expression that finds domains also finds `cmd.exe`, `T1059.004`, `os.system` and `Trojan.Linux.Agent.gen`. An analyst then cleans the list by hand. This tool does that part.

Measured on 15 Elastic Security Labs reports that were not used while writing the rules:

| Domain extraction | Correct | False | Precision |
|---|---:|---:|---:|
| Version 0.1 (regex + syntax check) | 125 | 412 | 23% |
| Version 1.0 | 122 | 6 | 95% |

Version 1.0 lost no real domain that 0.1 had found: four of them are now reported as part of an e-mail address. Five of the six mistakes were fixed afterwards; the table keeps the score from before that. [How it was measured](docs/evaluation.md).

## Install

Python 3.11 or newer.

```bash
git clone https://github.com/af0bazol/IOC-Toolkit.git
cd IOC-Toolkit
python -m venv .venv
source .venv/bin/activate      # Windows: .venv\Scripts\activate
python -m pip install .
```

## Commands

### `ioc extract`: find indicators in a report (offline)

IPv4, IPv6, domains, URLs, e-mail addresses, MD5, SHA-1, SHA-256, SHA-512.

```bash
ioc extract report.txt --defang                 # table with non-clickable values
ioc extract report.txt --details -f json        # line, position and context of every occurrence
ioc extract report.txt --all                    # ambiguous matches too, with the reason
```

Understands `hxxp://`, `[.]`, `(.)`, `{.}`, `[dot]`, `[.`, `\.`, `[:]`, `[://]`, `[@]`, `[at]`. Reads UTF-8, UTF-16 and Windows-1251.

### `ioc check`: validate a list, one value per line (offline)

```bash
ioc check iocs.txt --strict -f csv -o checked.csv
```

`--strict` returns exit code 1 if any value is invalid, so it can guard a feed in CI.

### `ioc enrich`: look indicators up

```bash
export VT_API_KEY=...          # either key is enough
export ABUSEIPDB_API_KEY=...
ioc enrich report.txt --dry-run     # shows what would be sent, sends nothing
ioc enrich report.txt --defang
```

- Only lookups. Nothing is uploaded or submitted for scanning.
- Private, reserved and documentation addresses, internal host names, e-mails and URLs with credentials are never sent.
- "No detections" is not called "clean", and "not found" is `unknown`.
- VirusTotal is limited to 4 requests a minute by default. Answers are cached for 24 hours.
- Keys are read from the environment only. They are not printed, cached or sent after a redirect.

Verdict thresholds (`malicious` from 5 VirusTotal detections or an AbuseIPDB score of 75) are triage heuristics at the top of `enrich.py`. The free VirusTotal API is not licensed for commercial workflows.

## How it decides

```mermaid
flowchart LR
    A[Report] --> B[Find candidates]
    B --> C{Valid?}
    C -- no --> D[Drop]
    C -- yes --> E{Defanged or<br>clear context?}
    E -- yes --> F[Indicator]
    E -- no --> G[Hidden,<br>shown with --all]
    F --> H{Public?}
    H -- yes --> I[VirusTotal,<br>AbuseIPDB]
    H -- no --> J[Not sent]
```

1. Patterns collect candidates, from the most specific type to the least. A character belongs to one indicator only.
2. Python code validates each candidate: `ipaddress`, URL parsing, IDNA, the IANA list of top-level domains.
3. A defanged value is trusted: the author marked it on purpose. A plain one is checked for signs of a file name, path, code, version number, detection name or a missing space between sentences.
4. Doubtful matches are hidden, not deleted: `--all` shows them with a reason.

More in [docs/design.md](docs/design.md).

## Use from Python

```python
from ioc_toolkit import extract_iocs

for item in extract_iocs("Beacon to hxxps://c2[.]evil[.]example/a from 203.0.113.7"):
    print(item.type, item.normalized, item.line)
# url https://c2.evil.example/a 1
# ipv4 203.0.113.7 1
```

## Limits

- Plain names that are also valid domains stay ambiguous: `Socket.IO` is reported.
- An undefanged domain in a zone that is also a file extension (`payload.zip`) is hidden until `--all`.
- Legitimate domains mentioned in a report are extracted too. The tool finds indicators, it does not decide who is malicious.
- CIDR ranges are reported as a single address.
- PDF and HTML must be converted to text first.

## Development

```bash
python -m pip install -e ".[dev]"
ruff format --check . && ruff check .
python -m pytest
python scripts/evaluate_reports.py      # downloads the public Elastic feed
```
