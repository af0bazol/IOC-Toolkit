# IOC Extractor Defanger

Offline Python CLI for extracting, validating, normalizing, defanging, deduplicating, and tracing indicators of compromise in unstructured text.

## Features

The project recognizes:

- IPv4 addresses;
- IPv6 addresses;
- domain names;
- HTTP and HTTPS URLs;
- MD5 hashes;
- SHA-1 hashes;
- SHA-256 hashes.

It also supports common defanged notation:

- `hxxp` and `hxxps`;
- `[.]` and `(.)`;
- `[:]`.

The program performs no HTTP, DNS, WHOIS, or reputation requests and never opens extracted URLs.

## Why this project exists

Security reports often contain indicators mixed with ordinary text.

For example:

```text
The source 198[.]51[.]100[.]23 contacted
hxxps[:]//portal[.]example[.]invalid/login.
```

This project extracts the indicators, validates them, converts them to a canonical form, and records where they appeared.

It also solves two common problems:

1. Live URLs can be clicked accidentally. The `--defang` option renders them in a safer, non-clickable form.
2. Ordinary deduplication can destroy evidence about repeated occurrences. This project retains the count and every source location.

## Standalone architecture

This repository is completely independent.

It does not import or download `ioc-normalizer`, and it does not require another repository beside it. Validation and normalization are implemented inside:

```text
src/ioc_extractor/normalizer.py
```

Processing follows this sequence:

1. Read the input text.
2. Search for candidates using separate type-specific regular expressions.
3. Refang supported notation in memory.
4. Validate each candidate with the internal normalizer.
5. Convert valid values to a canonical form.
6. Record the line, position, and surrounding context.
7. Optionally deduplicate results.
8. Render the result as a table, JSON, or CSV.

The internal normalizer uses the Python standard library:

- `ipaddress` for IPv4 and IPv6 validation;
- `urllib.parse` for URL parsing;
- IDNA conversion for Unicode domains;
- hexadecimal validation and length checks for hashes.

Rich is the only third-party runtime dependency. It is used only to render terminal tables.

## Installation

Python 3.11 or newer is required.

```bash
cd ioc-extractor-defanger

python3 -m venv .venv
source .venv/bin/activate

python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
```

Confirm that the command was installed:

```bash
ioc-extract --help
```

The first project, a sibling directory, and a GitHub token are not required.

The installation command may contact PyPI to download Rich and the development tools. After installation, IOC processing is completely offline.

## Usage

### Safe table output

```bash
ioc-extract samples/report.txt \
  --defang \
  --deduplicate \
  --format table
```

### JSON output

```bash
ioc-extract samples/report.txt \
  --defang \
  --deduplicate \
  --format json
```

### Save JSON to a file

Create the output directory first:

```bash
mkdir -p output
```

Then run:

```bash
ioc-extract samples/report.txt \
  --defang \
  --deduplicate \
  --format json \
  --output output/iocs.json
```

### CSV output

```bash
mkdir -p output

ioc-extract samples/report.txt \
  --defang \
  --deduplicate \
  --format csv \
  --output output/iocs.csv
```

### Read from standard input

```bash
printf '%s\n' \
  'Source 198[.]51[.]100[.]23 contacted hxxps[:]//example[.]invalid/path' \
  | ioc-extract --defang --format table
```

### Explicit refang mode

```bash
ioc-extract samples/report.txt --refang --format json
```

The `--refang` option prints a warning to standard error because the resulting URLs may become clickable.

Refanging changes text only. The program still does not open URLs or perform network requests.

## Command-line options

| Option | Description |
| --- | --- |
| `input` | Input UTF-8 file or `-` for standard input |
| `--output`, `-o` | Output file or `-` for standard output |
| `--format table` | Render a readable terminal table |
| `--format json` | Render structured JSON |
| `--format csv` | Render CSV |
| `--defang` | Render IOC values in a stable non-clickable form |
| `--refang` | Render IOC values using ordinary syntax |
| `--deduplicate` | Deduplicate by type and normalized value |
| `--context-radius N` | Keep up to `N` source characters on each side |
| `--details` | Include type, provenance, count, and location metadata |

## Output fields

By default, table, JSON, and CSV output contain only `raw` and `normalized`. Use `--details` to include type, provenance, count, context, and location metadata.

| Field | Description |
| --- | --- |
| `raw` | Exact text matched in the first occurrence |
| `normalized` | Canonical value produced by the internal normalizer |
| `type` | IOC type |
| `line` | One-based source line number |
| `start` | Zero-based start position on the line |
| `end` | Zero-based, end-exclusive position |
| `context` | IOC with surrounding source text |
| `count` | Number of occurrences |
| `locations` | Every occurrence with its own line, span, raw value, and context |

Supported values for `type` are:

```text
ipv4
ipv6
domain
url
md5
sha1
sha256
```

## Deduplication

Results are deduplicated using this key:

```text
(type, normalized)
```

For example, these two representations describe the same IOC:

```text
198.51.100.23
198[.]51[.]100[.]23
```

With `--deduplicate`, they become one result with:

```text
count = 2
```

Both original locations remain available in the `locations` field.

## Defanging and refanging

Example defanging:

```text
https://example.invalid:443/a.b
```

Becomes:

```text
hxxps[:]//example[.]invalid[:]443/a[.]b
```

Example refanging:

```text
hxxps[:]//example[.]invalid/path
```

Becomes:

```text
https://example.invalid/path
```

Defanging is idempotent:

```text
defang(defang(value)) == defang(value)
```

Applying `defang()` several times does not continue changing the value.

## Synthetic ground truth

`samples/report.txt` is a 50-line synthetic incident report containing exactly 25 IOC occurrences.

The sample includes:

- repeated values;
- defanged URLs;
- trailing punctuation;
- invalid IPv4 candidates;
- software version `10.2.3`;
- hashes of different lengths;
- Unicode-compatible domain handling.

`samples/expected.json` contains the manually prepared expected results.

Run the evaluation:

```bash
python scripts/evaluate_sample.py
```

Expected output:

```text
Expected occurrences: 25
Predicted occurrences: 25
True positives: 25
False positives: 0
False negatives: 0
Precision: 100.0%
Recall: 100.0%
```

These measurements apply only to the included synthetic sample. They are not a claim of universal detection quality.

## Development checks

Run all checks from the repository root:

```bash
ruff format .
ruff check .
python -m pytest
python scripts/evaluate_sample.py
ioc-extract --help
```

Current verified result:

```text
126 passed
98% total line coverage
```

## Repository layout

```text
ioc-extractor-defanger/
├── .github/
│   └── workflows/
│       └── ci.yml
├── docs/
│   ├── images/
│   │   └── .gitkeep
│   └── regex_notes.md
├── samples/
│   ├── expected.json
│   └── report.txt
├── scripts/
│   └── evaluate_sample.py
├── src/
│   └── ioc_extractor/
│       ├── __init__.py
│       ├── cli.py
│       ├── context.py
│       ├── defang.py
│       ├── extractors.py
│       ├── models.py
│       └── normalizer.py
├── tests/
│   ├── test_cli.py
│   ├── test_context.py
│   ├── test_defang.py
│   ├── test_extractors.py
│   └── test_normalizer.py
├── .gitignore
├── README.md
└── pyproject.toml
```

## Design decisions

- Each IOC type has a separate extractor.
- There is no single giant regular expression.
- Regular expressions generate candidates but do not prove validity.
- Every candidate is checked by the internal normalizer.
- URL extraction runs first to prevent nested domains and IP addresses from being emitted twice.
- Trailing sentence punctuation is removed from URLs.
- Deduplication preserves every original location.
- Rich is isolated from the extraction logic.
- Blank lines produce no results.
- The program performs no network activity.

More details are available in:

```text
docs/regex_notes.md
```

## Python API

The main public functions are exported from `ioc_extractor`:

```python
from ioc_extractor import defang, extract_iocs, normalize_ioc, refang
```

Example:

```python
from ioc_extractor import extract_iocs

text = """
Source 198[.]51[.]100[.]23 contacted
hxxps[:]//example[.]invalid/path.
"""

results = extract_iocs(text, deduplicate=True)

for result in results:
    print(result.type, result.normalized, result.line)
```

## Future integration

This project remains standalone, but a future integration repository can install a tagged version and use its public Python API.

Updating this repository does not automatically change an integration project. The integration project must deliberately update the pinned version and pass its own tests.

This allows all standalone projects to remain stable and independently usable.

## Release checklist

```bash
ruff format --check .
ruff check .
python -m pytest
python scripts/evaluate_sample.py
git status
```

Create and push the release tag:

```bash
git tag -a v0.1.0 -m "Release v0.1.0"
git push origin main
git push origin v0.1.0
```