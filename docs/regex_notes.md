# Regex and Validation Notes

## Core rule

Regex is a candidate generator, not proof that an IOC is valid. Every candidate is refanged and
passed to the internal `ioc_extractor.normalizer.normalize_ioc()` function before it becomes an
`ExtractedIOC`.

The extraction pipeline is:

1. Find a bounded candidate with a type-specific regex.
2. Remove URL punctuation that belongs to the surrounding sentence.
3. Refang supported notation in memory.
4. Validate and normalize with the internal standard-library implementation.
5. Reject candidates whose validated type does not match the extractor.
6. Resolve overlapping spans so a URL does not also become a nested domain or IP.
7. Attach line, zero-based start, end-exclusive end, and context.

No stage performs HTTP, DNS, WHOIS, or reputation requests.

## Why there is no giant regex

A single expression for IPv4, IPv6, domains, URLs, and three hash lengths would be difficult to
read, test, and change safely. Separate extractors give each type an explicit responsibility:

| Extractor | Regex responsibility | Validation responsibility |
| --- | --- | --- |
| URL | Find HTTP/HTTPS and hxxp/hxxps tokens | Parse scheme, host, and port; validate host |
| Hash | Find 32, 40, or 64 hexadecimal characters | Assign MD5, SHA-1, or SHA-256 by length |
| IPv4 | Find four ordinary or defanged numeric groups | Enforce real IPv4 ranges with `ipaddress` |
| IPv6 | Find colon-based hexadecimal candidates | Parse and compress with `ipaddress` |
| Domain | Find multi-label ordinary or defanged names | Enforce label rules and IDNA normalization |

URL extraction runs first at runtime. This prevents `example[.]invalid` inside a complete URL from
being emitted as a second IOC. The order in which the extractors were developed is independent from
their runtime priority.

## Defanged notation

The candidate regexes recognize these representations:

- `hxxp` and `hxxps` schemes;
- `[.]` and `(.)` dot separators;
- `[:]` colon separators.

`refang()` changes text only. It does not open a URL. `defang()` first refangs and then applies one
canonical representation, which makes this property true:

```text
defang(defang(value)) == defang(value)
```

## URL punctuation

Incident reports commonly wrap IOCs in prose. A URL candidate is stripped of a trailing period,
comma, semicolon, exclamation mark, question mark, closing parenthesis, closing brace, angle bracket,
or quotation mark. A final `]` is retained only when it is required by a bracketed IPv6 host.

This policy intentionally prefers a clean IOC span over treating sentence punctuation as a URL path.

## Error study on the synthetic sample

The following table documents errors a regex-only implementation would make and the second layer
that corrects them:

| Candidate or situation | Regex-only risk | Post-validation result |
| --- | --- | --- |
| `999[.]999[.]999[.]999` | False-positive IPv4 shape | Rejected by `ipaddress` |
| `256[.]1[.]1[.]1` | False-positive IPv4 shape | Rejected by `ipaddress` |
| Software version `10[.]2[.]3` | False-positive domain shape | Rejected because all labels are numeric |
| URL followed by `),` | Punctuation becomes part of the IOC | Explicit trimming fixes the span |
| Domain inside a URL | Duplicate nested IOC | URL-first overlap handling suppresses it |
| Unicode domain | ASCII-only regex can miss it | Unicode candidate plus IDNA validation supports it |

Final measurement against `samples/expected.json`:

| Stage | False positives | False negatives | Precision | Recall |
| --- | ---: | ---: | ---: | ---: |
| Final extraction plus validation | 0 | 0 | 100.0% | 100.0% |

These numbers describe only the repository's 25-occurrence synthetic ground truth. They are not a
claim of universal detection quality.

## Known limitations

- Syntax validity does not prove that infrastructure exists or is malicious.
- Email addresses are not a supported IOC type; a domain inside an email can still be extracted.
- Only HTTP and HTTPS URLs are emitted as URLs. A valid domain inside another scheme may still be
  emitted as a domain.
- Obfuscation beyond the documented tokens is out of scope.
- Whole input is read into memory; very large feeds should use a streaming implementation.