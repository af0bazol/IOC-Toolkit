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