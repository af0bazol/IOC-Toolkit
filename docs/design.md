# Design notes

**Linear scanning.** Version 0.1 needed 34 seconds for a line of 20,000 repeated `a.`: the domain pattern restarted from every label. Patterns now use possessive quantifiers and consume the whole run once, and Python code validates it. `test_hostile_input_is_processed_in_linear_time` covers 13 such inputs.

**Trust defanging.** `[.]` is a human decision, so `c2[.]bazar` is accepted although `.bazar` is not in the IANA root zone. A single backslash (`evil\.com`) may also be a path or a regular expression, so it needs a known zone.

**Hide, do not delete.** `archive.zip` may be a file or a host. The tool cannot know, so it says so. One defanged occurrence confirms all plain ones.

**Order matters.** URL, e-mail, domain, hash, IPv6, IPv4. Domains go before hashes, because `<md5>.evil.com` is a host used by DNS tunnels, while `<md5>.exe` is a sample.

**Evidence is kept.** URL path, query, port and credentials are not normalized away: `http://paypal.com@evil.com/` is a phishing technique, not noise.

**Safe output.** `--defang` also covers the context field. CSV cells that start with `=`, `+`, `-` or `@` get a leading apostrophe, because report text is untrusted input for a spreadsheet.

**What enrichment may send.** The check is in `private_reason()` and runs before the cache and every provider. URL lookups still reveal the URL to VirusTotal; use `--dry-run` first when that matters.

**Why no `requests`.** Two GET requests do not justify a dependency. Redirects are disabled, because `urllib` would resend the API key to the new host.

**Updating zones.** Replace `src/ioc_toolkit/data/tlds.txt` with <https://data.iana.org/TLD/tlds-alpha-by-domain.txt>.
