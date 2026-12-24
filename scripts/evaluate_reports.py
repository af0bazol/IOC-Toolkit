"""Measure domain extraction on real reports listed in benchmarks/domains.json.

Downloads the public Elastic Security Labs feed, extracts domains from the same articles
and compares them with the reviewed list. The article text is not stored in this repository.
"""

import html
import json
import re
import sys
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path

from ioc_toolkit import extract_iocs

FEED = "https://www.elastic.co/security-labs/rss/feed.xml"
LABELS = Path(__file__).parents[1] / "benchmarks" / "domains.json"
CONTENT = "{http://purl.org/rss/1.0/modules/content/}encoded"


def main() -> int:
    if len(sys.argv) > 1:
        feed = Path(sys.argv[1]).read_bytes()
    else:
        with urllib.request.urlopen(FEED, timeout=30) as response:
            feed = response.read()

    articles = {
        item.findtext("link"): item.findtext(CONTENT) or item.findtext("description") or ""
        for item in ET.fromstring(feed).iter("item")
    }
    correct = extra = missed = used = 0

    for record in json.loads(LABELS.read_text(encoding="utf-8")):
        if record["url"] not in articles:
            print(f"not in the feed any more: {record['url']}")
            continue

        used += 1
        text = html.unescape(re.sub(r"<[^>]+>", " ", articles[record["url"]]))
        found = {item.normalized for item in extract_iocs(text) if item.type == "domain"}
        expected = set(record["domains"])
        correct += len(found & expected)
        extra += len(found - expected)
        missed += len(expected - found)

        if found != expected:
            name = record["url"].rsplit("/", 1)[-1]
            print(f"{name}: extra {sorted(found - expected)}, missed {sorted(expected - found)}")

    if not used:
        return 2

    print(f"reports {used}, correct {correct}, extra {extra}, missed {missed}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
