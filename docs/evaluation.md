# Evaluation

**Question:** how many extracted domains are really domains, on reports the rules were not tuned for?

**Data.** Rules were written while looking at Securelist and SANS ISC articles, then corrected on 5 Check Point and 10 Elastic articles. The score comes from the next 15 articles with indicators in the Elastic Security Labs feed (December 2026), opened after that.

**Labels.** Every extracted domain was reviewed one by one. "Correct" means the text names a real host, including legitimate ones such as `github.com`. It does not mean the host is malicious. The accepted list is in `benchmarks/domains.json`.

**Result before any further change:**

| Version | Extracted | Correct | False | Precision |
|---|---:|---:|---:|---:|
| 0.1 | 537 | 125 | 412 | 23.3% |
| 1.0 | 128 | 122 | 6 | 95.3% |

False in 1.0: `socket.io` (library name), `code.app`, `com.apple`, `window.chrome`, `window.navigator.chrome`, a LevelDB folder name. Rules for five of them were added afterwards. The script therefore prints a better number today, but on data that is no longer unseen.

**Recall.** Checked only against version 0.1: every real domain it found is still found, as a domain or inside an e-mail address. Domains that both versions miss would not be noticed, so absolute recall is unknown.

**Other limits.** One publisher, one reviewer, 15 articles. Elastic defangs most indicators automatically, which makes the task easier than plain text.

Reproduce: `python scripts/evaluate_reports.py`. Articles that leave the feed are skipped.
