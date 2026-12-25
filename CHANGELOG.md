# Changelog

## 0.1.0

First release.

- Report against evidence: requests, status codes, headers and body lines printed as proof are
  matched against the captures, including the request headers that say who is asking. Markdown,
  plain text, HTML, Word and PDF reports. Proof written in a table row, behind a label, in an
  indented block or with a lower-case method is read as proof.
- Findings against evidence: refusal-only evidence, stated expectations, recomputed counts,
  retest evidence for fixed and not fixed findings. A retest must repeat the original request
  and show a different answer. An accepted finding names who accepted it. A draft cannot appear
  in the report.
- Coverage against a sealed surface map, with named waivers. The map can be an OpenAPI document.
  A map smaller than what the evidence reached is a blocker.
- Chained hash ledger for the evidence, with a ledger head that can be recorded and checked
  (`--expect-head`, `ledger_head`).
- Three verdicts: PASS, FAIL and NOT CHECKED. Exit codes 0, 1 and 2.
- `ignore` entries need a reason in words; a blocker is silenced one case at a time and stays
  counted.
- CVSS 2.0, 3.0 and 3.1 recomputation; scope and test window; secret-shaped strings.
- Captures: raw HTTP (HTTP/1.1 and HTTP/2 pseudo-header form), curl output, HAR, Burp Suite XML,
  PowerShell web request output. Links that lead out of the evidence folder are not followed.
- Model Context Protocol server for AI agents. Notes typed by an agent are never read as
  captures; an agent cannot accept, withdraw, waive or overwrite a person's record.
- Output as text, Markdown, JSON, SARIF and a self-contained HTML page.
- `byteproof bench`: a fabrication benchmark of 72 planted false statements
  (61 blocked, 8 flagged with a warning, 3 known limits missed).
- 68 rules, 127 tests.
