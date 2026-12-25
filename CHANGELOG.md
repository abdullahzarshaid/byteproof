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
- Proof as it is written in practice: a status after an arrow, a request with its status on one
  line, placeholders in angle brackets, remarks in brackets, commentary inside a block (a
  warning, BP320; what it quotes must be in the evidence), JSON lines with fields left out
  (BP321 when unmarked), JSON carried inside a string. No line is set aside without being counted.
- Evidence saved as a response alone (`x.resp_headers` with `x.resp_body`, as curl writes with
  `-D` and `-o`) is read as one response and can back a printed answer, with a warning (BP319),
  when its name or a line of the answer ties it to the request.
- Captures at paths longer than 260 characters are read on Windows.
- Input that cannot be read gives NOT CHECKED, never a FAIL with no blocker.
- `byteproof bench`: a fabrication benchmark of 76 planted false statements
  (64 blocked, 9 flagged with a warning, 3 known limits missed).
- 71 rules, 158 tests.
