# Changelog

## 0.1.0

First release.

- Report against evidence: requests, status codes, headers and body lines printed as proof are
  matched against the captures. Markdown, plain text, Word and PDF reports.
- Findings against evidence: refusal-only evidence, stated expectations, recomputed counts,
  retest evidence for fixed and not fixed findings.
- Coverage against a sealed surface map, with named waivers.
- Chained hash ledger for the evidence.
- CVSS 2.0, 3.0 and 3.1 recomputation; scope and test window; secret-shaped strings.
- Captures: raw HTTP, curl output, HAR, Burp Suite XML.
- Model Context Protocol server for AI agents.
- Output as text, Markdown, JSON, SARIF and a self-contained HTML page.
- `byteproof bench`: a fabrication benchmark of 52 planted false statements.
