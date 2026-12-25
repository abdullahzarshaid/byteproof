# File formats

All files are JSON except the report and the captures. Paths are written relative to the
engagement folder, with forward slashes. Every file is optional; a missing file means that group
of checks is reported as not checked.

## byteproof.json

```json
{
  "name": "notes-api-2026-01",
  "evidence": "evidence",
  "scope": {
    "hosts": ["app.example.test", "*.api.example.test", "192.0.2.0/24"],
    "window": { "start": "2026-01-05", "end": "2026-01-16" }
  },
  "external": false,
  "ignore": [
    { "rule": "BP702", "reason": "Internal pack, never leaves the team." }
  ]
}
```

- `scope.hosts` takes exact host names, `*.` wildcards (which do not match the bare domain) and
  networks in CIDR form. A port in a capture is ignored when comparing.
- `scope.window` dates are inclusive and read as UTC. A capture is dated by its `Date` response
  header, or by the time recorded in a HAR or Burp export.
- `external: true` turns secret-shaped strings in the evidence into blockers. Use it for the
  pack that leaves your hands.
- `ignore` silences a rule, optionally narrowed with `subject` and `where` (substring match).
  An entry without a `reason` is not applied. Ignored results stay visible in the verdict.
- `findings`, `report`, `surface`, `coverage` and `ledger` can name files other than the defaults.

## Captures

| Kind | How it is recognised |
|---|---|
| Raw HTTP text | A request line with its version, headers, a blank line, the body, then a status line. One file can hold many exchanges. |
| curl verbose output | Lines that start with `> ` and `< `. Progress and `* ` lines are dropped. |
| curl command and response | A `curl ...` line with a URL, followed by the output of `-i`. |
| HAR | JSON with `log.entries`. Base64 bodies are decoded. |
| Burp Suite XML | "Save items" export. Base64 requests and responses are decoded. |
| Request and response in two files | `01-request.txt` and `01-response.txt` in one folder are joined. |

Files written by PowerShell redirection (UTF-16) are read correctly. Anything else, such as a
screenshot, is hashed and sealed but not interpreted. XML that declares entities is refused.

## findings.json

```json
{
  "findings": [
    {
      "id": "F-03",
      "title": "Sign-in is not locked after repeated failures",
      "status": "confirmed",
      "asset": "app.example.test",
      "cwe": "CWE-307",
      "cvss": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
      "score": 3.7,
      "severity": "Low",
      "evidence": ["evidence/F-03/01-failed-sign-in-attempts.txt"],
      "expect": [
        { "capture": "evidence/F-03/01-failed-sign-in-attempts.txt",
          "method": "POST", "target": "/api/login", "status": 401 }
      ],
      "counts": [
        { "statement": "consecutive failed sign-in attempts", "value": 12,
          "captures": ["evidence/F-03/01-failed-sign-in-attempts.txt"],
          "method": "exchanges", "status": 401 }
      ],
      "retest": {
        "evidence": ["evidence/F-03/02-retest.txt"],
        "expect": [{ "capture": "evidence/F-03/02-retest.txt", "status": 429 }]
      }
    }
  ]
}
```

- `status` is one of `draft`, `confirmed`, `fixed`, `not_fixed`, `accepted`, `withdrawn`.
  `confirmed`, `fixed` and `not_fixed` need evidence. `fixed` and `not_fixed` also need
  `retest.evidence`.
- `expect` states what a capture must show. One entry passes when at least one exchange in the
  capture meets every condition in it: `method`, `target`, `status` (a number or a list),
  `body_contains`, `body_not_contains`, `header` and `request_header` (name to expected text).
  With `expect` present, the automatic refusal check (BP204, BP205) is not applied, so a finding
  whose proof is a refusal or an error can say so.
- `counts` recomputes a number. `method` is `exchanges` (how many exchanges, optionally with a
  given `status`), `regex` (matches of `pattern` in the response bodies), `json_array` (length
  of the array at dotted `path`, summed over the captures) or `json_value` (the value at `path`).

## The report

Proof is read from code blocks only:

- Markdown: fenced blocks.
- Word: paragraphs in a monospace font or in a style whose name contains a word such as Code,
  Evidence or Source.
- PDF: lines set in a monospace font. Needs `pip install "byteproof[pdf]"`.
- Plain text with no marked code: regions are located by their HTTP lines; body text in them is
  not checked.

In a block, a request line may leave out the HTTP version. Redaction is accepted: `[REDACTED]`,
`***`, `...` and `[truncated]` stand for any text in a target, a header value or a body line.
Whitespace and line breaks in a body are ignored, so pretty-printed JSON matches a compact capture.
A request block followed by a separate response block is read as one exchange.

## surface.json and coverage.json

```json
{ "endpoints": [ { "method": "GET", "path": "/api/notes/{id}" }, "DELETE /api/notes/{id}" ] }
```

```json
{
  "rows": [
    { "endpoint": "GET /api/notes/{id}", "disposition": "finding", "finding": "F-01",
      "evidence": ["evidence/F-01/01-user-b-reads-note-of-user-a.txt"] },
    { "endpoint": "DELETE /api/notes/{id}", "disposition": "waived",
      "reason": "The client asked for no deletions in the shared environment.",
      "authority": "Name and role of the person who allowed it, and where it is recorded" }
  ]
}
```

The surface map is the list of endpoints found at the start of the test. It is sealed with the
evidence, so removing an endpoint later is caught. `disposition` is `pass`, `finding`,
`not_applicable` (needs a `reason`), `waived` (needs a `reason` and an `authority`), or `gap` or
`pending`, which keep the endpoint open. `pass` and `finding` need a listed capture that holds a
request with that method to that path, with a response. `byteproof surface` prints the endpoints
seen in the evidence as a starting draft.

## The ledger

`byteproof.ledger.jsonl` has one JSON object per line: sequence number, path, SHA-256, size,
origin, time, and the SHA-256 of the line before it. `byteproof seal` only appends. A file that
changed after sealing is refused unless `--accept-changes` is given, which appends a line that
names the line it replaces. The last line's hash is the ledger head; `seal` prints it.
