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
  "ledger_head": "",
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
- `ledger_head` is the head that `byteproof seal` printed. When it is set (or given with
  `--expect-head`), a ledger with another head is a blocker (BP110). The first 12 characters or
  more are enough.
- `ignore` silences a rule, narrowed with `subject` and `where` (substring match). An entry is
  applied only when its `reason` says something in words. A blocker is silenced only by an entry
  that names a `subject` or a `where`, so one case at a time. Ignored results stay visible in
  the verdict, the verdict line counts the silenced blockers, and `--strict` counts them as
  blockers again.
- A wrong type anywhere in this file (a scope that is not an object, a date that is not a date)
  is reported as an input problem and fails the verdict; it is never silently skipped.
- `findings`, `report`, `surface`, `coverage` and `ledger` can name files other than the defaults.

## Captures

| Kind | How it is recognised |
|---|---|
| Raw HTTP text | A request line with its version, headers, a blank line, the body, then a status line. One file can hold many exchanges. The HTTP/2 form with `:method`, `:path` and `:status` lines is read too. |
| PowerShell output | An `Invoke-WebRequest` or `Invoke-RestMethod` line with a URL, followed by the printed `RawContent` field. |
| curl verbose output | Lines that start with `> ` and `< `. Progress and `* ` lines are dropped. |
| curl command and response | A `curl ...` line with a URL, followed by the output of `-i`. |
| HAR | JSON with `log.entries`. Base64 bodies are decoded. |
| Burp Suite XML | "Save items" export. Base64 requests and responses are decoded. |
| Request and response in two files | `01-request.txt` and `01-response.txt` in one folder are joined. |
| Response headers and body in two files | `x.resp_headers` and `x.resp_body` (also `x.headers` and `x.body`, `x-headers.txt` and `x-body.json`) are joined into one response. This is what `curl -D x.resp_headers -o x.resp_body` leaves. It holds no request, so it can back a printed answer only with a warning (BP319). Prefer `curl -v` or `--trace-ascii`, which keep the request. |

Files written by PowerShell redirection (UTF-16) and files in Windows-1252 are read correctly.
Anything else, such as a screenshot, is hashed and sealed but not interpreted, and the verdict
names the files that were not read (BP107). XML that declares entities is refused. A link or
junction that leads out of the evidence folder is not followed. HTTP text inside a response body
(an example on a documentation page) is not read as a second exchange. Files under
`evidence/asserted/` are notes: they are sealed, and never read as captures.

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
  `confirmed`, `fixed`, `not_fixed` and `accepted` need evidence. `fixed` and `not_fixed` also
  need `retest.evidence`: a capture of the same request as the original, and for `fixed` one
  that shows a different answer. `accepted` needs `accepted_by` with the name of a person. A
  `draft` is not checked and must not appear in the report.
- `expect` states what a capture must show. One entry passes when at least one exchange in the
  capture meets every condition in it: `method`, `target`, `status` (a number or a list),
  `body_contains`, `body_not_contains`, `header` and `request_header` (name to expected text).
  When an `expect` entry names a `status`, the automatic refusal check (BP204, BP205) is not
  applied, so a finding whose proof is a refusal or an error can say so; BP220 then notes it for
  a person to read.
- `counts` recomputes a number. `method` is `exchanges` (how many exchanges, optionally with a
  given `status`), `regex` (matches of `pattern` in the response bodies), `json_array` (length
  of the array at dotted `path`, summed over the captures) or `json_value` (the value at `path`).

## The report

Proof is read from code blocks first:

- Markdown: fenced blocks, indented blocks and quoted blocks.
- HTML: `pre` and `code` elements.
- Word: paragraphs in a monospace font or in a style whose name contains a word such as Code,
  Evidence or Source.
- PDF: lines set in a monospace font. Needs `pip install "byteproof[pdf]"`.
- Plain text with no marked code: regions are located by their HTTP lines; body text in them is
  compared only where it reads as data.

Outside code blocks, a request named together with a status in one sentence or one table row is
checked too. Written as full HTTP lines it is a blocker when no capture agrees; in looser words
it is a warning (BP313). A block that looks like proof but cannot be read is reported (BP314).

In a block, a request line may leave out the HTTP version, carry a label such as `Request:` or a
line number, or use a lower-case method. A percent-encoded address and its decoded form are the
same address. Request headers that say who is asking (`Authorization`, `Cookie`, `Host`,
`Origin` and any `X-` header) must agree with the capture. Redaction is accepted: `[REDACTED]`,
`***`, `...`, `[truncated]` and `<!-- snip -->` stand for any text in a target, a header value
or a body line. A mark cannot stand for a whole address, and cannot bridge two records. A value
may not be cut in the middle of a word or a number without a mark.
Whitespace and line breaks in a body are ignored, so pretty-printed JSON matches a compact capture.
A request block followed by a separate response block is read as one exchange.

The ways a tester annotates proof are read too:

- A status after an arrow (`-> HTTP/2 200 OK`, `=> 403`) belongs to the request above it. Headers
  written after it on the same line are compared as headers. A remark in brackets is commentary.
- A request with its status on one line (`GET /api/users/8 -> 404 "no such user"`) is one
  exchange; several such lines in one block are checked one by one.
- A placeholder in angle brackets (`<member token>`, `<order id>`) is a redaction mark. Real
  markup (`<b>`, `<script>`, `<input disabled>`, anything with an attribute or a closing tag) is
  data and is compared.
- A media type printed without its parameters (`application/json` for
  `application/json; charset=utf-8`) is the same type.
- JSON carried inside a JSON string may be printed without its backslashes.
- A JSON line that leaves fields out is accepted where a mark shows it (`, ... ,`). Without a
  mark it is compared field by field and warned about (BP321). The printed fields must be in the
  capture in the same order and inside the same record: a changed value, a field of a child
  object shown as a sibling, or fields taken from two records are blockers.
- A sentence or a remark in brackets inside a block is commentary and is not compared. A line
  counts as a sentence when it starts with four or more plain words. A line that starts with a
  quote, a bracket or a `name: value` pair never does, and neither does one that holds a
  `"name":` pair or a quotation mark that does not close.
- A remark is taken off a line only when it reads as commentary and nothing follows its closing
  bracket. A remark that holds a name and a value, runs on over lines of data or does not close
  within three lines stays in the block and is compared like any other line.
- Text that commentary puts in quotation marks or braces is data. It is looked up in the capture
  the exchange was compared with: found there, it is accepted; found only in another capture, it
  is a warning (BP306); found nowhere, it is a blocker (BP305). Typographic quotation marks are
  read as plain ones.
- The number of commentary lines is a warning (BP320), so `--strict` fails on a block that was
  not compared in full.
- Commentary is recognised only where the captured body is JSON or markup, or is empty. Where it
  is plain text, a sentence may be the answer itself, so every printed line is compared.
- A request written on one line with a note and a body, `POST /a HTTP/1.1   (as the member)
  {"id":7}`, is read as the request, the note and the request body.
- A message about a body line that differs quotes the report's own words only. Body text that
  only a capture holds is not copied into a result. A header value from a capture is shown with
  secret-shaped text masked.

## surface.json and coverage.json

```json
{ "endpoints": [ { "method": "GET", "path": "/api/notes/{id}" }, "DELETE /api/notes/{id}" ] }
```

An OpenAPI document (a JSON file with `paths`) is accepted as the surface map as it is.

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
request with that method to that path, with a response. A reason has to say something in words,
and an authority has to name a person. `pass` on an endpoint that only ever answered 401 is a
warning (BP408). A map that lists fewer endpoints than the evidence reaches outside it is a
blocker (BP410). `byteproof surface` prints the endpoints seen in the evidence as a starting
draft.

## The ledger

`byteproof.ledger.jsonl` has one JSON object per line: sequence number, path, SHA-256, size,
origin, time, and the SHA-256 of the line before it. `byteproof seal` only appends. A file that
changed after sealing is refused unless `--accept-changes` is given, which appends a line that
names the line it replaces and is reported at every later check (BP109). The last line's hash
is the ledger head; `seal` prints it. Keep it somewhere the author of the evidence cannot edit.
