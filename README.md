# ByteProof

**The claim is not the proof.**

ByteProof checks a security report against the evidence it claims to rest on. Every request,
status code, header and line of response that the report prints as proof must exist in a captured
exchange. If it does not, ByteProof names the line.

It works the same for a report a person wrote late at night and for one an AI agent wrote in ten
seconds. It uses the Python standard library only, makes no network request and sends nothing
anywhere.

![ByteProof finds two statements in a report that the evidence does not support](docs/demo.svg)

## Try it in one minute

```bash
pip install git+https://github.com/abdullahzarshaid/byteproof.git
byteproof demo
```

`byteproof demo` writes a small invented engagement twice, once with defects and once clean, and
checks both. Or check your own report against your own captures, with no setup at all:

```bash
byteproof report report.md -e evidence/
```

The report can be Markdown, plain text, Word or PDF. The evidence folder can hold raw HTTP text,
curl output, HAR files and Burp Suite XML exports.

## What it catches

| The report or the register says | The evidence shows | Rule |
|---|---|---|
| `GET /api/admin/users` returned `200 OK` | The only capture of that request is a `403` | BP302 |
| A response containing `"owner_email": "..."` | No capture holds that text | BP305 |
| A request that proves the finding | No capture holds that request | BP301 |
| A header such as `Content-Security-Policy: ...` | The captured response has no such header | BP303 |
| "30 failed sign-in attempts" | 12 exchanges in the capture | BP213 |
| Finding confirmed | Every response in its evidence is a refusal | BP204 |
| Finding fixed | No retest capture, or the retest is a copy of the original | BP209, BP210 |
| Endpoint tested | No capture reaches that endpoint | BP402 |
| CVSS 8.1, High | The vector gives 6.5, Medium | BP501, BP502 |
| Evidence unchanged since the test | A capture was edited after it was sealed | BP102 |

There are 51 rules in seven groups. `byteproof rules` lists them and `byteproof explain BP302`
says what one means and what to do. The full list is in [docs/RULES.md](docs/RULES.md).

## How much does it catch

`byteproof bench` plants one false statement at a time in a clean synthetic engagement (a changed
status code, one digit in a response body, a raised count, a missing retest, a coverage row with
no capture, one edited byte in a capture) and checks each copy.

| Cases | Blocked | Flagged with a warning | Missed |
|---|---|---|---|
| 52 | 43 | 6 | 3 |

The three misses are deliberate entries: they are the limits listed under "What it does not do".
The cases are built from this project's own demonstration, so the number shows what the checks
cover and protects against regressions. It is not an independent evaluation. Every case and its
outcome is in [docs/BENCHMARK.md](docs/BENCHMARK.md).

## Why this exists

A security report is a set of claims: this request was sent, the server answered this, the issue
is fixed, every endpoint was tested. Readers trust those claims because of the proof printed
next to them. That proof is usually typed, pasted, trimmed and reformatted by hand, and more and
more often it is drafted by a language model, which can produce a request, a status code or a
count that never happened and that looks exactly like one that did.

Existing checks stop one step short. A linter checks spelling and layout. A hash proves a file
did not change. Neither asks whether the report agrees with the file. ByteProof asks that
question, mechanically, with no model in the loop.

## The whole engagement

`byteproof report` needs only a report and a folder. For a full job, keep one folder:

```
myjob/
  byteproof.json      scope, test window, options
  evidence/           captures, in any folder layout
  findings.json       the findings register
  report.md           or report.docx, report.pdf, report.txt
  surface.json        every endpoint found at the start of the test
  coverage.json       what happened to each endpoint
```

```bash
byteproof init myjob          # create the folder and empty files
byteproof seal myjob          # record a SHA-256 for every capture in a chained ledger
byteproof check myjob         # run everything and print the verdict
byteproof quote myjob evidence/idor.txt    # print a capture exactly as recorded, credentials masked
```

Every part is optional. What is missing is reported as not checked, never as passed.

| Group | Question it answers |
|---|---|
| integrity | Is every capture the same file it was when it was sealed? |
| findings | Does the evidence behind each finding show what the finding says? |
| report | Is every piece of proof in the report present in a capture? |
| coverage | Was every endpoint on the starting list tested, or left out by a named person for a stated reason? |
| scoring | Does each CVSS score follow from its vector, and each severity from its score? |
| scope | Was every capture taken against an authorised host, inside the test window? |
| secrets | Does the report or the evidence still hold a live token, key or session value? |

A finding can state exactly what its capture must show. This is the strongest check and the one
to use for access control findings:

```json
{
  "id": "F-01",
  "title": "A member can read another member's note",
  "status": "confirmed",
  "cvss": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
  "score": 6.5,
  "severity": "Medium",
  "evidence": ["evidence/F-01/01-user-b-reads-note-of-user-a.txt"],
  "expect": [{
    "capture": "evidence/F-01/01-user-b-reads-note-of-user-a.txt",
    "method": "GET", "target": "/api/notes/1041",
    "status": 200, "body_contains": ["\"owner_id\":17"]
  }]
}
```

File formats are described in [docs/FORMATS.md](docs/FORMATS.md).

## For AI agents

An agent that tests, judges its own result and writes its own report is checking its own
homework. ByteProof ships a Model Context Protocol server that takes the judging away from it:

```json
{
  "mcpServers": {
    "byteproof": { "command": "byteproof", "args": ["mcp", "/path/to/myjob"] }
  }
}
```

| Tool | What the agent can do | What it cannot do |
|---|---|---|
| `evidence_list`, `evidence_quote` | Find a capture and quote it exactly | Write proof from memory and have it pass |
| `finding_propose` | Propose a finding with its captures | Mark it confirmed: an unsupported finding is saved as a draft with the reasons |
| `coverage_record` | Record an endpoint as tested, with a capture | Record a waiver, or mark an endpoint tested without a capture that reaches it |
| `evidence_assert` | Store a note it typed itself | Use that note as the only support of a finding |
| `report_check`, `verdict` | Ask whether the report and the job pass | Change the answer |

Setup for common clients and a system prompt line are in [docs/AGENTS.md](docs/AGENTS.md).

## In a pipeline

```yaml
- run: pip install git+https://github.com/abdullahzarshaid/byteproof.git
- run: byteproof check myjob --strict --record verdict.json
```

Exit code 0 means no blocker, 1 means at least one, 2 means the input could not be read.
`-f json`, `-f md`, `-f sarif` and `-f html` are available. The HTML output is one self-contained
page with no script and no remote resource, made to be read by the person who signs the report off:

```bash
byteproof check myjob -f html -o verdict.html
``` The verdict record carries the ledger head and
the hashes of the report and the register, so it can be filed with the job.

## What it does not do

- It does not decide whether a finding is a real vulnerability. That stays with the tester.
- It cannot tell a genuine capture from a forged one. It proves that the report agrees with the
  evidence, not that the evidence is true. A hash is not a signature: keep a copy of the ledger
  head where the author of the evidence cannot edit it.
- It matches a request by method, host and target. If two accounts sent the same request, the
  text alone does not say which one the report shows. State it with an `expect` entry.
- A statement made only in prose, with no request or response printed next to it, is not checked,
  apart from counts and severities that the register declares.
- A redaction mark is trusted. `"role": "[REDACTED]"` matches any value.
- It reads HTTP. Screenshots, binary protocols and tool output without requests are hashed and
  sealed but not interpreted.
- PDF text is read on a best effort basis. Markdown and Word are the reliable inputs.
- CVSS 2.0, 3.0 and 3.1 are scored. CVSS 4.0 vectors are recognised and reported as not scored.
- PASS means the checks that ran found no blocker. It is not a statement about the system tested.

## Tests

```bash
python -m unittest discover -s tests
```

89 tests, standard library only, including the agent server over standard input and output.

## Background

ByteProof comes from one idea that runs through the author's work: a security claim made after
a test (revoked, confirmed, fixed, covered) is only as good as the evidence that can be
re-checked. [SessTrace](https://github.com/abdullahzarshaid/sesstrace) applies it to session
revocation. ByteProof applies it to the report.

## Licence

MIT. See [LICENSE](LICENSE). Use it, change it, ship it in your own tooling.

Abdullah Bin Zarshaid, [abdullahzarshaid.com](https://abdullahzarshaid.com)
