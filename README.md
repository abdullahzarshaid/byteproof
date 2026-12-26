# Pentest Referee AI

**The referee for AI pentest agents. The players are AI. The referee is not.**

An AI agent can test an application and then write "tested, no issue found". Nothing checks that
sentence. Pentest Referee AI stands between the agent and the application. Every request goes
through one door and is captured. A case counts as tested only when the captured requests prove
it. The agent decides what to try. It never writes a verdict.

![The same application tested twice: a tester that reads the status line gets 34 cases wrong, and through the referee none is wrong](docs/referee.svg)

It uses the Python standard library only. It talks to the practice application on your own machine
and to nothing else.

## See it in one minute

```bash
pip install git+https://github.com/abdullahzarshaid/byteproof.git
referee demo --page referee.html
```

It starts a small practice application on your machine, with a written access policy, six planted
faults and a clean twin. It tests both builds two ways, scores them against the answer sheet, and
writes the result as one page you can open in a browser.

| On the faulty build | A tester that reads the status line | Through the referee |
|---|---|---|
| Said "safe" when the caller really gets the data | 6 | 0 |
| Real exposures found | 15 of 21 | 21 of 21 |
| False alarms | 10 | 0 |
| Working access confirmed | 125 of 143 | 143 of 143 |

The practice application and both testers ship together, and the built-in walker was written
knowing how the application answers. The table shows that the application tells a careful method
from a careless one. It measures no other tool.

## How it works

| Part | What it does |
|---|---|
| **The door** | The only way to the target. It signs in, sends, captures, hashes and seals every request. It refuses another host, another endpoint, the wrong caller or the wrong object for a case. |
| **The record** | One database file with its rules inside it. A request is never changed or removed. "Refused" needs the refusal, the same request answered for a caller the policy allows, and proof that the session was still alive. |
| **The judge** | No model. It reads the captures of a case and computes the verdict: refused and proven, exposed, working, or not proven with the reason. |
| **The practice application** | A small multi-tenant application with a written policy, planted faults, a clean twin and the things that fool testers: a sign-in page sent with status 200, an empty list sent with status 200, a session that dies in the middle. |

## Can the agent cheat it?

```bash
referee cheat
```

It plays 26 tricks against the referee, the way a dishonest or careless agent would: claim "safe"
with no request, test an easy object in place of the hard one, use another caller's session, renew
a session and pass the new one off as proof the old one held, write "safe" straight into the
database, delete the request that shows the exposure, edit a capture file, make up requests that
were never sent. All 26 are stopped, and the list says what stopped each one. A trick that gets in
is a bug: please report it.

## Use it with your agent

Start the practice application and give your agent the door:

```bash
referee lab export job
referee lab serve
```

```json
{
  "mcpServers": {
    "referee": { "command": "referee", "args": ["agent", "mcp", "job", "--base", "http://127.0.0.1:8791"] }
  }
}
```

The agent gets seven tools: find the objects, take the next case, send a request, renew a
session, ask for the verdict, reopen a case with a reason, read the status. There is no tool that
writes a verdict. An agent that only has a shell can use `referee agent daemon` and `referee call`.
The skill in [skills/access-control-testing](skills/access-control-testing/SKILL.md) tells an
agent how to work through the door.

When the test is done:

```bash
referee writeup job
byteproof report job/report.md -e job/evidence
```

The first command writes the result from the record: every number counted, every request and
response quoted from its capture. It refuses if the record is not sound. The second command is the
report check below, run on that page. It passes with nothing to say, and it fails if anyone edits
the page by hand.

## Measure your own tester, or another tool

```bash
referee lab export job --truth
referee score results.json job/truth.json
referee audit coverage.json job/truth.json --log requests.jsonl
```

`score` marks any tester's verdicts against the answer sheet. `audit` reads a tool's own coverage
record and the requests the application really received, and says which "no issue found" rows are
false and which were never tried.

This version covers access control with read requests, on the practice application on your own
machine. Details, the rules in the record and the limits are in [docs/harness.md](docs/harness.md).

# ByteProof: the report check

**The claim is not the proof.**

ByteProof checks a security report against the evidence it claims to rest on. Every request,
status code, header and line of response that the report prints as proof must exist in a captured
exchange, sent by the account the report shows. If it does not, ByteProof names the line.

It works the same for a report a person wrote late at night and for one an AI agent wrote in ten
seconds. It uses the Python standard library only, makes no network request and sends nothing
anywhere.

![ByteProof finds two statements in a report that the evidence does not support](docs/demo.svg)

## Try the report check in one minute

```bash
pip install git+https://github.com/abdullahzarshaid/byteproof.git
byteproof demo
```

`byteproof demo` writes a small invented engagement twice, once with defects and once clean, and
checks both. Or check your own report against your own captures, with no setup at all:

```bash
byteproof report report.md -e evidence/
```

The report can be Markdown, plain text, HTML, Word or PDF. The evidence folder can hold raw HTTP
text, curl output, HAR files, Burp Suite XML exports and PowerShell web request output.

## What it catches

| The report or the register says | The evidence shows | Rule |
|---|---|---|
| `GET /api/admin/users` returned `200 OK` | The only capture of that request is a `403` | BP302 |
| A response containing `"owner_email": "..."` | No capture holds that text | BP305 |
| A request that proves the finding | No capture holds that request | BP301 |
| A header such as `Content-Security-Policy: ...` | The captured response has no such header | BP303 |
| The request, shown with one account's token | The capture was sent with a different token | BP315 |
| `"balance":1` | The capture holds `"balance":1000`; the value was cut short | BP305 |
| "30 failed sign-in attempts" | 12 exchanges in the capture | BP213 |
| Finding confirmed | Every response in its evidence is a refusal | BP204 |
| Finding fixed | No retest capture, or the retest is a copy of the original | BP209, BP210 |
| Finding fixed | The retest shows the same answer as before, or is a capture of another endpoint | BP217, BP218 |
| A finding presented in the report | The register still holds it as a draft | BP318 |
| Endpoint tested | No capture reaches that endpoint | BP402 |
| CVSS 8.1, High | The vector gives 6.5, Medium | BP501, BP502 |
| Evidence unchanged since the test | A capture was edited after it was sealed | BP102 |
| Evidence unchanged since the test | The ledger was rebuilt after its head was recorded | BP110 |

There are 71 rules in seven groups. `byteproof rules` lists them and `byteproof explain BP302`
says what one means and what to do. The full list is in [docs/RULES.md](docs/RULES.md).

## Proof the way people write it

A report is not a packet dump. ByteProof reads proof the way testers print it:

| Written in the report | Read as |
|---|---|
| `-> HTTP/2 200 OK  (empty body)` after a request | the status of that request; the remark is commentary |
| `GET /api/users/8 -> 404 "no such user"` | a request, its status and a line of its answer |
| `Authorization: Bearer <member token>` | a redacted value, like `[REDACTED]` |
| `{"id":7, ... ,"role":"member"}` | fields left out and marked: the rest must be in the capture, in one record |
| `{"id":7,"role":"member"}` when the capture has fields between | compared, and warned about: shortened without a mark (BP321) |
| A sentence or a remark inside the block, such as `Step 2: the same request as the member` | commentary: not compared, and warned about (BP320). What it puts in quotation marks is looked up in the capture: a blocker when no capture holds it, a warning when only another capture does |
| The answer saved by `curl -D headers -o body`, with no request on file | the printed answer is compared; the request cannot be, which is a warning (BP319) |

A changed value fails in every one of these forms. What is tolerated is how the proof is laid
out, never what it says, and nothing is set aside silently: every line that was not compared is
counted in a warning, so `--strict` passes only when the whole block was compared.

This part of the tool was built against real reports and real evidence folders, not only the
demonstration. The outcome is worth knowing before a first run: a report whose proof was copied
from the captures passes, and a report that retells an exchange in its own words (a timestamp
rounded, fields reordered, an error message paraphrased) gets one result per retold line. That
is the tool doing its job, and it means a team that summarises proof will see a long first list.

## How much does it catch

`byteproof bench` plants one false statement at a time in a clean synthetic engagement (a changed
status code, one digit in a response body, a raised count, a missing retest, a coverage row with
no capture, one edited byte in a capture, a lie written as a table row or behind a label) and
checks each copy.

| Cases | Blocked | Flagged with a warning | Missed |
|---|---|---|---|
| 76 | 64 | 9 | 3 |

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
byteproof init myjob          # create the folder and byteproof.json
byteproof seal myjob          # record a SHA-256 for every capture in a chained ledger; prints the ledger head
byteproof check myjob         # run everything and print the verdict
byteproof check myjob --expect-head 3f9a1c0e52b7d844   # also prove the ledger is the one you sealed
byteproof quote myjob evidence/idor.txt    # print a capture exactly as recorded, credentials masked
```

Every part is optional. What is missing is reported as not checked, never as passed. When nothing
at all could be compared (an empty folder, a report with no proof in it), the verdict is
`NOT CHECKED`, not `PASS`.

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
| `finding_propose` | Propose a finding with its captures and what they must show | Confirm a finding the captures do not support, or one with no stated expectation: it is saved as a draft with the reasons. Accept or withdraw a finding. Change a record a person made |
| `coverage_record` | Record an endpoint as tested, with a capture that reaches it | Record a waiver, close an endpoint as not applicable, or change a row a person closed |
| `evidence_assert` | Store a note it typed itself | Have that note read as a capture, anywhere |
| `report_check`, `verdict` | Ask whether the report and the job pass | Change the answer |

Setup for common clients and a system prompt line are in [docs/AGENTS.md](docs/AGENTS.md).

## In a pipeline

```yaml
- run: pip install git+https://github.com/abdullahzarshaid/byteproof.git
- run: byteproof check myjob --strict --record verdict.json
```

Exit code 0 means PASS, 1 means at least one blocker, 2 means the input could not be read or
nothing could be compared. `--strict` turns warnings into blockers. `-f json`, `-f md`,
`-f sarif` and `-f html` are available. The HTML output is one self-contained page with no script
and no remote resource, made to be read by the person who signs the report off:

```bash
byteproof check myjob -f html -o verdict.html
```

The verdict record carries the ledger head and the hashes of the report and the register, so it
can be filed with the job.

A result can be silenced in `byteproof.json` with an `ignore` entry. It needs a reason in words,
a blocker can only be silenced one case at a time, and every silenced blocker stays counted on
the verdict line.

## What it does not do

- It does not decide whether a finding is a real vulnerability. That stays with the tester.
- It cannot tell a genuine capture from a forged one. It proves that the report agrees with the
  evidence, not that the evidence is true. A hash is not a signature: whoever can write the
  folder can rebuild the ledger. Keep the ledger head that `seal` prints where the author of the
  evidence cannot edit it, and give it back with `--expect-head`. Without it, a rebuilt ledger
  is not detected.
- If two accounts sent the same request and got different answers, and the report prints the
  request with its token redacted, the text alone does not say which account it shows. ByteProof
  warns (BP316). State it with an `expect` entry, or label each test account's requests with a plain
  `X-Test-Account` header and print it.
- A statement made only in prose is not checked, apart from counts and severities that the
  register declares and a request named together with a status in one sentence or table row.
- A redaction mark is trusted. `"role": "[REDACTED]"` matches any value. A mark cannot stand for
  text that crosses from one record into the next.
- A sentence or a remark inside a proof block is taken as the author's commentary and is not
  compared, apart from what it puts in quotation marks. That is a warning (BP320) and a failure
  under `--strict`. A false statement written as a plain sentence is not caught, the same as any
  other prose. Where the captured body is plain text, sentences are compared like any other line.
- Evidence saved as a response alone backs the printed answer, not the request, the account or
  the headers that were sent. That is a warning (BP319) and a failure under `--strict`. The
  file must be tied to the request by its name or by a line of the printed answer that is long
  enough to be its own; a status or a common header ties nothing.
- A header or a piece of data printed on its own, with no request, can only be searched for in
  all captures. When it is found nowhere, that is a warning (BP317), not a blocker.
- Whether an endpoint marked as not applicable really is not applicable is a judgement. ByteProof
  asks for a reason in words and warns when most of the map is closed that way (BP409).
- It reads HTTP. Screenshots, binary protocols and tool output without requests are hashed and
  sealed but not interpreted.
- PDF text is read on a best effort basis. Markdown and Word are the reliable inputs.
- CVSS 2.0, 3.0 and 3.1 are scored. CVSS 4.0 vectors are recognised and reported as not scored.
- PASS means the checks that ran compared something and found no blocker. It is not a statement
  about the system tested.

## Tests

```bash
python -m unittest discover -s tests
```

260 tests, standard library only, including both agent servers, the lab checked against its own answer sheet over HTTP, the cheating test and the write-up.

Before release the first build was attacked on purpose: reports written to lie in ways the
checks did not expect, honest reports written in awkward but normal ways, damaged input files and
an agent told to cheat through the server. That review produced 50 findings. The ones that could
be closed are closed and are now tests and benchmark cases; the ones that cannot be closed by a
tool of this kind are the limits listed above.

## Background

ByteProof comes from one idea that runs through the author's work: a security claim made after
a test (revoked, confirmed, fixed, covered) is only as good as the evidence that can be
re-checked. [SessTrace](https://github.com/abdullahzarshaid/sesstrace) applies it to session
revocation. ByteProof applies it to the report.

## Licence

MIT. See [LICENSE](LICENSE). Use it, change it, ship it in your own tooling.

Abdullah Bin Zarshaid, [abdullahzarshaid.com](https://abdullahzarshaid.com)
