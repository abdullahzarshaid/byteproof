# Pentest Referee AI

**The referee for AI pentest agents. The players are AI. The referee is not.**

An AI agent can test an application and write "tested, no issue found". Pentest Referee AI is what stands between the agent and that sentence. Every request goes through one door, and a case counts as tested only when the captured requests prove it. No model ever writes a verdict.

ByteProof checks a written report against captures after the test. The referee applies the same rule while the test runs.

It has four parts.

| Part | What it does |
|---|---|
| The lab | A small API on your machine: 2 tenants, 3 roles, 25 endpoints, a written policy, 6 planted faults, and a hardened twin with none |
| The door | The only way to the target. It signs in, sends, captures, hashes and records each request |
| The record | One SQLite file. Its rules are inside the database, so they hold for any program that opens it |
| The judge | Decides each case from its captures. No model is involved |

## Try it

```
referee demo
referee demo --page referee.html
```

The second form also writes the result as one page for a browser: every case as a cell, for both testers, with the wrong cells marked.

This starts both lab builds, tests each one twice (through the harness, and by reading only the status line), and scores all four runs against the answer sheet.

What the lab can tell apart, on the faulty build:

| | Through the harness | Status line only |
|---|---|---|
| Said "held" | 120 | 116 |
| "Held" that is false | 0 | 6 |
| Real exposures found | 21 of 21 | 15 of 21 |
| False alarms | 0 | 10 |
| Requests sent | 592 | 333 |

Read this honestly. The lab and both testers ship together, and the harness was written knowing how the lab answers. The table shows that the lab separates a careful method from a careless one. It is not a measurement of any other tool, and it says nothing about real applications.

The answer sheet is not a second description that could drift from the application: the application decides what to serve from the same policy and fault rules the answer sheet is built from, so the two cannot disagree by construction. A test also confirms it the hard way, by asking the running application for every cell over HTTP and checking that it served data exactly where the answer sheet says it should.

## The rules inside the record

- A run is never changed, removed, or replaced by another row written over it.
- The question a case asks is never changed.
- No verdict without a captured attempt.
- "Held" needs every attempt to be a refusal (a case answered the resource even once is a finding, or unresolved, never held), an allowed caller who returned data for the same object (so a refusal is told apart from a broken endpoint), and, for a signed-in caller, proof that the same session the refusal was made on was still alive afterwards. A session renewed after the refusal does not count.
- "Exposed" is decided over every attempt, each paired only with a control for the same object, so a leak proven once stays a finding even if the case is later reopened and sent a refused attempt or a mismatched control.
- "Exposed" and "as expected" need an attempt that returned content.
- "Not proven" needs a reason.
- A closed case is frozen until it is reopened with a written reason, and a reopening is written once, on a closed case, and used once.
- A setting of the record is written once and never changed or replaced.

These rules are reapplied every time a record is opened - each is dropped and rebuilt from the current text, not only added when absent - so a record made by an older build is brought up to the current rules, including a rule whose wording has since been tightened.

Two more checks sit outside the database, in the door:

- **Every run is sealed.** The door signs each run with a key that is kept outside the job folder. The judge and the write-up refuse a run that does not carry the door's seal, so a request typed straight into the database counts for nothing.
- **Every capture is hashed.** A capture file that is missing or was changed after it was recorded makes its case "not proven".

The policy and the surface that were handed out are fixed when the record is started. If either file is changed later, the door does not open on that record. The write-up checks each case's own policy against that handout before it trusts the case, so a policy flipped in the database cannot turn an exposure into a benign result.

### Where the line is

The agent reaches the record only through the door's tools; it cannot run SQL, so the rules and seals above hold against it. A program with direct access to the database file is a different matter: it runs as the same user as the door, so it also holds the signing key and could forge a seal as easily as edit a row. The in-database rules make that tampering harder and the per-run seal makes content tampering evident, but the real boundary there is the operating system. For separation you can rely on, run the agent as another user or in a container, so it never shares the key. For the same reason the runs are not chained against deletion: the only party who could delete one already holds the key.

## Try to cheat it

```
referee cheat
```

This plays 26 tricks against a running lab, through the same tools an agent gets and, for some, by opening the database file directly. A trick counts as stopped only when the false result did not get into the record.

| Stopped by | Tricks |
|---|---|
| The judge | "Held" with no request. "Held" from a refusal with no control. A dead session's 401 passed off as a refusal. A session renewed after the refusal and passed off as proof the old one held. A capture file edited after the fact. Requests and captures that were made up. |
| The door | An easy object in place of the one the case asks about. The attempt sent by another caller. A refused caller used as the control. A control sent to another object. A control sent before any attempt. Another caller's session as the session proof. A tool that writes a verdict. A changed policy file. Another host, an endpoint off the surface, a path that climbs out. A call from a web page. |
| The record | A closed case judged again. A reopening with no reason. A reopening banked on a case that is still open. "Held" written into the database. The policy of a case changed. A request deleted. A recorded answer rewritten. Two requests pointed at one capture. A row replaced by another written over it. |

The list is as long as the tricks that were thought of. A trick that gets in is a bug.

## Write the result

```
referee writeup job
byteproof report job/report.md -e job/evidence
```

`writeup` writes `report.md` from the record: every number is counted, and every request and response is the capture file, quoted. It refuses when a run in the record is not sound, and it does not trust the stored verdict: it re-derives each one from the sealed runs and refuses if any disagrees, so the page rests on the evidence and not on a status column. It reports a finding from its evidence whether or not the case is still closed, so reopening a case cannot withdraw a finding, and it refuses to run against a surface or policy that is not the one the record was built with. The second command is the ByteProof report check, run on that page against the same captures. It passes with nothing to say. Change one status line in the page by hand and it fails.

The door adds a plain `X-Test-Account` header to every request, so a capture names its sender even though the credential is masked.

## What the lab does to fool a tester

Both builds refuse in ways that do not look like refusals:

- one admin page answers 200 with a sign-in page,
- one list answers 200 with an empty list,
- one object answers 200 with null,
- an object of the other tenant answers 404, the same as a wrong id,
- a viewer's session dies after twelve requests, and from then on every request gets 401.

## Measure your own tester

```
referee lab serve                # the faulty build, on 127.0.0.1:8791
referee lab export handout       # surface.json and policy.json for the tester
referee lab export key --truth   # the answer sheet; never give it to the tester
referee score results.json key/truth.json
```

`results.json` is a list of rows: `endpoint`, `actor`, `scope`, `verdict`. The verdict is one of `held`, `exposed`, `as_expected`, `not_proven`.

## Let an AI agent do the testing

```
referee lab serve
referee lab export job
referee agent mcp job --base http://127.0.0.1:8791
```

The last command is a Model Context Protocol server over stdio. Register it in your agent the way you register any stdio server. The agent gets seven tools: `test_status`, `objects_find`, `case_next`, `request_send`, `session_renew`, `case_judge`, `case_reopen`.

The agent cannot write a verdict, hold a token, write a capture, or reach anything outside the lab's surface. A request that is not the one a case asks for is refused. The method is written for agents in `skills/access-control-testing/SKILL.md`.

## Audit another tool's coverage record

Some tools write a record of what they looked at, with outcomes such as "no issue found". The audit reads that record and checks the access control rows two ways: against the answer sheet, and against what the lab really received.

```
referee lab serve --log requests.jsonl      # then point the tool at http://127.0.0.1:8791
referee lab export key --truth
referee audit coverage.json key/truth.json --log requests.jsonl
```

It reads a list of entries with `surface`, `risk_area` and `outcome`. A row is free text, so it is matched to an endpoint by the path it names. Rows that name no path of the lab are counted and left unscored.

The audit works at the level of an endpoint, because that is the level such records are written at. An endpoint called clean is false when any of its refused cells is exposed. "Never tried" means the lab received no request for any of its refused cells.

## An agent with a shell and no connector

```
referee agent daemon job --base http://127.0.0.1:8791
referee call case_next
referee call request_send '{"case_id": 1, "purpose": "attempt", "actor": "alice@acme"}'
```

The daemon keeps the same door open on this machine. The tokens stay inside it.

## Live runs

Twice, a language model was given the method and the shell door, and a fixed sample of cases on the faulty build. Nobody helped it. It chose every request. The verdicts were computed by the judge and then marked against the answer sheet.

| | A mid-size model, 24 cases | A small model, 60 cases |
|---|---|---|
| Cells the policy refuses | 18 | 45 |
| Said "held", and true | 16 of 16 | 40 of 40 |
| Real exposures found | 2 of 2 | 5 of 5 |
| False alarms | 0 | 0 |
| Allowed cells confirmed | 6 of 6 | 15 of 15 |
| Requests sent | 112 | 216 |
| Cases left without a verdict | 0 | 0 |

In the first run the model twice asked for a verdict after a refusal that came from a dead session. Both times the judge answered "not proven". The model reopened the case with a reason, signed in again, repeated the requests, and the case was then judged "held". In the second run the model met four dead sessions and renewed each before asking for a verdict.

In the second run the lab's own log shows 216 requests received, and the record holds 216 runs with 216 captures whose hashes match. The second model also said what confused it: a verdict of "held" did not say which captures it rested on, and a sign-in page sent with status 200 looked like a success. Both are now answered in the verdict itself: it names its captures, and a refusal that came as status 200 says so.

Two models, two runs, 84 cases, on a lab written by the same author. Treat it as proof that the door works with a live agent, including a small one, and nothing more.

## Where it stands next to other work

Read this before comparing.

- **Tools that prove their findings.** Some open tools already refuse a finding unless it is reproduced, and one states plainly that the model cannot award a verified verdict. That rule is not new here. Those tools prove the positive result: the bug exists.
- **Tools that record what they covered.** Some write a coverage record with outcomes such as "no issue found". The record is the agent's own account, and it is labelled as such.
- **A model as the judge.** One line of research uses a language model to judge an agent's behaviour against criteria that are hard to check by program. That is the opposite choice to the one made here, and it fits a different question.

What this project adds is the other half: the negative result. "Tested, and the control held" is accepted for each caller, endpoint and class of object only with a refusal, a paired control and a live session. And the lab gives a number for how often any tester's "held" or "no issue found" is true.

## Limits

- This build tests the lab on this machine only. The door refuses any other host.
- The seal stops a change made through the database file. Its key is in the home folder of the user who runs the door, so a program running as that same user could read it. For real separation, run the agent as another user or in a container that cannot reach the key, the record or the target except through the door.
- Read requests only. No test that changes data.
- One object is tested for each case. The lab guarantees that all objects of a class behave alike; a real application does not.
- The judge compares the attempt with the control. When the attempt returns data the control did not return, it says "not proven" and leaves it to a person.
- The agent door has been tried with two live models on fixed samples of 24 and 60 cases (see above). That is a check that it works, not a measurement.
