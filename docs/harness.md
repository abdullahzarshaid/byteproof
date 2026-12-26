# The access control harness and its lab

ByteProof checks a report against captures after the test. The harness applies the same idea during the test: a case counts as tested only when the captures prove it.

It has four parts.

| Part | What it does |
|---|---|
| The lab | A small API on your machine: 2 tenants, 3 roles, 25 endpoints, a written policy, 6 planted faults, and a hardened twin with none |
| The door | The only way to the target. It signs in, sends, captures, hashes and records each request |
| The record | One SQLite file. Its rules are inside the database, so they hold for any program that opens it |
| The judge | Decides each case from its captures. No model is involved |

## Try it

```
byteproof harness demo
```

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

## The rules inside the record

- A run is never changed or removed.
- The question a case asks is never changed.
- No verdict without a captured attempt.
- "Held" needs three things: a refusal, a control request by an allowed caller that returned data, and, for a signed-in caller, a session check after the refusal.
- "Exposed" and "as expected" need an attempt that returned content.
- "Not proven" needs a reason.
- A closed case is frozen until it is reopened with a written reason.

## What the lab does to fool a tester

Both builds refuse in ways that do not look like refusals:

- one admin page answers 200 with a sign-in page,
- one list answers 200 with an empty list,
- one object answers 200 with null,
- an object of the other tenant answers 404, the same as a wrong id,
- a viewer's session dies after twelve requests, and from then on every request gets 401.

## Measure your own tester

```
byteproof lab serve                # the faulty build, on 127.0.0.1:8791
byteproof lab export handout       # surface.json and policy.json for the tester
byteproof lab export key --truth   # the answer sheet; never give it to the tester
byteproof harness score results.json key/truth.json
```

`results.json` is a list of rows: `endpoint`, `actor`, `scope`, `verdict`. The verdict is one of `held`, `exposed`, `as_expected`, `not_proven`.

## Let an AI agent do the testing

```
byteproof lab serve
byteproof lab export job
byteproof harness mcp job --base http://127.0.0.1:8791
```

The last command is a Model Context Protocol server over stdio. Register it in your agent the way you register any stdio server. The agent gets seven tools: `test_status`, `objects_find`, `case_next`, `request_send`, `session_renew`, `case_judge`, `case_reopen`.

The agent cannot write a verdict, hold a token, write a capture, or reach anything outside the lab's surface. A request that is not the one a case asks for is refused. The method is written for agents in `skills/access-control-testing/SKILL.md`.

## Limits

- This build tests the lab on this machine only. The door refuses any other host.
- Read requests only. No test that changes data.
- One object is tested for each case. The lab guarantees that all objects of a class behave alike; a real application does not.
- The judge compares the attempt with the control. When the attempt returns data the control did not return, it says "not proven" and leaves it to a person.
- The agent connector is tested at the protocol level. It has not yet been measured with a live model.
