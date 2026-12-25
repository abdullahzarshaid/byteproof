# Using ByteProof with an AI agent

`byteproof mcp <folder>` starts a Model Context Protocol server on standard input and output. It
needs no extra package and makes no network request. It was exercised with the official Python
MCP client.

## Setup

Claude Code:

```bash
claude mcp add byteproof -- byteproof mcp /path/to/myjob
```

Claude Desktop, Cursor and other clients that read an `mcpServers` block:

```json
{
  "mcpServers": {
    "byteproof": { "command": "byteproof", "args": ["mcp", "/path/to/myjob"] }
  }
}
```

One line for the agent's instructions:

> Before you state that a finding is confirmed, that an endpoint is covered or that a report is
> ready, ask the byteproof server. Paste proof from `evidence_quote`; never write a request, a
> status code or a response from memory.

## Tools

| Tool | Purpose |
|---|---|
| `evidence_list` | Find requests in the evidence by method, path or status. |
| `evidence_quote` | Return one exchange exactly as captured, credentials masked. |
| `evidence_seal` | Record hashes for capture files that are not yet in the ledger. |
| `evidence_assert` | Store text the agent typed itself. Recorded with origin `asserted` and never read as a capture. |
| `finding_propose` | Propose a finding. Saved as `confirmed`, `fixed` or `not_fixed` only when it states what the capture must show (`expect`) and nothing blocks it; otherwise saved as a draft with the reasons. `accepted` and `withdrawn` are refused: those are a person's decisions. A record made by a person is not changed. |
| `report_check` | Check a report file or Markdown text against the evidence. |
| `coverage_status` | Which endpoints are closed, which are open. |
| `coverage_record` | Record `pass`, `finding`, `gap` or `pending` for an endpoint. `pass` and `finding` are refused without a real capture that reaches the endpoint. `not_applicable` is saved as `pending` with the proposal noted, for a person to decide. The answer carries `closed`, which is true only for a row that closes the endpoint. A row a person closed is not changed. |
| `verdict` | Run every check. |
| `explain_rule` | What a rule means and what to do. |

## The separation this gives you

| Failure seen with agents | What stops it |
|---|---|
| A 401 or a sign-in page recorded as a successful test | `finding_propose` returns BP204 or BP207 and saves a draft |
| A response written from memory in the report | `report_check` returns BP301, BP302, BP303 or BP305 |
| A count that sounds right | BP213 recomputes it |
| "All endpoints tested" | `coverage_status` lists what is open; `coverage_record` refuses a row with no capture |
| An approval the agent wrote for itself | A waiver cannot be recorded through the server |
| A capture the agent typed | `evidence_assert` marks it as a note; a note is never read as a capture, so it supports no finding, no coverage row and no line of a report |
| A refusal offered as proof that access was gained | `finding_propose` keeps it a draft (BP220): a person confirms a finding whose proof is a refusal |
| A finding left as a draft but written into the report | BP318 |
| An edited capture | BP102, from the ledger |

## What this cannot stop

An agent with a shell can write a file into the evidence folder and then seal it as if a capture
tool had produced it. ByteProof cannot see how a file came to exist. For a strong separation:

1. Let the proxy or the capture script write the evidence folder, and give the agent read access
   to it only.
2. Run `byteproof seal` yourself, or from the capture script, not from the agent.
3. Keep the ledger head that `seal` prints outside the agent's reach and give it to the final
   check: `byteproof check myjob --expect-head <head>`. A ledger rebuilt by the agent then fails
   with BP110.
