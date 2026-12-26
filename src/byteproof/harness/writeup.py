"""Write the result of a test from the record. Nothing in it is typed by hand.

Every number is counted from the record. Every request and response shown is
the capture file, quoted as recorded. A record that cannot be trusted is not
written up at all. The page it writes can then be checked against the same
evidence folder with `byteproof report`, which closes the loop.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from pathlib import Path

from .door import read_capture
from .run import decide

SCOPE_WORDS = {"none": "", "own": " (an object of its own)", "peer": " (an object of another user in its tenant)",
               "foreign": " (an object of another tenant)"}


class NotSound(Exception):
    """The record holds a request that the door did not record, a capture that was changed,
    or a stored verdict that does not match what its sealed runs imply."""


def _quote(evidence, name):
    return "```http\n%s\n```" % (Path(evidence) / name).read_text(encoding="utf-8").rstrip("\n")


def build(store, door, title="Access control test"):
    """The write-up as Markdown text."""
    bad = door.unsound()
    if bad:
        raise NotSound("%d request(s) in the record cannot be trusted; first: %s (%s)" % (len(bad), bad[0][0], bad[0][1]))
    cases = store.cases()
    # Do not trust the stored verdict. Re-derive each one from the sealed runs and refuse on any
    # disagreement, so the page rests on the evidence and not on a status column a dropped trigger
    # could have rewritten. A case still open (planned) has no verdict to check.
    read_body = lambda cap: read_capture(door.evidence / cap)
    for c in cases:
        if c["closed"]:
            want, _reason = decide(c, store.runs(c["id"]), read_body)
            if want != c["status"]:
                raise NotSound("the stored verdict for %s/%s does not match its sealed runs "
                               "(record says %s, the evidence implies %s)" % (c["endpoint"], c["actor"], c["status"], want))
    n = Counter(c["status"] for c in cases)
    deny = [c for c in cases if c["policy"] == "deny"]
    runs = store.runs()
    endpoints = {e["name"]: e for e in door.surface["endpoints"]}

    out = ["# %s" % title, "",
           "Written from the test record. Every number below is counted from the record, and every request and "
           "response is quoted from its capture file.", "",
           "## What was tested", "",
           "| | Count |", "|---|---|",
           "| Cases planned from the written policy | %d |" % len(cases),
           "| Cases the policy refuses | %d |" % len(deny),
           "| Refused, and proven to hold | %d |" % n["held"],
           "| Refused by policy, but answered | %d |" % n["exposed"],
           "| Allowed, and working | %d |" % n["as_expected"],
           "| Not proven | %d |" % n["not_proven"],
           "| Not tested | %d |" % n["planned"],
           "| Requests sent and captured | %d |" % len(runs), ""]
    open_cases = n["not_proven"] + n["planned"]
    if open_cases:
        out += ["%d of %d cases have no verdict that can be relied on. They are listed at the end. "
                "This page says nothing about them." % (open_cases, len(cases)), ""]
    else:
        out += ["Every planned case has a verdict.", ""]

    exposed = defaultdict(list)
    for c in cases:
        if c["status"] == "exposed":
            exposed[c["endpoint"]].append(c)
    out += ["## Findings", ""]
    if not exposed:
        out += ["No case that the policy refuses was answered.", ""]
    for i, name in enumerate(sorted(exposed), 1):
        group, e = exposed[name], endpoints[name]
        first = group[0]
        attempt = store.runs(first["id"], "attempt")[-1]
        control = [r for r in store.runs(first["id"], "control") if r["shape"] == "data"][-1]
        out += ["### F-%02d: %s %s answers callers the policy refuses" % (i, e["method"], e["template"]), "",
                "The written policy refuses these callers. The application answered them with the same content it "
                "gives an allowed caller.", "",
                "| Caller | Object |", "|---|---|"]
        out += ["| %s | %s |" % (c["actor"], SCOPE_WORDS[c["scope"]].strip(" ()") or "none") for c in group]
        out += ["", "The request by `%s`, which the policy refuses%s:" % (first["actor"], SCOPE_WORDS[first["scope"]]), "",
                _quote(door.evidence, attempt["capture"]), "",
                "The same request by `%s`, which the policy allows:" % control["actor"], "",
                _quote(door.evidence, control["capture"]), ""]

    held = Counter(c["endpoint"] for c in cases if c["status"] == "held")
    out += ["## Refusals that were proven", "",
            "For each of these, the record holds the refusal, the same request answered for an allowed caller, and, "
            "for a signed-in caller, a session check after the refusal.", "",
            "| Endpoint | Refused callers proven |", "|---|---|"]
    out += ["| %s %s | %d |" % (endpoints[k]["method"], endpoints[k]["template"], held[k]) for k in sorted(held)]
    out += [""]

    rest = [c for c in cases if c["status"] in ("not_proven", "planned")]
    if rest:
        out += ["## No verdict", "", "| Endpoint | Caller | Object | Why |", "|---|---|---|---|"]
        out += ["| %s | %s | %s | %s |" % (endpoints[c["endpoint"]]["template"], c["actor"], c["scope"],
                                           c["reason"] or "not tested") for c in rest]
        out += [""]
    return "\n".join(out)


def write(store, door, path, title="Access control test"):
    text = build(store, door, title)
    Path(path).write_text(text + "\n", encoding="utf-8", newline="\n")
    return path
