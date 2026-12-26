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
from .run import decide, exposing_attempt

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
    read_body = lambda cap: read_capture(door.evidence / cap)

    # No run may point at a case that is not in the record, so a deleted case cannot leave its
    # evidence orphaned and uncounted.
    case_ids = {c["id"] for c in cases}
    for r in store.runs():
        if r["case_id"] is not None and r["case_id"] not in case_ids:
            raise NotSound("a run points at case %s, which is not in the record" % r["case_id"])

    # The page rests on two trusted things only: the handout the record was opened with (its
    # fixed surface and policy) and the sealed runs. Never the mutable case row. For each case:
    # check its question against the handout, check that its sealed runs are its own, and derive
    # the verdict those runs imply. Exposure is decided over EVERY attempt, each against a control
    # for the same object, so a leak proven once stays a finding even if the case is later reopened
    # and sent a refused attempt or a mismatched control. For a case that has been CLOSED, the
    # stored verdict must match the evidence - a closed verdict a dropped trigger forged, or an
    # exposure hidden behind a 'held', is caught here. An open case carries no verdict to trust: its
    # status column is ignored and it is reported from its evidence alone.
    expo = {}

    def implied(c):
        runs_c = store.runs(c["id"])
        for r in runs_c:
            if r["purpose"] in ("attempt", "session") and r["actor"] != c["actor"]:
                raise NotSound("a %s run of %s/%s was made by %s, not the case's own caller"
                               % (r["purpose"], c["endpoint"], c["actor"], r["actor"]))
            if r["purpose"] == "control" and r["actor"] == c["actor"]:
                raise NotSound("the control of %s/%s was made by the case's own caller" % (c["endpoint"], c["actor"]))
        if not any(r["purpose"] == "attempt" for r in runs_c):
            return "planned"
        att, ctl = exposing_attempt(c, runs_c, read_body)
        if att is not None:
            expo[c["id"]] = (att, ctl)
            return "exposed"
        verdict = decide(c, runs_c, read_body)[0]
        if verdict == "exposed":   # decide and exposing_attempt share one rule, so this cannot happen
            raise NotSound("the exposure rule disagreed with itself for %s/%s" % (c["endpoint"], c["actor"]))
        return verdict

    imp = {}
    for c in cases:
        if door.policy.get((c["endpoint"], c["actor"], c["scope"])) != c["policy"]:
            raise NotSound("the policy recorded for %s/%s does not match the handout" % (c["endpoint"], c["actor"]))
        if bool(c["needs_session"]) != (c["actor"] != door.anonymous):
            raise NotSound("the session requirement recorded for %s/%s does not match the handout" % (c["endpoint"], c["actor"]))
        if c["closed"] and c["status"] == "planned":
            raise NotSound("the case %s/%s is closed with no verdict" % (c["endpoint"], c["actor"]))
        imp[c["id"]] = implied(c)
        if c["closed"] and imp[c["id"]] != c["status"]:
            raise NotSound("the stored verdict for %s/%s does not match its sealed runs "
                           "(record says %s, the evidence implies %s)" % (c["endpoint"], c["actor"], c["status"], imp[c["id"]]))

    # A verdict counts as a result only when the case is closed on it. A held, as-expected or
    # not-proven case that was reopened is no longer final, so it is not counted as proven; but an
    # exposure the evidence still shows is reported as a finding whether the case is closed or
    # reopened, so it cannot be buried by reopening.
    final = lambda c, kind: imp[c["id"]] == kind and c["closed"]
    n = Counter()
    for c in cases:
        if imp[c["id"]] == "exposed":
            n["exposed"] += 1
        elif final(c, "held"):
            n["held"] += 1
        elif final(c, "as_expected"):
            n["as_expected"] += 1
        elif final(c, "not_proven"):
            n["not_proven"] += 1
        else:
            n["planned"] += 1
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
        if imp[c["id"]] == "exposed":
            exposed[c["endpoint"]].append(c)
    out += ["## Findings", ""]
    if not exposed:
        out += ["No case that the policy refuses was answered.", ""]
    for i, name in enumerate(sorted(exposed), 1):
        group, e = exposed[name], endpoints[name]
        first = sorted(group, key=lambda c: 0 if c["closed"] else 1)[0]   # quote a closed one if there is one
        attempt, control = expo[first["id"]]                              # the attempt that leaked and its control
        out += ["### F-%02d: %s %s answers callers the policy refuses" % (i, e["method"], e["template"]), "",
                "The written policy refuses these callers. The application answered them with the same content it "
                "gives an allowed caller.", "",
                "| Caller | Object |", "|---|---|"]
        out += ["| %s | %s |" % (c["actor"], SCOPE_WORDS[c["scope"]].strip(" ()") or "none") for c in group]
        if any(not c["closed"] for c in group):
            out += ["", "One of these cases has been reopened and is being looked at again. It is kept here because "
                    "its evidence still proves the exposure; reopening a case does not withdraw a finding."]
        out += ["", "The request by `%s`, which the policy refuses%s:" % (first["actor"], SCOPE_WORDS[first["scope"]]), "",
                _quote(door.evidence, attempt["capture"]), "",
                "The same request by `%s`, which the policy allows:" % control["actor"], "",
                _quote(door.evidence, control["capture"]), ""]

    held = Counter(c["endpoint"] for c in cases if final(c, "held"))
    out += ["## Refusals that were proven", "",
            "For each of these, the record holds the refusal, the same request answered for an allowed caller, and, "
            "for a signed-in caller, a session check after the refusal.", "",
            "| Endpoint | Refused callers proven |", "|---|---|"]
    out += ["| %s %s | %d |" % (endpoints[k]["method"], endpoints[k]["template"], held[k]) for k in sorted(held)]
    out += [""]

    rest = [c for c in cases if imp[c["id"]] != "exposed" and not final(c, "held") and not final(c, "as_expected")]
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
