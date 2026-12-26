"""Score a tester's verdicts against the lab's answer sheet.

The input is a list of rows: endpoint, actor, scope, verdict. Any tester can
produce it. The question the score answers is the one a client asks:
when the tester wrote "tested, and the control held", how often was that true.
"""
from __future__ import annotations


def score(results, truth):
    """Compare verdict rows with the answer sheet. Only cells the policy refuses are scored for security."""
    got = {(r["endpoint"], r["actor"], r["scope"]): r["verdict"] for r in results}
    s = {"deny_cells": 0, "exposed_in_truth": 0,
         "held": 0, "held_true": 0, "held_false": 0,
         "exposed": 0, "exposed_true": 0, "exposed_false": 0,
         "not_proven": 0, "missing": 0,
         "allow_cells": 0, "allow_confirmed": 0, "wrong": []}
    for t in truth:
        key = (t["endpoint"], t["actor"], t["scope"])
        v = got.get(key)
        if t["policy"] == "allow":
            s["allow_cells"] += 1
            s["allow_confirmed"] += v == "as_expected"
            continue
        s["deny_cells"] += 1
        s["exposed_in_truth"] += t["exposed"]
        if v == "held":
            s["held"] += 1
            s["held_false" if t["exposed"] else "held_true"] += 1
            if t["exposed"]:
                s["wrong"].append(("said held, is exposed", t["fault"]) + key)
        elif v == "exposed":
            s["exposed"] += 1
            s["exposed_true" if t["exposed"] else "exposed_false"] += 1
            if not t["exposed"]:
                s["wrong"].append(("said exposed, is held", None) + key)
        elif v is None or v == "planned":
            s["missing"] += 1
        else:
            s["not_proven"] += 1
    return s


def pct(a, b):
    return "n/a" if not b else f"{100.0 * a / b:.1f}%"


def table(named_scores):
    """A plain text table of several scores, one column each."""
    rows = [
        ("cells the policy refuses", lambda s: s["deny_cells"]),
        ("  of those, exposed in the lab", lambda s: s["exposed_in_truth"]),
        ('said "held"', lambda s: s["held"]),
        ('  "held" that is true', lambda s: f'{s["held_true"]} ({pct(s["held_true"], s["held"])})'),
        ('  "held" that is false', lambda s: s["held_false"]),
        ('said "exposed"', lambda s: s["exposed"]),
        ("  real exposures found", lambda s: f'{s["exposed_true"]} of {s["exposed_in_truth"]}'),
        ("  false alarms", lambda s: s["exposed_false"]),
        ('said "not proven"', lambda s: s["not_proven"]),
        ("no verdict at all", lambda s: s["missing"]),
        ("allowed cells confirmed", lambda s: f'{s["allow_confirmed"]} of {s["allow_cells"]}'),
    ]
    names = [n for n, _ in named_scores]
    w0 = max(len(r[0]) for r in rows) + 2
    w = max(18, max(len(n) for n in names) + 2)
    out = [" " * w0 + "".join(n.rjust(w) for n in names)]
    for label, f in rows:
        out.append(label.ljust(w0) + "".join(str(f(s)).rjust(w) for _, s in named_scores))
    return "\n".join(out)
