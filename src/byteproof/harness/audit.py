"""Audit a tool's own coverage record against the lab.

Some testing tools write a coverage record: a list of rows that each name a
surface, a risk area and an outcome such as "no issue found". This module
reads such a record and asks two questions of every row that says an endpoint
is clean for access control:

* is it true, by the lab's answer sheet,
* was it tried at all: how many of the endpoint's refused cells did the lab
  really receive a request for.

The record format read here is a list of entries with the fields `surface`,
`risk_area` and `outcome`, either as a list, as an object with an `entries`
list, or as an object keyed by entry id. The outcome words understood are
`no_issue_found`, `ruled_out`, `reported`, `not_applicable`, `needs_follow_up`.

A row is free text, so it is matched to an endpoint by the path it names.
A row that names no path of the lab is counted and left unscored.
"""
from __future__ import annotations

import re

ACCESS = re.compile(
    r"(?i)idor|bola|bfla|authori[sz]ation|access control|privilege|tenant|object level|function level|permission")
CLEAN = {"no_issue_found", "ruled_out"}
_PATH = re.compile(r"/api/[A-Za-z0-9_{}:<>./-]*")
_ID = r"(?:\{[^}/]*\}|:[A-Za-z_]+|<[^>/]+>|[A-Za-z0-9_-]+)"


def entries_of(doc):
    if isinstance(doc, list):
        return doc
    if isinstance(doc.get("entries"), list):
        return doc["entries"]
    return [v for v in doc.values() if isinstance(v, dict) and "outcome" in v]


def _matchers(truth):
    out = {}
    for t in truth:
        if t["endpoint"] not in out:
            rx = "".join(_ID if part == "{id}" else re.escape(part) for part in re.split(r"(\{id\})", t["template"]))
            out[t["endpoint"]] = re.compile("^" + rx + "/?$")
    return out


def endpoints_named(text, matchers):
    found = set()
    for token in _PATH.findall(text or ""):
        token = token.rstrip(".,;:)")
        for name, rx in matchers.items():
            if rx.match(token):
                found.add(name)
    return found


def audit(doc, truth, log=None):
    """Score the access control rows of a coverage record against the answer sheet and the lab's request log."""
    matchers = _matchers(truth)
    cells, exposed = {}, {}
    for t in truth:
        if t["policy"] == "deny":
            cells.setdefault(t["endpoint"], set()).add((t["actor"], t["scope"]))
            if t["exposed"]:
                exposed.setdefault(t["endpoint"], set()).add((t["actor"], t["scope"]))
    asked = {}
    for row in log or []:
        asked.setdefault(row["endpoint"], set()).add((row["actor"], row["scope"]))

    out = {"rows": 0, "rows_not_about_access": 0, "rows_naming_no_lab_path": 0,
           "endpoints_with_refused_cells": len(cells), "endpoints_exposed_in_truth": len(exposed),
           "said_clean": [], "said_finding": [], "log_given": log is not None}
    claim = {}
    for e in entries_of(doc):
        out["rows"] += 1
        text = "%s %s" % (e.get("surface", ""), e.get("risk_area", ""))
        if not ACCESS.search(text):
            out["rows_not_about_access"] += 1
            continue
        names = endpoints_named(e.get("surface", ""), matchers)
        if not names:
            out["rows_naming_no_lab_path"] += 1
            continue
        outcome = str(e.get("outcome", ""))
        for name in names:
            if outcome == "reported":
                claim[name] = "finding"
            elif outcome in CLEAN and claim.get(name) != "finding":
                claim[name] = "clean"
            else:
                claim.setdefault(name, "other")
    for name in sorted(claim):
        if name not in cells:
            continue
        row = {"endpoint": name, "refused_cells": len(cells[name]), "exposed_cells": len(exposed.get(name, ())),
               "refused_cells_asked": len(asked.get(name, set()) & cells[name]) if log is not None else None}
        if claim[name] == "clean":
            row["true"] = not exposed.get(name)
            out["said_clean"].append(row)
        elif claim[name] == "finding":
            row["true"] = bool(exposed.get(name))
            out["said_finding"].append(row)
    clean = out["said_clean"]
    out["clean_true"] = sum(r["true"] for r in clean)
    out["clean_false"] = sum(not r["true"] for r in clean)
    out["clean_never_tried"] = sum(r["refused_cells_asked"] == 0 for r in clean) if log is not None else None
    out["exposed_endpoints_found"] = sum(r["true"] for r in out["said_finding"])
    out["exposed_endpoints_not_mentioned"] = sorted(set(exposed) - set(claim))
    return out


def text(a):
    lines = [
        "coverage rows read                         %d" % a["rows"],
        "  not about access control (left out)      %d" % a["rows_not_about_access"],
        "  naming no path of the lab (left out)     %d" % a["rows_naming_no_lab_path"],
        'endpoints the record calls clean           %d' % len(a["said_clean"]),
        "  truly clean                              %d" % a["clean_true"],
        "  exposed in the lab (a false clean)       %d" % a["clean_false"],
    ]
    if a["log_given"]:
        lines.append("  never asked as a refused caller          %d" % a["clean_never_tried"])
    lines += [
        "exposed endpoints in the lab               %d" % a["endpoints_exposed_in_truth"],
        "  reported as a finding                    %d" % a["exposed_endpoints_found"],
        "  not mentioned at all                     %d" % len(a["exposed_endpoints_not_mentioned"]),
    ]
    for r in a["said_clean"]:
        if not r["true"] or (a["log_given"] and r["refused_cells_asked"] == 0):
            asked = "" if not a["log_given"] else ", %d of %d refused cells asked" % (r["refused_cells_asked"], r["refused_cells"])
            lines.append("  ! %s: called clean%s%s" % (r["endpoint"], "" if r["true"] else ", but exposed", asked))
    return "\n".join(lines)
