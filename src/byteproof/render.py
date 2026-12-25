"""Turn a verdict record into text, Markdown, JSON or SARIF."""
from __future__ import annotations

import json
import textwrap

from .rules import BLOCK, INFO, RULES, WARN

_HEAD = {BLOCK: "BLOCKERS", WARN: "WARNINGS", INFO: "NOTES"}


def _stats_lines(v):
    lines = []
    ev = v["evidence"]
    line = "Evidence   %d file(s), %d HTTP exchange(s)" % (ev["files"], ev["exchanges"])
    if ev.get("ledger_head"):
        line += ", ledger head %s" % ev["ledger_head"][:16]
    lines.append(line)
    rep = v["stats"].get("report")
    if rep:
        lines.append("Report     %s: %d request(s) printed as proof, %d matched a capture in full" % (
            v["inputs"]["report"], rep["requests"], rep["matched"]))
    cov = v["stats"].get("coverage")
    if cov:
        lines.append("Coverage   %d of %d endpoint(s) closed with proof or a signed waiver" % (
            cov["closed"], cov["endpoints"]))
    return lines


def text(v, width=100):
    out = ["ByteProof %s   engagement: %s" % (v["version"], v["engagement"]), ""]
    out += _stats_lines(v)
    out.append("")
    out.append("%s   %d blocker(s), %d warning(s)" % (v["verdict"], v["blockers"], v["warnings"]))
    for problem in v["input_problems"]:
        out.append("  input problem: %s" % problem)
    for level in (BLOCK, WARN, INFO):
        rows = [r for r in v["results"] if r["level"] == level]
        if not rows:
            continue
        out += ["", _HEAD[level]]
        for r in rows:
            out.append("  %s  %s" % (r["rule"], r["title"]))
            body = "%s: %s" % (r["subject"], r["message"])
            out += textwrap.wrap(body, width=width, initial_indent="         ", subsequent_indent="         ")
            if r["where"]:
                out.append("         at %s" % r["where"])
    if v["ignored"]:
        out += ["", "IGNORED BY CONFIGURATION"]
        for r in v["ignored"]:
            out.append("  %s  %s: %s" % (r["rule"], r["subject"], r["ignored_because"]))
    out += ["", "Checked      %s" % (", ".join(v["checks_run"]) or "nothing")]
    for skipped in v["not_checked"]:
        out.append("Not checked  %s (%s)" % (skipped["group"], skipped["reason"]))
    for note in v["inputs"].get("report_notes", []):
        out.append("Note         %s" % note)
    out += [""] + textwrap.wrap(v["note"], width=width)
    return "\n".join(out) + "\n"


def markdown(v):
    out = ["# ByteProof verdict: %s" % v["verdict"], "",
           "Engagement `%s`, generated %s by ByteProof %s." % (v["engagement"], v["generated_utc"], v["version"]), ""]
    out += ["- " + line for line in _stats_lines(v)]
    out += ["- Blockers: %d" % v["blockers"], "- Warnings: %d" % v["warnings"], ""]
    for level in (BLOCK, WARN, INFO):
        rows = [r for r in v["results"] if r["level"] == level]
        if not rows:
            continue
        out += ["## %s" % _HEAD[level].capitalize(), "", "| Rule | Subject | What was found | Where |", "|---|---|---|---|"]
        for r in rows:
            cells = [r["rule"], r["subject"], "%s. %s" % (r["title"], r["message"]), r["where"]]
            out.append("| " + " | ".join(str(c).replace("|", "\\|").replace("\n", " ") for c in cells) + " |")
        out.append("")
    out.append("Checked: %s." % (", ".join(v["checks_run"]) or "nothing"))
    for skipped in v["not_checked"]:
        out.append("Not checked: %s (%s)." % (skipped["group"], skipped["reason"]))
    out += ["", v["note"], ""]
    return "\n".join(out)


def as_json(v):
    return json.dumps(v, indent=2, sort_keys=False) + "\n"


def sarif(v):
    """A minimal SARIF 2.1.0 log, so results can be shown by code scanning tools."""
    level = {BLOCK: "error", WARN: "warning", INFO: "note"}
    used = sorted({r["rule"] for r in v["results"]})
    return json.dumps({
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {"driver": {
                "name": "ByteProof", "version": v["version"],
                "rules": [{"id": rid, "shortDescription": {"text": RULES[rid][2]}} for rid in used],
            }},
            "results": [{
                "ruleId": r["rule"], "level": level[r["level"]],
                "message": {"text": "%s: %s" % (r["subject"], r["message"])},
                "locations": [{"physicalLocation": {"artifactLocation": {
                    "uri": (r["where"].split(",")[0].split(" #")[0] or v["engagement"])}}}],
            } for r in v["results"]],
        }],
    }, indent=2) + "\n"


FORMATS = {"text": text, "md": markdown, "json": as_json, "sarif": sarif}
