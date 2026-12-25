"""Turn a verdict record into text, Markdown, JSON or SARIF."""
from __future__ import annotations

import json
import textwrap

from .rules import BLOCK, INFO, RULES, WARN

_HEAD = {BLOCK: "BLOCKERS", WARN: "WARNINGS", INFO: "NOTES"}


def _report_line(v):
    rep = v["stats"]["report"]
    parts = ["%d matched a capture in full" % rep["matched"]]
    for key, words in (("request_only", "printed without an answer"), ("placeholder", "matched through a placeholder in the address"),
                       ("response_only", "matched a capture that holds only the response"),
                       ("unread_blocks", "block(s) that read like proof could not be read"),
                       ("stated_in_text", "statement(s) in the text not supported")):
        if rep.get(key):
            parts.append("%d %s" % (rep[key], words))
    return "%s: %d request(s) printed as proof, %s" % (v["inputs"]["report"], rep["requests"], ", ".join(parts))


def _coverage_line(v):
    cov = v["stats"]["coverage"]
    line = "%d of %d endpoint(s) closed: %d with a capture, %d waived or not applicable" % (
        cov["closed"], cov["endpoints"], cov.get("tested", 0), cov.get("untested", 0))
    if cov.get("not_on_map"):
        line += "; %d more seen in the evidence are not on the map" % cov["not_on_map"]
    return line


def _findings_line(v):
    f = v["stats"]["findings"]
    return "%d record(s), %d checked against captures, %d of those state what the capture shows" % (
        f["records"], f["with_evidence"], f["with_expect"])


def _verdict_line(v):
    line = "%s   %d blocker(s), %d warning(s)" % (v["verdict"], v["blockers"], v["warnings"])
    if v.get("ignored_blockers"):
        line += ", %d blocker(s) silenced by an ignore entry" % v["ignored_blockers"]
    if v["verdict"] == "NOT CHECKED":
        line += ("   an input could not be read" if v.get("input_problems")
                 else "   nothing was found that could be compared with the evidence")
    return line


def _stats_lines(v):
    lines = []
    ev = v["evidence"]
    line = "Evidence   %d file(s), %d HTTP exchange(s)" % (ev["files"], ev["exchanges"])
    if ev.get("not_read"):
        line += ", %d file(s) not read as HTTP" % len(ev["not_read"])
    if ev.get("ledger_head"):
        line += ", ledger head %s" % ev["ledger_head"][:16]
        line += " (as recorded)" if ev.get("ledger_head_expected") and ev["ledger_head"].startswith(
            ev["ledger_head_expected"]) else ""
    lines.append(line)
    if v["stats"].get("findings"):
        lines.append("Findings   " + _findings_line(v))
    if v["stats"].get("report"):
        lines.append("Report     " + _report_line(v))
    if v["stats"].get("coverage"):
        lines.append("Coverage   " + _coverage_line(v))
    return lines


def text(v, width=100):
    out = ["ByteProof %s   engagement: %s" % (v["version"], v["engagement"]), ""]
    out += _stats_lines(v)
    out.append("")
    out.append(_verdict_line(v))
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
        for rule, count in sorted(v.get("not_listed", {}).items()):
            if RULES[rule][0] == level:
                out.append("  %s  and %d more of the same kind, not listed" % (rule, count))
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


def _md(value):
    """Text from a capture can hold markup; in a Markdown cell it is shown, never run."""
    text = str(value).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return text.replace("|", "\\|").replace("`", "'").replace("\n", " ")


def markdown(v):
    out = ["# ByteProof verdict: %s" % v["verdict"], "",
           "Engagement `%s`, generated %s by ByteProof %s." % (v["engagement"], v["generated_utc"], v["version"]), ""]
    out += ["- " + _md(line) for line in _stats_lines(v)]
    out += ["- Blockers: %d" % v["blockers"], "- Warnings: %d" % v["warnings"]]
    if v.get("ignored_blockers"):
        out.append("- Blockers silenced by an ignore entry: %d" % v["ignored_blockers"])
    out += ["- Input problem: %s" % _md(p) for p in v["input_problems"]]
    out.append("")
    for level in (BLOCK, WARN, INFO):
        rows = [r for r in v["results"] if r["level"] == level]
        if not rows:
            continue
        out += ["## %s" % _HEAD[level].capitalize(), "", "| Rule | Subject | What was found | Where |", "|---|---|---|---|"]
        for r in rows:
            cells = [r["rule"], r["subject"], "%s. %s" % (r["title"], r["message"]), r["where"]]
            out.append("| " + " | ".join(_md(c) for c in cells) + " |")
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


_CSS = """
:root{--bg:#f6f7f9;--card:#fff;--ink:#16202c;--mute:#5b6876;--line:#dde2e8;--bad:#b3261e;--badbg:#fdecea;
--warn:#8a5a00;--warnbg:#fff4d6;--ok:#1b6e3c;--okbg:#e4f5ea;--mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
@media(prefers-color-scheme:dark){:root{--bg:#0d1117;--card:#161b22;--ink:#e6edf3;--mute:#9aa7b4;--line:#2b333d;
--bad:#ff8a80;--badbg:#3a1614;--warn:#ffd166;--warnbg:#3a2d0c;--ok:#7ee2a0;--okbg:#12301f}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
main{max-width:980px;margin:0 auto;padding:32px 20px 48px}
h1{font-size:20px;margin:0 0 2px}h2{font-size:15px;margin:28px 0 10px;text-transform:uppercase;letter-spacing:.06em;color:var(--mute)}
.sub{color:var(--mute);font-size:13px}
.verdict{display:flex;gap:18px;align-items:center;margin:20px 0;padding:18px 20px;border-radius:10px;border:1px solid var(--line);background:var(--card)}
.badge{font-weight:700;font-size:26px;padding:6px 18px;border-radius:8px;letter-spacing:.04em}
.FAIL .badge{color:var(--bad);background:var(--badbg)}.PASS .badge{color:var(--ok);background:var(--okbg)}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(125px,1fr));gap:10px}
.cell{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px 14px}
.cell b{display:block;font-size:13px;text-transform:capitalize}.cell span{font-size:12px;color:var(--mute)}
.cell.bad{border-color:var(--bad)}.cell.bad span{color:var(--bad)}.cell.warn span{color:var(--warn)}.cell.ok span{color:var(--ok)}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:10px;overflow:hidden}
th,td{text-align:left;vertical-align:top;padding:9px 12px;border-top:1px solid var(--line);font-size:14px}
th{border-top:0;font-size:12px;color:var(--mute);text-transform:uppercase;letter-spacing:.05em}
td.rule{font-family:var(--mono);white-space:nowrap;font-weight:600}
tr.blocker td.rule{color:var(--bad)}tr.warning td.rule{color:var(--warn)}
.where{font-family:var(--mono);font-size:12px;color:var(--mute);word-break:break-all}
.subject{font-family:var(--mono);font-size:13px;word-break:break-all}
dl{display:grid;grid-template-columns:max-content 1fr;gap:4px 16px;margin:0;font-size:13px}dt{color:var(--mute)}dd{margin:0;font-family:var(--mono);word-break:break-all}
.note{margin-top:28px;padding:12px 14px;border-left:3px solid var(--line);color:var(--mute);font-size:13px}
"""


def html(v):
    """One self-contained page: no script, no remote resource, safe to file with the job."""
    from html import escape as e
    from .rules import GROUPS
    per = {g: {BLOCK: 0, WARN: 0} for g in GROUPS}
    for r in v["results"]:
        if r["level"] in (BLOCK, WARN) and r["group"] in per:
            per[r["group"]][r["level"]] += 1
    cells = []
    for g in GROUPS:
        if g not in v["checks_run"]:
            cells.append('<div class="cell"><b>%s</b><span>not checked</span></div>' % e(g))
        elif per[g][BLOCK]:
            cells.append('<div class="cell bad"><b>%s</b><span>%d blocker(s)</span></div>' % (e(g), per[g][BLOCK]))
        elif per[g][WARN]:
            cells.append('<div class="cell warn"><b>%s</b><span>%d warning(s)</span></div>' % (e(g), per[g][WARN]))
        else:
            cells.append('<div class="cell ok"><b>%s</b><span>no blocker</span></div>' % e(g))
    rows = []
    for level in (BLOCK, WARN):
        for r in v["results"]:
            if r["level"] != level:
                continue
            where = '<div class="where">%s</div>' % e(r["where"]) if r.get("where") else ""
            rows.append('<tr class="%s"><td class="rule">%s</td><td><b>%s</b><div class="subject">%s</div>%s%s</td></tr>' % (
                level, e(r["rule"]), e(r["title"]), e(r["subject"]), "<div>%s</div>" % e(r["message"]), where))
    ev, inputs = v["evidence"], v["inputs"]
    facts = [("Evidence", "%d file(s), %d HTTP exchange(s)" % (ev["files"], ev["exchanges"])),
             ("Ledger", "%d line(s), head %s" % (ev["ledger_entries"], ev["ledger_head"]) if ev.get("ledger_head") else "not sealed")]
    rep, cov = v["stats"].get("report"), v["stats"].get("coverage")
    if v["stats"].get("findings"):
        facts.append(("Findings", _findings_line(v)))
    if rep:
        facts.append(("Report", _report_line(v)))
    if inputs.get("report_sha256"):
        facts.append(("Report SHA-256", inputs["report_sha256"]))
    if inputs.get("findings_sha256"):
        facts.append(("Register SHA-256", inputs["findings_sha256"]))
    if cov:
        facts.append(("Coverage", _coverage_line(v)))
    if v.get("ignored"):
        facts.append(("Silenced by an ignore entry", "%d result(s), %d of them blocker(s)" % (
            len(v["ignored"]), v.get("ignored_blockers", 0))))
    if ev.get("not_read"):
        facts.append(("Evidence files not read as HTTP", ", ".join(ev["not_read"][:8])))
    if ev.get("notes"):
        facts.append(("Notes typed in, never used as proof", ", ".join(ev["notes"][:8])))
    for problem in v["input_problems"]:
        facts.append(("Input problem", problem))
    out = ['<!doctype html><html lang="en"><head><meta charset="utf-8">',
           '<meta name="viewport" content="width=device-width,initial-scale=1">',
           "<title>ByteProof verdict: %s</title><style>%s</style></head><body><main>" % (e(str(v["engagement"])), _CSS),
           "<h1>%s</h1><div class=\"sub\">ByteProof %s, %s</div>" % (e(str(v["engagement"])), e(v["version"]), e(v["generated_utc"])),
           '<div class="verdict %s"><div class="badge">%s</div><div><b>%d blocker(s), %d warning(s)</b>'
           '<div class="sub">Checks run: %s</div></div></div>' % (
               "PASS" if v["verdict"] == "PASS" else "FAIL", e(v["verdict"]), v["blockers"], v["warnings"],
               e(", ".join(v["checks_run"]) or "none")),
           '<div class="grid">%s</div>' % "".join(cells)]
    if rows:
        out.append("<h2>What needs attention</h2><table><tr><th>Rule</th><th>Finding</th></tr>%s</table>" % "".join(rows))
    out.append("<h2>What was checked</h2><dl>%s</dl>" % "".join("<dt>%s</dt><dd>%s</dd>" % (e(k), e(str(val))) for k, val in facts))
    out.append('<div class="note">%s</div></main></body></html>' % e(v["note"]))
    return "\n".join(out) + "\n"


FORMATS = {"text": text, "md": markdown, "json": as_json, "sarif": sarif, "html": html}
