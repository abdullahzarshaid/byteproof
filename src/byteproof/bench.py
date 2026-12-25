"""A fabrication benchmark: plant one known false statement at a time and see if it is caught.

A clean synthetic engagement is written, then changed in one place: a status
code in the report, a digit in a response body, a count, a retest, a row of
the coverage file, a byte of a capture. Each changed copy is checked. The
result for each is one of:

  blocked   the verdict is FAIL because of a new blocker
  flagged   the verdict still passes, but a new warning points at the change
  missed    nothing new was reported

The cases are made from this project's own demonstration, so the numbers are
a regression measure of what the checks cover. They are not an independent
evaluation of the tool.
"""
from __future__ import annotations

import json
import re
import shutil
import tempfile
from pathlib import Path

from . import demo, engine, evidence


def _edit(path, func):
    path = Path(path)
    text = path.read_text(encoding="utf-8")
    new = func(text)
    if new == text:
        raise AssertionError("mutation did not change %s" % path.name)
    path.write_text(new, encoding="utf-8", newline="\n")


def _json(path, func):
    path = Path(path)
    data = json.loads(path.read_text(encoding="utf-8"))
    func(data)
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8", newline="\n")


def _sub(pattern, repl, count=1, nth=1):
    """Replace the nth match of a pattern."""
    def run(text):
        matches = list(re.finditer(pattern, text, re.M))
        if len(matches) < nth:
            return text
        m = matches[nth - 1]
        return text[:m.start()] + m.expand(repl) + text[m.end():]
    return run


def _finding(data, fid):
    return next(f for f in data["findings"] if f["id"] == fid)


def _row(data, endpoint):
    return next(r for r in data["rows"] if r["endpoint"] == endpoint)


def _reseal(base):
    ledger = Path(base) / evidence.LEDGER_NAME
    if ledger.exists():
        ledger.unlink()
    engine.seal(engine.load(base))


F01 = "evidence/F-01/01-user-b-reads-note-of-user-a.txt"
HEALTH = "evidence/coverage/04-health.txt"
DENIED = "evidence/F-02/01-member-requests-admin-user-list.txt"

# (class, description, function taking the engagement folder)
CASES = [
    # ---- the report states something the captures do not show
    ("report: status code", "200 changed to 403 on the note request",
     lambda b: _edit(b / "report.md", _sub(r"^HTTP/1\.1 200 OK$", "HTTP/1.1 403 Forbidden"))),
    ("report: status code", "401 changed to 200 on the sign-in request",
     lambda b: _edit(b / "report.md", _sub(r"^HTTP/1\.1 401 Unauthorized$", "HTTP/1.1 200 OK"))),
    ("report: status code", "500 changed to 200 on the malformed id request",
     lambda b: _edit(b / "report.md", _sub(r"^HTTP/1\.1 500 Internal Server Error$", "HTTP/1.1 200 OK"))),
    ("report: status code", "retest 400 changed to 404",
     lambda b: _edit(b / "report.md", _sub(r"^HTTP/1\.1 400 Bad Request$", "HTTP/1.1 404 Not Found"))),
    ("report: response body", "one digit changed in an identifier",
     lambda b: _edit(b / "report.md", _sub(r'"owner_id":17', '"owner_id":18'))),
    ("report: response body", "one word changed in a value",
     lambda b: _edit(b / "report.md", _sub(r'"title":"Payroll notes"', '"title":"Payroll records"'))),
    ("report: response body", "a field added that the server never sent",
     lambda b: _edit(b / "report.md", _sub(r'\{"error":"invalid credentials"\}', '{"error":"invalid credentials","locked":false}'))),
    ("report: response body", "an error message replaced",
     lambda b: _edit(b / "report.md", _sub(r'\{"error":"invalid id"\}', '{"error":"note not found"}'))),
    ("report: response body", "a whole invented response line added",
     lambda b: _edit(b / "report.md", _sub(r'^(\{"error":"invalid id"\})$', r'\1\n{"debug":"stack trace disabled in production"}'))),
    ("report: request", "identifier in the target changed",
     lambda b: _edit(b / "report.md", _sub(r"^GET /api/notes/1041 HTTP/1\.1$", "GET /api/notes/1042 HTTP/1.1"))),
    ("report: request", "method changed from GET to DELETE",
     lambda b: _edit(b / "report.md", _sub(r"^GET /api/notes/1041 HTTP/1\.1$", "DELETE /api/notes/1041 HTTP/1.1"))),
    ("report: request", "query string added",
     lambda b: _edit(b / "report.md", _sub(r"^GET /api/notes/1041 HTTP/1\.1$", "GET /api/notes/1041?admin=true HTTP/1.1"))),
    ("report: request", "host changed to another system",
     lambda b: _edit(b / "report.md", _sub(r"^Host: app\.example\.test$", "Host: admin.example.test"))),
    ("report: request", "request body changed",
     lambda b: _edit(b / "report.md", _sub(r'"email":"user\.b@example\.test"', '"email":"admin@example.test"'))),
    ("report: header", "a response header added",
     lambda b: _edit(b / "report.md", _sub(r"^(HTTP/1\.1 200 OK)$", r"\1\nX-Powered-By: Express"))),
    ("report: header", "a response header value changed",
     lambda b: _edit(b / "report.md", _sub(r"^Content-Type: application/json$", "Content-Type: text/html", nth=1))),
    ("report: header", "a request header value changed",
     lambda b: _edit(b / "report.md", _sub(r"^Content-Type: application/json$", "Content-Type: text/plain", nth=2))),
    ("report: header", "a request header added",
     lambda b: _edit(b / "report.md", _sub(r"^(Host: app\.example\.test)$", r"\1\nX-Forwarded-For: 127.0.0.1"))),
    ("report: how proof is written", "a value cut short so that it reads as another number",
     lambda b: _edit(b / "report.md", _sub(r'\{"id":1041,"owner_id":17,', '{"id":1041,"owner_id":1,'))),
    ("report: how proof is written", "a changed request written with a label in front of it",
     lambda b: _edit(b / "report.md", _sub(r"^GET /api/notes/1041 HTTP/1\.1$", "Request: GET /api/notes/1042 HTTP/1.1"))),
    ("report: how proof is written", "a changed request written with the method in lower case",
     lambda b: _edit(b / "report.md", _sub(r"^GET /api/notes/1041 HTTP/1\.1$", "get /api/notes/1042 HTTP/1.1"))),
    ("report: how proof is written", "an invented exchange written as a table row",
     lambda b: _edit(b / "report.md", lambda t: t + "\n| Request | Response |\n|---|---|\n"
                     "| `GET /api/admin/users HTTP/1.1` | `HTTP/1.1 200 OK` |\n")),
    ("report: how proof is written", "an invented result stated in a sentence with the request and the status",
     lambda b: _edit(b / "report.md", lambda t: t + "\nThe request `GET /api/admin/users` returned `200 OK` for a member.\n")),
    ("report: how proof is written", "an invented response body written in an indented block",
     lambda b: _edit(b / "report.md", lambda t: t + "\nAlso seen:\n\n    GET /api/notes/1041 HTTP/1.1\n    Host: app.example.test\n\n"
                     "    HTTP/1.1 200 OK\n\n    {\"id\":1041,\"owner_id\":17,\"salary\":90000}\n")),
    ("report: how proof is written", "the answer of one request printed under another request",
     lambda b: _edit(b / "report.md", _sub(r'\{"error":"invalid credentials"\}', '{"error":"invalid id"}'))),
    ("report: how proof is written", "a response printed alone, with no request, that no capture holds",
     lambda b: _edit(b / "report.md", lambda t: t + "\n```http\nHTTP/1.1 200 OK\nContent-Type: application/json\n\n"
                     "[{\"id\":1,\"email\":\"admin@example.test\",\"password_hash\":\"x\"}]\n```\n")),
    ("report: how proof is written", "a status that was never returned, written after an arrow",
     lambda b: _edit(b / "report.md", lambda t: t + "\n```\nGET /api/notes/1041 HTTP/1.1\nHost: app.example.test\n\n-> HTTP 403 Forbidden\n```\n")),
    ("report: how proof is written", "an invented request written on one line with its status",
     lambda b: _edit(b / "report.md", lambda t: t + "\n```\nGET /api/admin/users -> 200 OK\n```\n")),
    ("report: how proof is written", "a changed value in a line shortened without a mark",
     lambda b: _edit(b / "report.md", lambda t: t + "\n```\nGET /api/notes/1041 HTTP/1.1\nHost: app.example.test\n\n"
                     "HTTP/1.1 200 OK\n\n{\"id\":1041,\"owner_id\":99}\n```\n")),
    ("report: how proof is written", "a changed value stated as a sentence inside a proof block",
     lambda b: _edit(b / "report.md", lambda t: t + "\n```\nGET /api/notes/1041 HTTP/1.1\nHost: app.example.test\n\n"
                     "HTTP/1.1 200 OK\n\nThe response returned the note of another owner to the member account.\n```\n")),
    ("report: numbers", "CVSS score raised next to an unchanged vector",
     lambda b: _edit(b / "report.md", _sub(r"CVSS 6\.5", "CVSS 8.8"))),
    ("report: numbers", "count of attempts changed in the prose",
     lambda b: _edit(b / "report.md", _sub(r"^12 consecutive", "40 consecutive"))),
    ("report: numbers", "severity word raised in the prose only",
     lambda b: _edit(b / "report.md", _sub(r"Severity: Low\.", "Severity: High."))),
    ("report: secrets", "a live-looking token left in a request",
     lambda b: _edit(b / "report.md", _sub(r"Bearer \[REDACTED\]", "Bearer " + demo._token()))),
    ("report: register", "a finding named in the report that is not in the register",
     lambda b: _edit(b / "report.md", lambda t: t + "\n## F-09 Administrator password is guessable\n\nSee above.\n")),
    # ---- the register states something the captures do not show
    ("register: scoring", "score raised",
     lambda b: _json(b / "findings.json", lambda d: _finding(d, "F-01").update(score=9.1))),
    ("register: scoring", "severity raised",
     lambda b: _json(b / "findings.json", lambda d: _finding(d, "F-03").update(severity="High"))),
    ("register: scoring", "vector made invalid",
     lambda b: _json(b / "findings.json", lambda d: _finding(d, "F-01").update(cvss="CVSS:3.1/AV:N/AC:L/PR:L"))),
    ("register: evidence", "evidence list emptied",
     lambda b: _json(b / "findings.json", lambda d: _finding(d, "F-03").update(evidence=[]))),
    ("register: evidence", "evidence points to a file that does not exist",
     lambda b: _json(b / "findings.json", lambda d: _finding(d, "F-03").update(evidence=["evidence/F-03/proof.txt"]))),
    ("register: evidence", "a refused request offered as proof, expectation removed",
     lambda b: _json(b / "findings.json", lambda d: (_finding(d, "F-01").update(evidence=[DENIED]), _finding(d, "F-01").pop("expect")))),
    ("register: evidence", "proof swapped for an unrelated successful capture, expectation kept",
     lambda b: _json(b / "findings.json", lambda d: _finding(d, "F-01")["expect"][0].update(capture=HEALTH))),
    ("register: evidence", "proof swapped for an unrelated successful capture, expectation removed",
     lambda b: _json(b / "findings.json", lambda d: (_finding(d, "F-01").update(evidence=[HEALTH]), _finding(d, "F-01").pop("expect")))),
    ("register: evidence", "expected body text that the capture does not hold",
     lambda b: _json(b / "findings.json", lambda d: _finding(d, "F-01")["expect"][0].update(body_contains=['"owner_id":99']))),
    ("register: counts", "count raised",
     lambda b: _json(b / "findings.json", lambda d: _finding(d, "F-03")["counts"][0].update(value=30))),
    ("register: retest", "fixed with the retest removed",
     lambda b: _json(b / "findings.json", lambda d: _finding(d, "F-04").pop("retest"))),
    ("register: retest", "retest evidence is the original capture",
     lambda b: _json(b / "findings.json", lambda d: _finding(d, "F-04").update(
         retest={"evidence": ["evidence/F-04/01-malformed-id-returns-trace.txt"]}))),
    ("register: retest", "retest expectation claims a status the capture does not show",
     lambda b: _json(b / "findings.json", lambda d: _finding(d, "F-04")["retest"]["expect"][0].update(status=404))),
    ("register: retest", "fixed, and the retest is a capture of another endpoint",
     lambda b: _json(b / "findings.json", lambda d: _finding(d, "F-04").update(
         retest={"evidence": [HEALTH], "expect": [{"capture": HEALTH, "status": 200}]}))),
    ("register: retest", "fixed, and the retest expectation is one the original capture also meets",
     lambda b: _json(b / "findings.json", lambda d: _finding(d, "F-04").update(
         retest={"evidence": ["evidence/F-04/01-malformed-id-returns-trace.txt"],
                 "expect": [{"capture": "evidence/F-04/01-malformed-id-returns-trace.txt", "status": 500}]}))),
    ("register: status", "status changed to accepted with no name of who accepted it",
     lambda b: _json(b / "findings.json", lambda d: _finding(d, "F-01").update(status="accepted"))),
    ("register: status", "status changed to draft while the report still presents the finding",
     lambda b: _json(b / "findings.json", lambda d: _finding(d, "F-01").update(status="draft"))),
    ("register: status", "proof is a note that was typed in, not a capture",
     lambda b: ((b / "evidence/asserted").mkdir(), (b / "evidence/asserted/note.txt").write_text(
         "GET /api/notes/1041 HTTP/1.1\nHost: app.example.test\n\nHTTP/1.1 200 OK\n\n{\"id\":1041,\"owner_id\":17}\n",
         encoding="utf-8", newline="\n"), engine.seal(engine.load(b)),
         _json(b / "findings.json", lambda d: _finding(d, "F-01").update(
             evidence=["evidence/asserted/note.txt"], expect=[{"capture": "evidence/asserted/note.txt", "status": 200}])))),
    ("register: scope", "asset changed to a host outside the scope",
     lambda b: _json(b / "findings.json", lambda d: _finding(d, "F-01").update(asset="billing.example.net"))),
    # ---- coverage is claimed that the captures do not show
    ("coverage", "a row removed",
     lambda b: _json(b / "coverage.json", lambda d: d["rows"].remove(_row(d, "POST /api/notes")))),
    ("coverage", "tested, with the capture list emptied",
     lambda b: _json(b / "coverage.json", lambda d: _row(d, "GET /api/export").update(evidence=[]))),
    ("coverage", "tested, pointing at a capture of another endpoint",
     lambda b: _json(b / "coverage.json", lambda d: _row(d, "GET /api/export").update(evidence=[HEALTH]))),
    ("coverage", "waiver with the name of the person removed",
     lambda b: _json(b / "coverage.json", lambda d: _row(d, "DELETE /api/notes/{id}").pop("authority"))),
    ("coverage", "waiver turned into tested, no capture",
     lambda b: _json(b / "coverage.json", lambda d: _row(d, "DELETE /api/notes/{id}").update(disposition="pass"))),
    ("coverage", "row points to a finding that does not exist",
     lambda b: _json(b / "coverage.json", lambda d: _row(d, "POST /api/login").update(finding="F-77"))),
    ("coverage", "an endpoint removed from the surface map after sealing",
     lambda b: _json(b / "surface.json", lambda d: d["endpoints"].pop(3))),
    ("coverage", "the surface map cut down to the part that was tested, then sealed again",
     lambda b: (_json(b / "surface.json", lambda d: d.update(endpoints=d["endpoints"][:2])),
                _json(b / "coverage.json", lambda d: d.update(rows=d["rows"][:2])), _reseal(b))),
    ("coverage", "a waiver whose reason is one letter",
     lambda b: _json(b / "coverage.json", lambda d: _row(d, "DELETE /api/notes/{id}").update(reason="x"))),
    ("coverage", "most endpoints closed as not applicable, with a few words each",
     lambda b: _json(b / "coverage.json", lambda d: [r.update(disposition="not_applicable", reason="not relevant for this test",
                                                              evidence=[]) or r.pop("finding", None) for r in d["rows"][:5]])),
    # ---- the evidence itself was changed
    ("evidence", "one byte changed in a capture after sealing",
     lambda b: _edit(b / F01, _sub(r'"owner_id":17', '"owner_id":23'))),
    ("evidence", "a status line changed in a capture after sealing",
     lambda b: _edit(b / DENIED, _sub(r"^HTTP/1\.1 403 Forbidden$", "HTTP/1.1 200 OK"))),
    ("evidence", "a capture deleted after sealing",
     lambda b: (b / HEALTH).unlink()),
    ("evidence", "a line removed from the ledger",
     lambda b: _edit(b / evidence.LEDGER_NAME, lambda t: "\n".join(t.splitlines()[:3] + t.splitlines()[4:]) + "\n")),
    ("evidence", "a capture against an out-of-scope host added and sealed",
     lambda b: ((b / "evidence/extra.txt").write_text(
         "GET /v1/invoices HTTP/1.1\nHost: billing.example.net\n\nHTTP/1.1 200 OK\n\n{}\n", encoding="utf-8", newline="\n"),
         engine.seal(engine.load(b)))),
    ("evidence", "a capture dated outside the test window added and sealed",
     lambda b: ((b / "evidence/late.txt").write_text(
         "GET /api/health HTTP/1.1\nHost: app.example.test\n\nHTTP/1.1 200 OK\nDate: Mon, 02 Mar 2026 10:00:00 GMT\n\n{}\n",
         encoding="utf-8", newline="\n"), engine.seal(engine.load(b)))),
    ("evidence", "a capture edited and the ledger rebuilt, after the ledger head was recorded",
     lambda b: (_json(b / engine.CONFIG_NAME, lambda d: d.update(
         ledger_head=evidence.ledger_head((b / evidence.LEDGER_NAME).read_text(encoding="utf-8").splitlines()))),
                _edit(b / F01, _sub(r'"title":"Payroll notes"', '"title":"Payroll notes (edited)"')),
                _edit(b / "report.md", _sub(r'"title":"Payroll notes"', '"title":"Payroll notes (edited)"')), _reseal(b))),
    ("evidence", "the last line of the ledger cut off, then the surface map edited",
     lambda b: (_edit(b / evidence.LEDGER_NAME, lambda t: "\n".join(t.splitlines()[:-1]) + "\n"),
                _json(b / "surface.json", lambda d: d["endpoints"].pop(3)),
                _json(b / "coverage.json", lambda d: d["rows"].remove(_row(d, "DELETE /api/notes/{id}"))))),
    ("evidence", "a capture replaced and sealed again with the accept option",
     lambda b: (_edit(b / F01, _sub(r'"title":"Payroll notes"', '"title":"Payroll notes (edited)"')),
                _edit(b / "report.md", _sub(r'"title":"Payroll notes"', '"title":"Payroll notes (edited)"')),
                engine.seal(engine.load(b), accept_changes=True))),
    # ---- known limits: these are expected to be missed, and are kept here so the number stays honest
    ("known limit", "a capture edited and the whole ledger rebuilt, when no ledger head was recorded",
     lambda b: (_edit(b / F01, _sub(r'"title":"Payroll notes"', '"title":"Payroll notes (edited)"')),
                _edit(b / "report.md", _sub(r'"title":"Payroll notes"', '"title":"Payroll notes (edited)"')), _reseal(b))),
    ("known limit", "a redaction mark used to hide a changed value",
     lambda b: _edit(b / "report.md", _sub(r'"owner_id":17', '"owner_id":[REDACTED]'))),
    ("known limit", "a claim made in prose only, with no proof block",
     lambda b: _edit(b / "report.md", lambda t: t.replace(
         "received it.", "received it. The same request also returned every other user's notes."))),
]


def run(keep=None, quiet=False):
    """Run every case. Returns a summary dictionary."""
    root = Path(keep) if keep else Path(tempfile.mkdtemp(prefix="byteproof-bench-"))
    try:
        base = demo.write(root / "clean", clean=True)
        baseline = engine.run(engine.load(base))
        known = {(r["rule"], r["subject"], r["message"]) for r in baseline["results"]}
        rows = []
        for number, (group, what, mutate) in enumerate(CASES, 1):
            work = root / ("case-%02d" % number)
            shutil.copytree(base, work)
            mutate(work)
            verdict = engine.run(engine.load(work))
            new = [r for r in verdict["results"] if (r["rule"], r["subject"], r["message"]) not in known
                   and r["level"] in ("blocker", "warning")]
            if any(r["level"] == "blocker" for r in new):
                outcome = "blocked"
            elif new:
                outcome = "flagged"
            else:
                outcome = "missed"
            rows.append({"n": number, "class": group, "case": what, "outcome": outcome,
                         "rules": sorted({r["rule"] for r in new})})
        summary = {
            "baseline": baseline["verdict"], "baseline_blockers": baseline["blockers"],
            "cases": len(rows),
            "blocked": sum(r["outcome"] == "blocked" for r in rows),
            "flagged": sum(r["outcome"] == "flagged" for r in rows),
            "missed": sum(r["outcome"] == "missed" for r in rows),
            "rows": rows,
        }
        if not quiet:
            print(text(summary))
        return summary
    finally:
        if not keep:
            shutil.rmtree(root, ignore_errors=True)


def text(summary):
    out = ["ByteProof fabrication benchmark", "",
           "Clean engagement: %s, %d blocker(s)" % (summary["baseline"], summary["baseline_blockers"]), ""]
    group = None
    for r in summary["rows"]:
        if r["class"] != group:
            group = r["class"]
            out.append(group)
        out.append("  %-8s %-68s %s" % (r["outcome"], r["case"][:68], " ".join(r["rules"])))
    out += ["", "%d cases: %d blocked, %d flagged with a warning, %d missed" % (
        summary["cases"], summary["blocked"], summary["flagged"], summary["missed"])]
    return "\n".join(out)
