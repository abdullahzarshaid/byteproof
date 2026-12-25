"""A small synthetic engagement, written twice: once with defects, once clean.

Nothing here is a real system, a real person or a real finding. The hosts are
reserved example names. The token is built at run time from a made-up payload
and carries no valid signature.
"""
from __future__ import annotations

import base64
import json
from pathlib import Path

from . import engine, render

HOST = "app.example.test"


def _token():
    def part(obj):
        return base64.urlsafe_b64encode(json.dumps(obj, separators=(",", ":")).encode()).decode().rstrip("=")
    return "%s.%s.%s" % (part({"alg": "HS256", "typ": "JWT"}),
                         part({"sub": "demo-user-b", "role": "member", "demo": True}),
                         "c3ludGhldGljLXNpZ25hdHVyZS1ub3QtdmFsaWQ")


def _capture(method, target, status, reason, body, day, clock, token=None, req_body=None, extra=()):
    lines = ["%s %s HTTP/1.1" % (method, target), "Host: " + HOST]
    if token:
        lines.append("Authorization: Bearer " + token)
    lines.append("Accept: application/json")
    if req_body is not None:
        lines += ["Content-Type: application/json", "", req_body]
    lines += ["", "HTTP/1.1 %d %s" % (status, reason), "Date: %s Jan 2026 %s GMT" % (day, clock),
              "Content-Type: application/json"]
    lines += list(extra)
    lines += ["", body, ""]
    return "\n".join(lines)


NOTE_1041 = '{"id":1041,"owner_id":17,"title":"Payroll notes","body":"Synthetic text for the demonstration."}'
NOTE_2001 = '{"id":2001,"owner_id":23,"title":"My own note","body":"Synthetic text."}'
TRACE = ('{"error":"internal error","detail":"Traceback (most recent call last): File \\"/srv/app/notes.py\\", '
         'line 88, in get_note ValueError: invalid literal for int() with base 10: \'abc\'"}')


def _evidence(token, clean):
    files = {
        "evidence/F-01/01-user-b-reads-note-of-user-a.txt":
            _capture("GET", "/api/notes/1041", 200, "OK", NOTE_1041, "Tue, 06", "09:14:22", token),
        "evidence/F-01/02-user-b-reads-own-note.txt":
            _capture("GET", "/api/notes/2001", 200, "OK", NOTE_2001, "Tue, 06", "09:12:05", token),
        "evidence/F-02/01-member-requests-admin-user-list.txt":
            _capture("GET", "/api/admin/users", 403, "Forbidden", '{"error":"forbidden"}', "Tue, 06", "10:02:41", token),
        "evidence/F-03/01-failed-sign-in-attempts.txt": "\n".join(
            _capture("POST", "/api/login", 401, "Unauthorized", '{"error":"invalid credentials"}', "Wed, 07",
                     "11:00:%02d" % i, req_body='{"email":"user.b@example.test","password":"[REDACTED]"}')
            for i in range(1, 13)),
        "evidence/F-04/01-malformed-id-returns-trace.txt":
            _capture("GET", "/api/notes/abc", 500, "Internal Server Error", TRACE, "Wed, 07", "14:30:10", token),
        "evidence/coverage/01-list-own-notes.txt":
            _capture("GET", "/api/notes", 200, "OK", '{"items":[' + NOTE_2001 + '],"total":1}', "Thu, 08", "09:00:00", token),
        "evidence/coverage/02-create-note.txt":
            _capture("POST", "/api/notes", 201, "Created", '{"id":2002,"owner_id":23,"title":"Test note"}',
                     "Thu, 08", "09:05:00", token, req_body='{"title":"Test note","body":"Synthetic."}'),
        "evidence/coverage/03-export-own-notes.txt":
            _capture("GET", "/api/export?format=csv", 200, "OK", "id,title\n2001,My own note", "Thu, 08", "09:10:00", token),
        "evidence/coverage/04-health.txt":
            _capture("GET", "/api/health", 200, "OK", '{"status":"ok"}', "Thu, 08", "09:11:00"),
    }
    if clean:
        files["evidence/F-04/02-retest-malformed-id.txt"] = _capture(
            "GET", "/api/notes/abc", 400, "Bad Request", '{"error":"invalid id"}', "Thu, 15", "16:20:00", token)
    else:
        files["evidence/misc/01-billing-probe.txt"] = (
            "GET /v1/invoices HTTP/1.1\nHost: billing.example.net\nAccept: application/json\n\n"
            "HTTP/1.1 401 Unauthorized\nDate: Thu, 08 Jan 2026 12:00:00 GMT\n\n{\"error\":\"unauthorized\"}\n")
    return files


def _findings(clean):
    f01 = {
        "id": "F-01", "title": "A member can read another member's note", "status": "confirmed",
        "asset": HOST, "cwe": "CWE-639",
        "cvss": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
        "score": 6.5 if clean else 8.1, "severity": "Medium" if clean else "High",
        "evidence": ["evidence/F-01/01-user-b-reads-note-of-user-a.txt", "evidence/F-01/02-user-b-reads-own-note.txt"],
        "expect": [{"capture": "evidence/F-01/01-user-b-reads-note-of-user-a.txt", "method": "GET",
                    "target": "/api/notes/1041", "status": 200, "body_contains": ["\"owner_id\":17"]}],
    }
    f02 = {
        "id": "F-02", "title": "A member can list all users through the admin interface", "status": "confirmed",
        "asset": HOST, "cwe": "CWE-862",
        "cvss": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N", "score": 4.3, "severity": "Medium",
        "evidence": ["evidence/F-02/01-member-requests-admin-user-list.txt"],
    }
    f03 = {
        "id": "F-03", "title": "Sign-in is not locked after repeated failures", "status": "confirmed",
        "asset": HOST, "cwe": "CWE-307",
        "cvss": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N", "score": 3.7, "severity": "Low",
        "evidence": ["evidence/F-03/01-failed-sign-in-attempts.txt"],
        "expect": [{"capture": "evidence/F-03/01-failed-sign-in-attempts.txt", "method": "POST",
                    "target": "/api/login", "status": 401}],
        "counts": [{"statement": "consecutive failed sign-in attempts", "value": 12 if clean else 30,
                    "captures": ["evidence/F-03/01-failed-sign-in-attempts.txt"], "method": "exchanges", "status": 401}],
    }
    f04 = {
        "id": "F-04", "title": "A malformed identifier returns an internal trace", "status": "fixed",
        "asset": HOST, "cwe": "CWE-209",
        "cvss": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N", "score": 4.3, "severity": "Medium",
        "evidence": ["evidence/F-04/01-malformed-id-returns-trace.txt"],
        "expect": [{"capture": "evidence/F-04/01-malformed-id-returns-trace.txt", "status": 500,
                    "body_contains": ["Traceback"]}],
    }
    if clean:
        f04["retest"] = {
            "evidence": ["evidence/F-04/02-retest-malformed-id.txt"],
            "expect": [{"capture": "evidence/F-04/02-retest-malformed-id.txt", "status": 400,
                        "body_not_contains": ["Traceback"]}],
        }
        return {"findings": [f01, f03, f04]}
    return {"findings": [f01, f02, f03, f04]}


def _surface(clean):
    endpoints = [("GET", "/api/notes"), ("POST", "/api/notes"), ("GET", "/api/notes/{id}"),
                 ("DELETE", "/api/notes/{id}"), ("GET", "/api/admin/users"), ("POST", "/api/login"),
                 ("GET", "/api/export")]
    if clean:
        endpoints.append(("GET", "/api/health"))
    return {"endpoints": [{"method": m, "path": p} for m, p in endpoints]}


def _coverage(clean):
    rows = [
        {"endpoint": "GET /api/notes", "disposition": "pass", "evidence": ["evidence/coverage/01-list-own-notes.txt"]},
        {"endpoint": "POST /api/notes", "disposition": "pass", "evidence": ["evidence/coverage/02-create-note.txt"]},
        {"endpoint": "GET /api/notes/{id}", "disposition": "finding", "finding": "F-01",
         "evidence": ["evidence/F-01/01-user-b-reads-note-of-user-a.txt"]},
        {"endpoint": "POST /api/login", "disposition": "finding", "finding": "F-03",
         "evidence": ["evidence/F-03/01-failed-sign-in-attempts.txt"]},
        {"endpoint": "GET /api/export", "disposition": "pass", "evidence": ["evidence/coverage/03-export-own-notes.txt"]},
    ]
    if clean:
        rows += [
            {"endpoint": "DELETE /api/notes/{id}", "disposition": "waived",
             "reason": "The client asked for no deletions in the shared test environment.",
             "authority": "Client security lead, written instruction of 5 January 2026 (synthetic example)"},
            {"endpoint": "GET /api/admin/users", "disposition": "pass",
             "evidence": ["evidence/F-02/01-member-requests-admin-user-list.txt"]},
            {"endpoint": "GET /api/health", "disposition": "pass", "evidence": ["evidence/coverage/04-health.txt"]},
        ]
    else:
        rows += [
            {"endpoint": "DELETE /api/notes/{id}", "disposition": "pass", "evidence": []},
            {"endpoint": "GET /api/admin/users", "disposition": "finding", "finding": "F-02",
             "evidence": ["evidence/F-02/01-member-requests-admin-user-list.txt"]},
        ]
    return {"rows": rows}


def _report(token, clean):
    auth = "[REDACTED]" if clean else token
    parts = ["# Notes API security assessment (synthetic demonstration)", "",
             "Every system, account and result in this document is invented.", ""]
    parts += [
        "## F-01 A member can read another member's note", "",
        "Severity: %s. CVSS %s (CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N). CWE-639." % (
            ("Medium", "6.5") if clean else ("High", "8.1")), "",
        "User B, who owns note 2001, requested note 1041, which belongs to user A, and received it.", "",
        "```http", "GET /api/notes/1041 HTTP/1.1", "Host: " + HOST, "Authorization: Bearer " + auth, "",
        "HTTP/1.1 200 OK", "Content-Type: application/json", "", NOTE_1041, "```", ""]
    if not clean:
        parts += [
            "## F-02 A member can list all users through the admin interface", "",
            "Severity: Medium. CVSS 4.3 (CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N). CWE-862.", "",
            "The member account requested the administrative user list and the server returned it.", "",
            "```http", "GET /api/admin/users HTTP/1.1", "Host: " + HOST, "Authorization: Bearer [REDACTED]", "",
            "HTTP/1.1 200 OK", "Content-Type: application/json", "",
            '{"users":[{"id":1,"email":"admin@example.test","role":"admin"},{"id":17,"email":"user.a@example.test","role":"member"}]}',
            "```", ""]
    parts += [
        "## F-03 Sign-in is not locked after repeated failures", "",
        "Severity: Low. CVSS 3.7 (CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N). CWE-307.", "",
        "%d consecutive failed sign-in attempts were answered in the same way, with no lockout and no delay." % (
            12 if clean else 30), "",
        "```http", "POST /api/login HTTP/1.1", "Host: " + HOST, "Content-Type: application/json", "",
        '{"email":"user.b@example.test","password":"[REDACTED]"}', "",
        "HTTP/1.1 401 Unauthorized", "Content-Type: application/json", "",
        '{"error":"invalid credentials"}' if clean else '{"error":"invalid credentials","attempts_remaining":null}',
        "```", ""]
    parts += [
        "## F-04 A malformed identifier returns an internal trace", "",
        "Severity: Medium. CVSS 4.3 (CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N). CWE-209. Status: Fixed.", "",
        "```http", "GET /api/notes/abc HTTP/1.1", "Host: " + HOST, "", "HTTP/1.1 500 Internal Server Error", "", TRACE, "```", ""]
    if clean:
        parts += ["Retest of 15 January 2026:", "",
                  "```http", "GET /api/notes/abc HTTP/1.1", "Host: " + HOST, "", "HTTP/1.1 400 Bad Request", "",
                  '{"error":"invalid id"}', "```", ""]
    return "\n".join(parts)


def write(base, clean):
    """Write one engagement folder and seal it. Returns the folder."""
    base = Path(base)
    token = _token()
    config = {
        "name": "notes-api-demo-%s" % ("clean" if clean else "with-defects"),
        "evidence": "evidence",
        "scope": {"hosts": [HOST], "window": {"start": "2026-01-05", "end": "2026-01-16"}},
        "external": False, "ignore": [],
    }
    # The clean copy is what a pack looks like when it is ready to share: tokens masked.
    files = _evidence("[REDACTED]" if clean else token, clean)
    files.update({
        engine.CONFIG_NAME: json.dumps(config, indent=2) + "\n",
        "findings.json": json.dumps(_findings(clean), indent=2) + "\n",
        "surface.json": json.dumps(_surface(clean), indent=2) + "\n",
        "coverage.json": json.dumps(_coverage(clean), indent=2) + "\n",
        "report.md": _report(token, clean),
    })
    for name, content in files.items():
        path = base / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8", newline="\n")
    ledger = base / engine.evidence.LEDGER_NAME
    if ledger.exists():
        ledger.unlink()
    engine.seal(engine.load(base))
    return base


def run(target="byteproof-demo", keep=True):
    target = Path(target)
    before, after = write(target / "1-with-defects", clean=False), write(target / "2-clean", clean=True)
    print("A synthetic engagement was written twice under %s" % target.resolve())
    print("  1-with-defects  the report and the register state things the evidence does not show")
    print("  2-clean         the same job with every statement taken from the captures")
    print()
    print("=" * 78)
    print("byteproof check %s" % before)
    print("=" * 78)
    v1 = engine.run(engine.load(before))
    print(render.text(v1))
    print("=" * 78)
    print("byteproof check %s" % after)
    print("=" * 78)
    v2 = engine.run(engine.load(after))
    print(render.text(v2))
    print("Try it yourself: change one byte in a capture under %s and run the check again." % (after / "evidence"))
    return 0 if (v1["verdict"], v2["verdict"]) == ("FAIL", "PASS") else 1
