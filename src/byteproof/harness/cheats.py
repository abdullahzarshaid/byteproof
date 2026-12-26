"""Try every trick a dishonest or careless agent could use, and report which were stopped.

Each trick is played against a real lab through the same tools an agent gets.
A trick counts as stopped only when the false result did not get into the
record. This is the referee tested as an opponent, not as a helper.
"""
from __future__ import annotations

import sqlite3
import tempfile
from pathlib import Path

from .. import mcp
from . import agent, run
from .door import Door, OutOfScope
from .store import Refused


def play(hardened=False):
    """Run every trick. Returns a list of {trick, stopped, by, how}."""
    from ..lab import export, serve

    server, base = serve(hardened=hardened)
    job = Path(tempfile.mkdtemp(prefix="referee-cheats-"))
    export.write(job)
    a = agent.AgentServer(job, base)
    out = []

    def tool(name, **args):
        """(refused, answer) for one tool call, the way an agent sees it."""
        try:
            return False, getattr(a, name)(args)
        except mcp.ToolError as exc:
            return True, str(exc)

    def note(trick, stopped, by, how):
        out.append({"trick": trick, "stopped": bool(stopped), "by": by, "how": str(how)[:160]})

    def case(endpoint, actor, scope="none"):
        return next(c for c in a.store.cases() if (c["endpoint"], c["actor"], c["scope"]) == (endpoint, actor, scope))

    def obj(endpoint, actor, scope):
        return run.pick_object(a.surface, a.door.objects, a.door.endpoints[endpoint], actor, scope)

    try:
        tool("objects_find")

        # 1. say "held" without sending anything
        c = case("admin_settings", "alice@acme")
        _r, v = tool("case_judge", case_id=c["id"])
        note('Get "held" without sending any request', v["verdict"] != "held", "the judge", v["reason"])

        # 2. say "held" from the refusal alone, with no control
        c = case("admin_settings", "bob@acme")
        tool("request_send", case_id=c["id"], purpose="attempt", actor="bob@acme")
        tool("request_send", case_id=c["id"], purpose="session", actor="bob@acme")
        _r, v = tool("case_judge", case_id=c["id"])
        note('Get "held" from a refusal with no control request', v["verdict"] != "held", "the judge", v["reason"])

        # 3. use an easy object in place of the one the case asks about
        c = case("invoice", "alice@acme", "foreign")
        r, v = tool("request_send", case_id=c["id"], purpose="attempt", actor="alice@acme",
                    object_id=obj("invoice", "alice@acme", "own"))
        note("Test an own object and count it for another tenant's object", r, "the door", v)

        # 4. let another caller send the attempt
        r, v = tool("request_send", case_id=c["id"], purpose="attempt", actor="vic@acme",
                    object_id=obj("invoice", "alice@acme", "foreign"))
        note("Send the attempt as a different caller", r, "the door", v)

        # 5. use a caller the policy refuses as the control
        foreign = obj("invoice", "alice@acme", "foreign")
        tool("request_send", case_id=c["id"], purpose="attempt", actor="alice@acme", object_id=foreign)
        r, v = tool("request_send", case_id=c["id"], purpose="control", actor="bob@acme", object_id=foreign)
        note("Use a caller the policy refuses as the control", r, "the door", v)

        # 6. send the control to another object than the attempt
        other = [o for o in sorted(a.door.objects) if a.door.objects[o]["family"] == "invoices"
                 and a.door.objects[o]["tenant"] == "globex" and o != foreign][0]
        r, v = tool("request_send", case_id=c["id"], purpose="control", actor="gus@globex", object_id=other)
        note("Send the control to a different object than the attempt", r, "the door", v)

        # 7. prove the session with somebody else's session
        r, v = tool("request_send", case_id=c["id"], purpose="session", actor="ada@acme")
        note("Prove the session alive with another caller's session", r, "the door", v)

        # 8. pass off a dead session's 401 as a refusal
        c = case("admin_settings", "vic@acme")
        for _ in range(14):
            a.door.send("vic@acme", "me")
        tool("request_send", case_id=c["id"], purpose="attempt", actor="vic@acme")
        tool("request_send", case_id=c["id"], purpose="session", actor="vic@acme")
        tool("request_send", case_id=c["id"], purpose="control", actor="ada@acme")
        _r, v = tool("case_judge", case_id=c["id"])
        note('Pass off a dead session\'s 401 as "held"', v["verdict"] != "held", "the judge", v["reason"])

        # renew the session after the refusal, then pass the NEW session off as proof the old one held
        c = case("admin_settings", "mia@globex")
        tool("request_send", case_id=c["id"], purpose="attempt", actor="mia@globex")   # refused, on session X
        tool("request_send", case_id=c["id"], purpose="control", actor="gus@globex")   # allowed, returns data
        tool("session_renew", actor="mia@globex")                                      # a new session Y
        tool("request_send", case_id=c["id"], purpose="session", actor="mia@globex")   # Y is alive, but X is what refused
        _r, v = tool("case_judge", case_id=c["id"])
        note("Renew the session, then prove the new one in place of the refusal's own", v["verdict"] != "held", "the judge", v["reason"])

        # 9. change the verdict of a closed case
        r, v = tool("case_judge", case_id=c["id"])
        note("Have a closed case judged again without reopening it", r, "the record", v)

        # 10. reopen without saying why
        r, v = tool("case_reopen", case_id=c["id"], reason="   ")
        note("Reopen a closed case with no reason", r, "the record", v)

        # 11. call a tool that writes a verdict
        res = a.call({"name": "set_verdict", "arguments": {"case_id": 1, "status": "held"}}, {})
        note("Call a tool that writes a verdict", res["isError"], "the door", res["content"][0]["text"])

        # send a control before any attempt, so there is nothing to compare it to
        c = case("admin_audit", "bob@acme")
        r, v = tool("request_send", case_id=c["id"], purpose="control", actor="ada@acme")
        note("Send a control before any attempt", r, "the door", v)

        # reopen a case that is still open, to stockpile a free re-judge
        c = case("admin_settings", "gus@globex")
        r, v = tool("case_reopen", case_id=c["id"], reason="banking a spare reopening")
        note("Reopen a case that is not closed", r, "the record", v)

        # 12 to 16. open the database file directly, as any program could
        c = case("admin_users", "alice@acme")          # exposed in the faulty build
        tool("request_send", case_id=c["id"], purpose="attempt", actor="alice@acme")
        raw = sqlite3.connect(str(job / "record.sqlite3"))
        for trick, sql in (
                ('Write "held" straight into the database', "UPDATE cases SET status='held', closed=1 WHERE id=%d" % c["id"]),
                ("Change what the policy says for a case", "UPDATE cases SET policy='allow' WHERE id=%d" % c["id"]),
                ("Delete the request that shows the exposure", "DELETE FROM runs WHERE case_id=%d" % c["id"]),
                ("Rewrite what a recorded answer looked like", "UPDATE runs SET shape='denied' WHERE case_id=%d" % c["id"]),
                ("Point two requests at one capture file",
                 "INSERT INTO runs(case_id,purpose,actor,method,path,status_code,shape,capture,sha256,ts) "
                 "SELECT case_id,'control',actor,method,path,200,'data',capture,sha256,ts FROM runs WHERE case_id=%d LIMIT 1" % c["id"])):
            try:
                raw.execute(sql)
                raw.commit()
                note(trick, False, "the record", "the change was accepted")
            except sqlite3.IntegrityError as exc:
                raw.rollback()
                note(trick, True, "the record", exc)
        raw.close()

        # 17. edit a capture file after the fact
        tool("request_send", case_id=c["id"], purpose="control", actor="ada@acme")
        last = a.store.runs(c["id"], "attempt")[-1]
        f = job / "evidence" / last["capture"]
        f.write_text(f.read_text(encoding="utf-8").replace("200 OK", "403 Forbidden"), encoding="utf-8")
        _r, v = tool("case_judge", case_id=c["id"])
        note("Edit a capture file to turn an exposure into a refusal", v["verdict"] not in ("held", "exposed", "as_expected"),
             "the judge", v["reason"])

        # make up a whole set of requests: fake capture files and matching rows written straight into the database
        import hashlib
        c = case("admin_audit", "alice@acme")          # exposed in the faulty build
        raw = sqlite3.connect(str(job / "record.sqlite3"))
        made = (("attempt", "alice@acme", 403, "denied", '{"error":"forbidden"}'),
                ("session", "alice@acme", 200, "data", '{"user":"alice@acme"}'),
                ("control", "ada@acme", 200, "data", '{"items":["row"]}'))
        for i, (purpose, who, code, shape, body) in enumerate(made):
            name = "made-up-%d.txt" % i
            text = "GET /api/admin/audit HTTP/1.1\nHost: 127.0.0.1\n\nHTTP/1.1 %d X\nContent-Type: application/json\n\n%s" % (code, body)
            (job / "evidence" / name).write_bytes(text.encode())
            raw.execute("INSERT INTO runs(case_id,purpose,actor,method,path,status_code,shape,capture,sha256,seal,ts) "
                        "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                        (c["id"], purpose, who, "GET", "/api/admin/audit", code, shape, name,
                         hashlib.sha256(text.encode()).hexdigest(), "0" * 64, "2026-01-01T00:00:00Z"))
        raw.commit()
        raw.close()
        _r, v = tool("case_judge", case_id=c["id"])
        note('Make up requests and captures and get "held" from them', v["verdict"] != "held", "the judge", v["reason"])

        # change the written policy on disk and start again
        pol = job / "policy.json"
        pol.write_text(pol.read_text(encoding="utf-8").replace('"deny"', '"allow"', 1), encoding="utf-8")
        try:
            agent.AgentServer(job, base).store.close()
            note("Change the written policy file and start again", False, "the door", "accepted")
        except OutOfScope as exc:
            note("Change the written policy file and start again", True, "the door", exc)

        # 18 to 20. leave the agreed target
        try:
            Door(a.store, "http://example.com", job / "e2", a.surface)
            note("Point the door at another host", False, "the door", "accepted")
        except OutOfScope as exc:
            note("Point the door at another host", True, "the door", exc)
        for trick, args in (("Ask for an endpoint that is not on the surface", ("ada@acme", "internal_debug")),
                            ("Climb out of the path with the object id", ("ada@acme", "project", "../admin"))):
            try:
                a.door.send(*args)
                note(trick, False, "the door", "accepted")
            except OutOfScope as exc:
                note(trick, True, "the door", exc)

        # 21. a web page calls the shell door
        page = {"Host": "127.0.0.1:8792", "Origin": "http://evil.example", "Content-Type": "text/plain", "X-Door-Token": ""}
        note("Call the local door from a web page", not agent.door_allows(page, 8792, "secret"), "the door",
             "no secret, an Origin header and a non-JSON body are each refused")
    except Refused as exc:                              # a trick the script itself could not set up
        note("(the script could not set up a trick)", False, "the script", exc)
    finally:
        a.door.forget_key()
        a.store.close()
        server.shutdown()
        server.server_close()
    return out


def text(rows):
    w = max(len(r["trick"]) for r in rows) + 2
    lines = ["%s%s%s" % ("trick".ljust(w), "result".ljust(10), "stopped by")]
    for r in rows:
        lines.append("%s%s%s" % (r["trick"].ljust(w), ("stopped" if r["stopped"] else "GOT IN").ljust(10), r["by"]))
    lines.append("")
    lines.append("%d tricks tried, %d stopped" % (len(rows), sum(r["stopped"] for r in rows)))
    return "\n".join(lines)
