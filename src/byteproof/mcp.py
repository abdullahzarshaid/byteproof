"""Serve the checks to an AI agent over the Model Context Protocol (stdio).

The point of this server is a separation of roles. The agent may collect
captures and propose findings. It may not decide that a finding is confirmed,
that an endpoint is covered or that a report is accurate: those answers are
computed here from the captured bytes. Standard library only, no network.

Limits, stated plainly: this server cannot know whether a capture file is
genuine. Point it at a folder that the capture tool writes and the agent
cannot edit, and keep a copy of the ledger head outside the agent's reach.
"""
from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

from . import __version__, checks, engine, evidence, render
from .rules import BLOCK, EXPLAIN, RULES

PROTOCOLS = ("2025-06-18", "2025-03-26", "2024-11-05")
SAFE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,80}$")
RESERVED = re.compile(r"^(?:con|prn|aux|nul|com\d|lpt\d)(?:\..*)?$", re.I)
MAX_NOTE = 200_000
VIA = "byteproof mcp"


def _is_text(value):
    return isinstance(value, (str, int, float)) and not isinstance(value, bool) and str(value).strip() != ""


def _number(value, name):
    try:
        return int(value)
    except (TypeError, ValueError):
        raise ToolError("%s must be a whole number" % name)


def _schema(props=None, required=()):
    return {"type": "object", "properties": props or {}, "required": list(required), "additionalProperties": False}


TOOLS = [
    {"name": "evidence_list",
     "description": "List the HTTP requests found in the evidence folder, with the status each one received. "
                    "Use it to find the capture that supports a statement before you make the statement.",
     "inputSchema": _schema({"method": {"type": "string"}, "path_contains": {"type": "string"},
                             "status": {"type": "integer"}, "limit": {"type": "integer", "default": 100}})},
    {"name": "evidence_quote",
     "description": "Return one captured exchange exactly as recorded, with credentials masked. Proof in a report "
                    "must be pasted from this output, never written from memory.",
     "inputSchema": _schema({"capture": {"type": "string"}, "exchange": {"type": "integer", "default": 1}}, ["capture"])},
    {"name": "evidence_seal",
     "description": "Record a hash for every capture file that is in the evidence folder and not yet in the ledger. "
                    "Files written there by the capture tool are recorded with origin 'imported'.",
     "inputSchema": _schema()},
    {"name": "evidence_assert",
     "description": "Store text that you typed or copied yourself as a note in the evidence folder. It is recorded "
                    "with origin 'asserted' and is never read as a capture: it supports no finding, no coverage row "
                    "and no line of a report.",
     "inputSchema": _schema({"name": {"type": "string"}, "content": {"type": "string"}}, ["name", "content"])},
    {"name": "finding_propose",
     "description": "Propose a finding. The server checks it against the captures. If nothing blocks it, it is "
                    "saved with the status you asked for; otherwise it is saved as a draft and the reasons are returned. "
                    "A confirmed, fixed or not_fixed finding must state what its capture shows in expect. Accepting or "
                    "withdrawing a finding is a person's decision and is not done here. "
                    "Fields: id, title, status (draft, confirmed, fixed, not_fixed), asset, cvss, "
                    "score, severity, cwe, evidence (list of capture paths), expect (list of {capture, method, target, "
                    "status, body_contains, body_not_contains, header}), counts, retest {evidence, expect}.",
     "inputSchema": _schema({"finding": {"type": "object"}}, ["finding"])},
    {"name": "report_check",
     "description": "Check a report against the evidence: every request, status, header and body line printed as proof "
                    "must exist in a capture. Give a path inside the engagement folder, or the text itself (Markdown).",
     "inputSchema": _schema({"path": {"type": "string"}, "text": {"type": "string"}})},
    {"name": "coverage_status",
     "description": "Show which endpoints of the surface map are closed with proof and which are still open.",
     "inputSchema": _schema()},
    {"name": "coverage_record",
     "description": "Record what happened to one endpoint: pass, finding, not_applicable, gap or pending. 'pass' and "
                    "'finding' need a capture that reaches the endpoint. 'not_applicable' is saved as pending for a "
                    "person to confirm. A waiver cannot be recorded here: a person writes it into coverage.json with a "
                    "reason and their name.",
     "inputSchema": _schema({"endpoint": {"type": "string"}, "disposition": {"type": "string"},
                             "evidence": {"type": "array", "items": {"type": "string"}},
                             "finding": {"type": "string"}, "reason": {"type": "string"}}, ["endpoint", "disposition"])},
    {"name": "verdict",
     "description": "Run every check on the engagement and return the verdict. Call this before you say that the "
                    "work is complete, a finding is confirmed or a report is ready.",
     "inputSchema": _schema({"strict": {"type": "boolean", "default": False}})},
    {"name": "explain_rule",
     "description": "Explain a rule identifier such as BP302 and say what to do about it.",
     "inputSchema": _schema({"rule": {"type": "string"}}, ["rule"])},
]


class ToolError(Exception):
    pass


def _write_json(path, data):
    tmp = Path(str(path) + ".tmp")
    tmp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8", newline="\n")
    os.replace(tmp, path)


def _inside(base, value):
    path = (base / str(value)).resolve()
    if base.resolve() not in path.parents and path != base.resolve():
        raise ToolError("the path must stay inside the engagement folder")
    return path


class Server:
    tools = TOOLS
    instructions = ("Before stating that a finding is confirmed, an endpoint is covered or a report is "
                    "ready, ask this server. Quote proof with evidence_quote; do not write it from memory.")

    def __init__(self, base):
        self.base = Path(base).resolve()

    # ------------------------------------------------------------- tools
    def evidence_list(self, a):
        ctx = engine.load(self.base)
        status = _number(a.get("status"), "status") if a.get("status") is not None else None
        method = str(a["method"]).upper() if _is_text(a.get("method")) else None
        part = str(a["path_contains"]) if _is_text(a.get("path_contains")) else None
        rows = [e.summary() for e in ctx.index.exchanges
                if (not method or e.method == method) and (not part or part in e.target)
                and (status is None or e.status == status)]
        limit = max(1, min(_number(a.get("limit") or 100, "limit"), 500))
        return {"total": len(rows), "shown": min(len(rows), limit), "exchanges": rows[:limit]}

    def evidence_quote(self, a):
        ctx = engine.load(self.base)
        if not _is_text(a.get("capture")):
            raise ToolError("give the capture as a path under the evidence folder")
        key = ctx.index.resolve(a["capture"])
        if key is None:
            raise ToolError("no such capture under the evidence folder: %s" % a["capture"])
        if key in ctx.index.notes:
            raise ToolError("%s is a note that was typed in, not a capture; it cannot be quoted as proof" % key)
        exchanges = ctx.index.effective(key)
        n = _number(a.get("exchange") or 1, "exchange")
        if not 1 <= n <= len(exchanges):
            raise ToolError("%s holds %d exchange(s)" % (key, len(exchanges)))
        return {"capture": key, "exchange": n, "of": len(exchanges), "text": exchanges[n - 1].as_text(redact=True)}

    def evidence_seal(self, _a):
        ctx = engine.load(self.base)
        if ctx.ledger_problems:
            raise ToolError("the ledger is damaged: " + "; ".join(ctx.ledger_problems))
        return engine.seal(ctx)

    def evidence_assert(self, a):
        name, content = a.get("name"), a.get("content")
        if not _is_text(name) or not SAFE_NAME.match(name) or name.endswith(".") or RESERVED.match(name) \
                or name.lower() in evidence.IGNORED or name.lower() == evidence.LEDGER_NAME.lower():
            raise ToolError("use a plain file name: letters, digits, dot, dash, underscore, and not a device name")
        if not isinstance(content, str) or not content.strip():
            raise ToolError("content must be the text of the note")
        if len(content) > MAX_NOTE:
            raise ToolError("a note is limited to %d characters" % MAX_NOTE)
        ctx = engine.load(self.base)
        if ctx.ledger_problems:
            raise ToolError("the ledger is damaged: " + "; ".join(ctx.ledger_problems))
        folder = ctx.index.evidence_dir / "asserted"
        folder.mkdir(parents=True, exist_ok=True)
        path = folder / name
        if path.exists() or any(p.name.lower() == name.lower() for p in folder.iterdir()):
            raise ToolError("a note with that name exists; notes are never overwritten")
        path.write_text(content, encoding="utf-8", newline="\n")
        key = evidence.rel(self.base, path)
        info = {"sha256": evidence.sha256_file(path), "size": path.stat().st_size, "origin": "asserted"}
        evidence.seal(self.base, {key: info}, ctx.ledger_path)
        return {"stored": key, "origin": "asserted",
                "note": "Stored as a note. A note is never read as a capture: it cannot support a finding, "
                        "a line of the report or a coverage row."}

    def finding_propose(self, a):
        finding = a.get("finding")
        if not isinstance(finding, dict) or not _is_text(finding.get("id")) or not str(finding.get("id")).strip():
            raise ToolError("the finding needs an id")
        fid = str(finding["id"]).strip()
        problems = []
        finding = engine.clean_finding(dict(finding, id=fid), "finding " + fid, problems)
        if problems:
            raise ToolError("the finding was not saved: " + "; ".join(problems))
        wanted = checks.status_of(finding)
        if wanted not in checks.STATUSES:
            raise ToolError("status must be draft, confirmed, fixed or not_fixed")
        if wanted in ("accepted", "withdrawn"):
            raise ToolError("%s is a decision by a named person; that person writes it into findings.json" % wanted)
        ctx = engine.load(self.base)
        if ctx.problems and ctx.findings is None and ctx.findings_path is not None:
            raise ToolError("findings.json could not be read and was left untouched: " + "; ".join(ctx.problems))
        for f in ctx.findings or []:
            if str(f.get("id")) == fid and f.get("recorded_via") != VIA and checks.status_of(f) != "draft":
                raise ToolError("finding %s was recorded by a person and is not changed through this server" % fid)
        existing = [f for f in (ctx.findings or []) if str(f.get("id")) != fid]
        ctx.findings = existing + [finding]
        results = checks.check_findings(ctx) + checks.check_scoring(ctx)
        if ctx.scope_hosts or ctx.window:
            results += checks.check_scope(ctx)
        mine = [r for r in results if r.subject == fid]
        refused = ["%s %s" % (r.rule, r.message) for r in mine if r.level == BLOCK]
        if any(r.rule == "BP220" for r in mine):
            refused.append("BP220 Every answer in the evidence is a refusal. A person confirms a finding whose proof "
                           "is a refusal; it is not confirmed through this server.")
        if wanted in checks.NEEDS_EVIDENCE and not finding.get("expect"):
            refused.append("State what the capture shows: add expect with the capture, the request and the status "
                           "or body text. The server checks that statement against the capture.")
        saved = dict(finding)
        saved.pop("refused_because", None)
        saved.pop("proposed_status", None)
        saved["recorded_via"] = VIA
        if refused:
            saved["status"] = "draft"
            saved["proposed_status"] = wanted
            saved["refused_because"] = refused
        path = ctx.findings_path or (self.base / "findings.json")
        _write_json(path, {"findings": existing + [saved]})
        return {"id": fid, "requested_status": wanted, "saved_status": saved["status"],
                "accepted": not refused, "refused_because": refused,
                "results": [r.to_dict() for r in mine],
                "next": ("Saved as requested." if not refused else
                         "Saved as a draft. Collect a capture that shows the behaviour, or correct the record, "
                         "then propose again. Use explain_rule for any rule above.")}

    def report_check(self, a):
        ctx = engine.load(self.base)
        if a.get("text") is not None:
            if not isinstance(a["text"], str) or not a["text"].strip():
                raise ToolError("text must be the report as Markdown")
            ctx.document = engine.document.Document("report text", engine.document.blocks_of_text(a["text"]), "markdown")
            ctx.report_path, ctx.report_name = None, "report text"
        elif a.get("path") is not None:
            if not _is_text(a["path"]) or ":" in str(a["path"]):
                raise ToolError("give a path relative to the engagement folder")
            path = _inside(self.base, a["path"])
            if not path.is_file():
                raise ToolError("no such file: %s" % a["path"])
            try:
                ctx.document = engine.document.read_document(path)
            except (RuntimeError, ValueError, KeyError, OSError) as exc:
                raise ToolError("the report could not be read: %s" % exc)
            ctx.report_path, ctx.report_name = path, path.name
        elif ctx.document is None:
            raise ToolError("give a path or the text; no report was found in the engagement folder")
        verdict = engine.run(ctx, only=["report", "secrets"])
        return _brief(verdict)

    def coverage_status(self, _a):
        ctx = engine.load(self.base)
        if ctx.surface is None:
            raise ToolError("there is no surface map (surface.json) in the engagement folder")
        results = checks.check_coverage(ctx)
        open_rows = [r.to_dict() for r in results if r.level == BLOCK]
        stats = ctx.stats.get("coverage", {})
        return {"endpoints": stats.get("endpoints", 0), "closed": stats.get("closed", 0),
                "closed_with_a_capture": stats.get("tested", 0),
                "complete": not open_rows, "open": open_rows,
                "not_on_map": [r.to_dict() for r in results if r.rule == "BP406"]}

    def coverage_record(self, a):
        if not _is_text(a.get("disposition")):
            raise ToolError("disposition must be pass, finding, not_applicable, gap or pending")
        disposition = str(a["disposition"]).strip().lower().replace(" ", "_")
        if disposition == "waived":
            raise ToolError("a waiver is a decision by a named person; it is written into coverage.json by that person")
        if disposition not in ("pass", "finding", "not_applicable", "gap", "pending"):
            raise ToolError("disposition must be pass, finding, not_applicable, gap or pending")
        key = checks.endpoint_key(a["endpoint"]) if _is_text(a.get("endpoint")) else None
        if key is None:
            raise ToolError("write the endpoint as METHOD /path, for example GET /api/notes/{id}")
        ctx = engine.load(self.base)
        name = "%s %s" % (key[0], str(a["endpoint"]).split(None, 1)[1].strip())
        refs = [str(x) for x in (a.get("evidence") if isinstance(a.get("evidence"), list) else []) if _is_text(x)]
        old = next((r for r in (ctx.coverage or []) if checks.endpoint_key(r.get("endpoint", "")) == key), None)
        rows = [r for r in (ctx.coverage or []) if r is not old]
        if old is not None and old.get("recorded_via") != VIA and str(old.get("disposition", "")).lower() not in ("", "gap", "pending"):
            raise ToolError("the row for %s was recorded by a person and is not changed through this server" % name)
        row = {"endpoint": name, "disposition": disposition, "recorded_via": VIA}
        note = ""
        if disposition in ("pass", "finding"):
            rx = checks._template_rx(key[1])
            reached = [k for k in (ctx.index.resolve(r) for r in refs) if k and any(
                e.method == key[0] and rx.match(e.path) and e.status is not None for e in ctx.index.effective(k))]
            if not reached:
                return {"recorded": False,
                        "reasons": ["BP402 No listed capture holds a %s request to this path with a response. "
                                    "A note that was typed in does not count." % key[0]],
                        "next": "Nothing was written. A row is only recorded when a capture reaches the endpoint."}
            row["evidence"] = reached
            if disposition == "finding":
                fid = str(a.get("finding") or "")
                if fid not in {str(f.get("id")) for f in (ctx.findings or [])}:
                    return {"recorded": False, "reasons": ["BP405 Finding %r is not in the register." % fid],
                            "next": "Nothing was written. Propose the finding first."}
                row["finding"] = fid
        elif disposition == "not_applicable":
            # Closing an endpoint without a test is a person's call, like a waiver.
            row["disposition"] = "pending"
            row["proposed"] = "not_applicable"
            row["reason"] = str(a.get("reason") or "")[:500]
            note = "Saved as pending. Not applicable closes an endpoint without a test, so a person confirms it in coverage.json."
        _write_json(self.base / str(ctx.config.get("coverage", "coverage.json")), {"rows": rows + [row]})
        out = {"recorded": True, "closed": row["disposition"] in checks.TERMINAL, "row": row}
        if note:
            out["note"] = note
        return out

    def verdict(self, a):
        ctx = engine.load(self.base)
        return _brief(engine.run(ctx, strict=bool(a.get("strict"))))

    def explain_rule(self, a):
        rid = str(a["rule"]).upper()
        if rid not in RULES:
            raise ToolError("unknown rule %s" % rid)
        level, group, title = RULES[rid]
        return {"rule": rid, "level": level, "group": group, "title": title, "explanation": EXPLAIN[rid]}

    # ---------------------------------------------------------- protocol
    def handle(self, msg, state):
        method, mid = msg.get("method"), msg.get("id")
        if mid is None:
            return None
        params = msg.get("params") or {}
        try:
            if method == "initialize":
                asked = str(params.get("protocolVersion") or "")
                state["protocol"] = asked if asked in PROTOCOLS else PROTOCOLS[0]
                result = {
                    "protocolVersion": state["protocol"],
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": "byteproof", "version": __version__},
                    "instructions": self.instructions,
                }
            elif method == "ping":
                result = {}
            elif method == "tools/list":
                result = {"tools": self.tools}
            elif method == "tools/call":
                result = self.call(params, state)
            else:
                return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "method not found: %s" % method}}
        except Exception as exc:  # the server must answer every request
            return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32603, "message": "internal error: %s" % exc}}
        return {"jsonrpc": "2.0", "id": mid, "result": result}

    def call(self, params, state):
        name, args = params.get("name"), params.get("arguments") or {}
        if name not in {t["name"] for t in self.tools}:
            return {"content": [{"type": "text", "text": "unknown tool: %s" % name}], "isError": True}
        try:
            data = getattr(self, name)(args)
        except ToolError as exc:
            return {"content": [{"type": "text", "text": str(exc)}], "isError": True}
        except Exception as exc:  # a tool must answer with an error, never take the server down
            return {"content": [{"type": "text", "text": "the call could not be completed: %s: %s" % (
                type(exc).__name__, exc)}], "isError": True}
        text = data.pop("_text", None) or json.dumps(data, indent=2)
        result = {"content": [{"type": "text", "text": text}], "isError": False}
        if state.get("protocol", PROTOCOLS[0]) >= "2025-06-18":
            result["structuredContent"] = data
        return result


def _brief(verdict):
    return {
        "_text": render.text(verdict),
        "verdict": verdict["verdict"], "blockers": verdict["blockers"], "warnings": verdict["warnings"],
        "checks_run": verdict["checks_run"], "not_checked": verdict["not_checked"],
        "results": verdict["results"][:200],
    }


def serve(base=".", stdin=None, stdout=None, server=None):
    stdin = stdin or sys.stdin.buffer
    stdout = stdout or sys.stdout.buffer
    server, state = server or Server(base), {}
    print("byteproof %s serving %s over stdio" % (__version__, server.base), file=sys.stderr)
    for raw in iter(stdin.readline, b""):
        raw = raw.strip()
        if not raw:
            continue
        try:
            msg = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            reply = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}}
            stdout.write(json.dumps(reply).encode("utf-8") + b"\n")
            stdout.flush()
            continue
        for item in (msg if isinstance(msg, list) else [msg]):
            reply = server.handle(item, state) if isinstance(item, dict) else None
            if reply is not None:
                stdout.write(json.dumps(reply).encode("utf-8") + b"\n")
                stdout.flush()
    return 0
