"""The checks. Each function takes the loaded engagement and returns results."""
from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone

from . import cvss, evidence, http, match
from .rules import Result, BLOCK

STATUSES = {"draft", "confirmed", "fixed", "not_fixed", "accepted", "withdrawn"}
_STATUS_ALIASES = {"risk_accepted": "accepted", "open": "confirmed", "closed_fixed": "fixed",
                   "notfixed": "not_fixed", "false_positive": "withdrawn"}
NEEDS_EVIDENCE = {"confirmed", "fixed", "not_fixed"}
LOGIN_HINT = re.compile(r"(?i)login|log-in|signin|sign-in|sso|oauth|authorize|session/new")
PASSWORD_FIELD = re.compile(r"(?i)type\s*=\s*[\"']?password")


def status_of(finding):
    raw = re.sub(r"[\s-]+", "_", str(finding.get("status", "")).strip().lower())
    return _STATUS_ALIASES.get(raw, raw)


def as_list(value):
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def is_refusal(ex):
    if ex.status in (401, 403, 407):
        return True
    if ex.status in (301, 302, 303, 307, 308) and LOGIN_HINT.search(ex.header("location") or ""):
        return True
    return False


def is_error(ex):
    return ex.status in (404, 405, 410) or (ex.status is not None and 500 <= ex.status < 600)


# ------------------------------------------------------------------ integrity
def check_integrity(ctx):
    out = []
    if not ctx.ledger_exists:
        out.append(Result("BP105", "ledger", "Run 'byteproof seal' once the evidence is collected."))
        return out
    for problem in ctx.ledger_problems:
        out.append(Result("BP101", "ledger", problem, where=ctx.ledger_name))
    state = evidence.latest_entries(ctx.ledger_entries)
    for key, entry in sorted(state.items()):
        if key in ctx.tracked:
            current = ctx.tracked[key]
        else:
            current = ctx.index.files.get(key)
        if current is None:
            out.append(Result("BP103", key, "Sealed on %s, not on disk now." % entry.get("sealed_utc", "?"), where=key))
        elif current["sha256"] != entry["sha256"]:
            out.append(Result("BP102", key, "Sealed hash %s..., current hash %s..." % (
                entry["sha256"][:12], current["sha256"][:12]), where=key))
    unsealed = [k for k in ctx.index.files if k not in state]
    if unsealed:
        out.append(Result("BP106", "evidence", "%d file(s) not sealed, for example %s" % (len(unsealed), unsealed[0])))
    return out


# ------------------------------------------------------------------- findings
def _expectation_met(ctx, exp, where_label):
    """Return (ok, message)."""
    if not isinstance(exp, dict):
        return False, "an expectation must be an object with a capture and at least one condition"
    key = ctx.index.resolve(str(exp.get("capture", "")))
    if key is None:
        return False, "capture %r is not in the evidence folder" % exp.get("capture")
    if not any(exp.get(k) not in (None, "", [], {}) for k in (
            "status", "body_contains", "body_not_contains", "header", "request_header")):
        return False, ("the expectation names no condition on the response (status, body_contains, "
                       "body_not_contains, header), so it would accept any answer, a refusal included")
    pool = ctx.index.effective(key)
    method = str(exp.get("method", "")).upper()
    target = exp.get("target") or exp.get("path")
    if method:
        pool = [e for e in pool if e.method == method]
    if target:
        pool = [e for e in pool if match.target_match(str(target), e.target)]
    if not pool:
        return False, "no request in %s matches %s %s" % (key, method or "any method", target or "any target")
    wanted = [int(s) for s in as_list(exp.get("status"))]
    reasons = []
    for ex in pool:
        why = []
        if wanted and ex.status not in wanted:
            why.append("status is %s, expected %s" % (ex.status, " or ".join(map(str, wanted))))
        body = match.squash(ex.resp_body)
        for text in as_list(exp.get("body_contains")):
            if match.squash(str(text)) not in body:
                why.append("response body does not contain %r" % str(text)[:60])
        for text in as_list(exp.get("body_not_contains")):
            if match.squash(str(text)) in body:
                why.append("response body contains %r" % str(text)[:60])
        for name, text in (exp.get("header") or {}).items():
            value = ex.header(name)
            if value is None or str(text).lower() not in value.lower():
                why.append("response header %s %s" % (name, "is absent" if value is None else "is %r" % value[:60]))
        for name, text in (exp.get("request_header") or {}).items():
            value = ex.header(name, response=False)
            if value is None or str(text).lower() not in value.lower():
                why.append("request header %s %s" % (name, "is absent" if value is None else "differs"))
        if not why:
            return True, ""
        reasons.append("%s: %s" % (ex.label(), "; ".join(why)))
    return False, reasons[0] if reasons else "nothing to compare"


# A pattern comes from the register, which may be written by someone else. A group
# that repeats and contains a repeat can take exponential time, so it is refused.
_NESTED_REPEAT = re.compile(r"\((?:[^()\\]|\\.)*[+*}](?:[^()\\]|\\.)*\)\s*(?:[+*]|\{\d)")
MAX_REGEX_BODY = 2_000_000


def _json_at(value, dotted):
    for part in [p for p in str(dotted).split(".") if p]:
        if isinstance(value, list) and part.isdigit():
            value = value[int(part)] if int(part) < len(value) else None
        elif isinstance(value, dict):
            value = value.get(part)
        else:
            return None
    return value


def _count(ctx, spec):
    """Return (computed, problem)."""
    exchanges = []
    for ref in as_list(spec.get("captures") or spec.get("capture")):
        key = ctx.index.resolve(ref)
        if key is None:
            return None, "capture %r is not in the evidence folder" % ref
        exchanges += ctx.index.effective(key)
    statuses = [int(s) for s in as_list(spec.get("status"))]
    if statuses:
        exchanges = [e for e in exchanges if e.status in statuses]
    method = spec.get("method", "exchanges")
    if method == "exchanges":
        return len(exchanges), None
    if method == "regex":
        pattern = str(spec.get("pattern", ""))
        if len(pattern) > 300 or _NESTED_REPEAT.search(pattern):
            return None, "the pattern is too long or repeats a group that itself repeats; write a simpler one"
        try:
            rx = re.compile(pattern)
        except re.error as exc:
            return None, "the pattern is not valid: %s" % exc
        return sum(len(rx.findall(e.resp_body[:MAX_REGEX_BODY])) for e in exchanges), None
    total, seen = 0, False
    for e in exchanges:
        try:
            data = json.loads(e.resp_body)
        except (json.JSONDecodeError, ValueError):
            continue
        value = _json_at(data, spec.get("path", ""))
        if method == "json_array" and isinstance(value, list):
            total, seen = total + len(value), True
        elif method == "json_value" and value is not None:
            return value, None
    if method == "json_array" and seen:
        return total, None
    return None, "nothing in the captures could be counted with method %r" % method


def check_findings(ctx):
    out = []
    state = evidence.latest_entries(ctx.ledger_entries)
    sole_proof = {}
    seen_ids = set()
    for pos, f in enumerate(ctx.findings, 1):
        fid = str(f.get("id") or "").strip()
        if not fid:
            out.append(Result("BP216", "finding %d" % pos, "The finding has no id."))
            continue
        if fid in seen_ids:
            out.append(Result("BP216", fid, "The id is used more than once."))
        seen_ids.add(fid)
        status = status_of(f)
        if status not in STATUSES:
            out.append(Result("BP216", fid, "Status %r is not one of %s." % (f.get("status"), ", ".join(sorted(STATUSES)))))
            continue
        if status not in NEEDS_EVIDENCE:
            continue

        refs = as_list(f.get("evidence"))
        keys = []
        for ref in refs:
            key = ctx.index.resolve(ref)
            if key is None:
                out.append(Result("BP202", fid, "%r was not found under the evidence folder." % str(ref), where=str(ref)))
            else:
                keys.append(key)
        if not refs:
            out.append(Result("BP201", fid, "Status is %s and the evidence list is empty." % status))
            continue
        if not keys:
            continue
        if ctx.ledger_exists:
            for key in keys:
                if key not in state:
                    out.append(Result("BP104", fid, "%s is not in the ledger." % key, where=key))
            origins = {state[k].get("origin", "imported") for k in keys if k in state}
            if origins == {"asserted"}:
                out.append(Result("BP214", fid, "Every capture behind this finding was typed in, not imported from a capture file."))

        exchanges = [e for k in keys for e in ctx.index.effective(k)]
        answered = [e for e in exchanges if e.status is not None]
        hashes = {ctx.index.files[k]["sha256"] for k in keys}
        if len(hashes) == 1:
            sole_proof.setdefault(next(iter(hashes)), []).append(fid)

        expectations = as_list(f.get("expect"))
        if not any(e.complete for e in exchanges):
            out.append(Result("BP203", fid, "No file in the evidence list holds a request together with its response.",
                              where=keys[0]))
        elif not expectations:
            if all(is_refusal(e) for e in answered):
                out.append(Result("BP204", fid, "Responses seen: %s. Nothing here shows the behaviour the finding describes." % (
                    ", ".join(sorted({str(e.status) for e in answered}))), where=keys[0]))
            elif all(is_refusal(e) or is_error(e) for e in answered):
                out.append(Result("BP205", fid, "Responses seen: %s." % ", ".join(sorted({str(e.status) for e in answered})),
                                  where=keys[0]))
            for e in answered:
                if e.status == 200 and PASSWORD_FIELD.search(e.resp_body):
                    out.append(Result("BP207", fid, "The 200 response holds a password field.", where=e.label()))
                    break
        for exp in expectations:
            ok, why = _expectation_met(ctx, exp, fid)
            if not ok:
                out.append(Result("BP208", fid, why, where=str(exp.get("capture", ""))))

        asset = match.asset_host(f.get("asset"))
        hosts = {e.host for e in exchanges if e.host}
        if asset and hosts and asset not in hosts:
            out.append(Result("BP215", fid, "Asset %s; the evidence was captured against %s." % (asset, ", ".join(sorted(hosts)))))

        for spec in as_list(f.get("counts")):
            computed, problem = _count(ctx, spec)
            label = spec.get("statement") or "count"
            if problem:
                out.append(Result("BP213", fid, "%s: %s." % (label, problem)))
            elif str(computed) != str(spec.get("value")):
                out.append(Result("BP213", fid, "%s: the record says %s, the evidence gives %s." % (
                    label, spec.get("value"), computed)))

        if status in ("fixed", "not_fixed"):
            out += _check_retest(ctx, f, fid, status, keys, exchanges, state)

    for sha, fids in sole_proof.items():
        if len(fids) > 1:
            for fid in fids:
                out.append(Result("BP206", fid, "Shares its only capture with %s." % ", ".join(x for x in fids if x != fid)))
    return out


def _check_retest(ctx, f, fid, status, keys, exchanges, state):
    out = []
    retest = f.get("retest") or {}
    refs = as_list(retest.get("evidence"))
    rkeys = [k for k in (ctx.index.resolve(r) for r in refs) if k]
    for ref in refs:
        if ctx.index.resolve(ref) is None:
            out.append(Result("BP202", fid, "Retest capture %r was not found under the evidence folder." % str(ref), where=str(ref)))
    if not rkeys:
        if not refs:
            out.append(Result("BP209", fid, "Status is %s and there is no retest capture. A statement, a ticket or "
                                             "an error page is not a retest." % status.replace("_", " ")))
        return out
    original = {ctx.index.files[k]["sha256"] for k in keys}
    for k in rkeys:
        if ctx.index.files[k]["sha256"] in original:
            out.append(Result("BP210", fid, "%s has the same content as an original capture." % k, where=k))
        if ctx.ledger_exists and k not in state:
            out.append(Result("BP104", fid, "%s is not in the ledger." % k, where=k))
    rex = [e for k in rkeys for e in ctx.index.effective(k)]
    if not any(e.complete for e in rex):
        out.append(Result("BP203", fid, "No retest capture holds a request together with its response.", where=rkeys[0]))
        return out
    first_times = [t for t in (e.when() for e in exchanges) if t]
    retest_times = [t for t in (e.when() for e in rex) if t]
    if first_times and retest_times and min(retest_times) <= max(first_times):
        out.append(Result("BP211", fid, "Latest original capture %s, earliest retest capture %s." % (
            max(first_times).strftime("%Y-%m-%d %H:%M"), min(retest_times).strftime("%Y-%m-%d %H:%M"))))
    for exp in as_list(retest.get("expect")):
        ok, why = _expectation_met(ctx, exp, fid)
        if not ok:
            out.append(Result("BP208", fid, "retest: " + why, where=str(exp.get("capture", ""))))
    if status == "fixed" and not retest.get("expect"):
        before = {(e.method, e.path, e.status) for e in exchanges if e.status is not None and 200 <= e.status < 300}
        after = {(e.method, e.path, e.status) for e in rex if e.status is not None}
        same = sorted(before & after)
        if same:
            m, p, s = same[0]
            out.append(Result("BP212", fid, "%s %s returned %s before and returns %s in the retest." % (m, p, s, s)))
    return out


# --------------------------------------------------------------------- report
def _where(block, ex, line=0):
    if block.where.startswith("line "):
        return "line %d" % (int(block.where.split()[1]) + max(line or ex.line, 1) - 1)
    return block.where


def _proofs(document, finding_ids=()):
    """Return [(block, exchange, finding id)] for every request or response printed as proof.

    The finding id is the last one named in the prose before the block, or
    None. It tells which finding a piece of proof is meant to support.
    """
    rx = None
    if finding_ids:
        rx = re.compile(r"(?<![\w-])(?:%s)(?![\w-])" % "|".join(
            re.escape(i) for i in sorted(finding_ids, key=len, reverse=True)))
    found, current = [], None
    for block in document.blocks:
        if not block.kind.startswith("code"):
            if rx:
                named = rx.findall(block.text)
                if named:
                    current = named[-1]
            continue
        for ex in http.parse_text(block.text, loose=True):
            found.append((block, ex, current))
    merged, i = [], 0
    while i < len(found):
        block, ex, fid = found[i]
        if ex.method and ex.status is None and i + 1 < len(found):
            _nblock, nex, _nfid = found[i + 1]
            if not nex.method and nex.status is not None:
                ex.status, ex.reason = nex.status, nex.reason
                ex.resp_headers, ex.resp_body = nex.resp_headers, nex.resp_body
                ex.resp_body_line = 0
                i += 1
        merged.append((block, ex, fid))
        i += 1
    return merged


def _differences(written, captured, check_body, all_bodies, wrapped=False):
    """List what a printed exchange states that a captured one does not show.

    Each item is (rule, message, line), where line is the line of the printed
    text inside its block, or 0 when it is the request line itself.
    """
    diffs = []
    for response, pairs in ((False, written.req_headers), (True, written.resp_headers)):
        for name, value in pairs:
            if name.startswith(":"):
                continue
            have = [v for k, v in (captured.resp_headers if response else captured.req_headers)
                    if k.lower() == name.lower()]
            if not have and not response and name.lower() == "host" and captured.host:
                have = [captured.host]
            if not have:
                diffs.append(("BP303" if response else "BP304", "%s header %s is not in the capture" % (
                    "response" if response else "request", name), 0))
            elif not any(match.value_matches(value, v, wrapped=wrapped) for v in have):
                diffs.append(("BP303" if response else "BP304", "%s header %s is %r in the capture, %r in the report" % (
                    "response" if response else "request", name, have[0][:70], value[:70]), 0))
    if check_body:
        for label, text, start, hay in (("request", written.req_body, written.req_body_line, captured.req_body),
                                        ("response", written.resp_body, written.resp_body_line, captured.resp_body)):
            squashed = match.squash(hay)
            if wrapped:
                # A header that wrapped on the page continues on a line that reads as body text.
                squashed += match.squash("\n".join("%s: %s" % h for h in captured.req_headers + captured.resp_headers))
            for offset, frag in match.body_fragments(text):
                if match.fragment_in(frag, squashed):
                    continue
                rule = "BP306" if match.fragment_in(frag, all_bodies()) else "BP305"
                diffs.append((rule, "%s body line %r" % (label, frag[:80]), start + offset if start else 0))
    return diffs


def check_report(ctx):
    out, stats = [], {"requests": 0, "matched": 0, "responses_only": 0, "skipped": 0}
    doc = ctx.document
    register = {str(f.get("id")): f for f in (ctx.findings or []) if f.get("id")}
    proofs = _proofs(doc, list(register))
    cache = {}
    wrapped = doc.format == "pdf"

    def own_exchanges(fid):
        """The exchanges in the captures listed for one finding, or None when it lists none."""
        if fid not in cache:
            f = register.get(fid) or {}
            refs = as_list(f.get("evidence")) + as_list((f.get("retest") or {}).get("evidence"))
            keys = [k for k in (ctx.index.resolve(r) for r in refs) if k]
            cache[fid] = {id(e) for k in keys for e in ctx.index.effective(k)} if keys else None
        return cache[fid]

    def all_bodies():
        if "v" not in cache:
            cache["v"] = match.squash("\n".join(e.req_body + "\n" + e.resp_body for e in ctx.index.exchanges))
        return cache["v"]

    for block, written, fid in proofs:
        where = "%s, %s" % (ctx.report_name, _where(block, written))
        check_body = block.kind == "code"
        if written.method:
            stats["requests"] += 1
            subject = "%s %s" % (written.method, written.target)
            pool = [e for e in ctx.index.exchanges if e.method == written.method
                    and match.target_match(written.target, e.target, wrapped=wrapped and not written.version)]
            if written.host:
                pool = [e for e in pool if not e.host or e.host == written.host]
            if not pool:
                near = sorted({"%s %s" % (e.method, e.target) for e in ctx.index.exchanges
                               if e.path == written.path and e.method})[:2]
                hint = " Closest in the evidence: %s." % "; ".join(near) if near else ""
                out.append(Result("BP301", subject, "No capture holds this request.%s" % hint, where=where))
                continue
            mine = own_exchanges(fid) if fid else None
            if mine is not None:
                inside = [e for e in pool if id(e) in mine]
                wanted = (lambda e: e.status == written.status) if written.status is not None else (lambda e: True)
                if any(wanted(e) for e in inside):
                    pool = inside
                elif any(wanted(e) for e in pool):
                    other = next(e for e in pool if wanted(e))
                    out.append(Result("BP311", subject, "Printed under %s; the matching capture is %s, which %s does not list." % (
                        fid, other.label(), fid), where=where))
            if written.status is not None:
                same = [e for e in pool if e.status == written.status]
                if not same:
                    seen = sorted({(e.status, e.label()) for e in pool if e.status is not None})
                    if not seen:
                        out.append(Result("BP307", subject, "The report prints %d; the capture holds the request only."
                                          % written.status, where=where))
                    else:
                        out.append(Result("BP302", subject, "The report prints %d. The evidence shows %s." % (
                            written.status, "; ".join("%d in %s" % s for s in seen[:3])), where=where))
                    continue
                pool = same
            scored = sorted(((_differences(written, e, check_body, all_bodies, wrapped), e) for e in pool),
                            key=lambda pair: (sum(1 for d in pair[0] if d[0] in ("BP303", "BP305")), len(pair[0])))
            diffs, best = scored[0]
            if not any(d[0] in ("BP303", "BP305") for d in diffs):
                stats["matched"] += 1
            for rule, message, line in diffs:
                out.append(Result(rule, subject, "%s (compared with %s)" % (message, best.label()),
                                  where="%s, %s" % (ctx.report_name, _where(block, written, line))))
        else:
            if not written.resp_headers and not written.resp_body.strip():
                stats["skipped"] += 1
                continue
            stats["responses_only"] += 1
            subject = "response %d" % written.status
            pool = [e for e in ctx.index.exchanges if e.status == written.status]
            if not pool:
                out.append(Result("BP302", subject, "No capture holds a response with status %d." % written.status, where=where))
                continue
            scored = sorted(((_differences(written, e, check_body, all_bodies, wrapped), e) for e in pool),
                            key=lambda pair: (sum(1 for d in pair[0] if d[0] in ("BP303", "BP305")), len(pair[0])))
            diffs, best = scored[0]
            for rule, message, line in diffs:
                out.append(Result(rule, subject, "%s (closest capture %s)" % (message, best.label()),
                                  where="%s, %s" % (ctx.report_name, _where(block, written, line))))

    if not proofs:
        out.append(Result("BP310", ctx.report_name, "No request, response or curl command was found in a code block."))

    text = doc.text
    if ctx.findings is not None:
        ids = [str(f.get("id")) for f in ctx.findings if f.get("id")]
        prefixes = {re.match(r"[A-Za-z]+", i).group(0) for i in ids if re.match(r"[A-Za-z]+-\d", i)}
        if prefixes:
            rx = re.compile(r"\b(?:%s)-\d{1,4}\b" % "|".join(sorted(map(re.escape, prefixes))))
            for token in sorted(set(rx.findall(text)) - set(ids)):
                out.append(Result("BP308", token, "Named in the report, absent from the register.", where=ctx.report_name))
        for f in ctx.findings:
            fid = str(f.get("id") or "")
            if fid and status_of(f) in ("confirmed", "fixed", "not_fixed") and not re.search(
                    r"(?<![\w-])%s(?![\w-])" % re.escape(fid), text):
                out.append(Result("BP309", fid, "Status is %s; the id does not appear in the report." % status_of(f),
                                  where=ctx.report_name))
        out += _prose_claims(ctx, doc, register)
    for item in match.cvss_in_text(text):
        if item["status"] == "mismatch":
            out.append(Result("BP501", item["vector"], "The report prints %s near this vector; the vector gives %s." % (
                ", ".join(map(str, item["printed"])), " or ".join(map(str, item["computed"]))), where=ctx.report_name))
    ctx.stats["report"] = stats
    return out


_SEVERITY = re.compile(r"\b(?:severity|risk rating|rating)\b\s*(?:is|of|[:=\-|])?\s*\**\s*"
                       r"(critical|high|medium|moderate|low|informational|info|none)\b", re.I)
_SEV_ALIAS = {"moderate": "medium", "info": "informational"}


def _prose_claims(ctx, doc, register):
    """Counts and severities stated in the prose, against the register and the captures."""
    out = []
    prose = "\n".join(b.text for b in doc.blocks if not b.kind.startswith("code"))
    flat = " ".join(prose.split())
    for fid, f in register.items():
        for spec in as_list(f.get("counts")):
            words = " ".join(str(spec.get("statement") or "").split())
            if len(words) < 8:
                continue
            actual, problem = _count(ctx, spec)
            if problem or not isinstance(actual, (int, float)) or isinstance(actual, bool):
                continue
            for m in re.finditer(r"(?<![\w.,])(\d{1,3}(?:,\d{3})+|\d+)\s+%s" % re.escape(words), flat, re.I):
                printed = int(m.group(1).replace(",", ""))
                if printed != actual:
                    out.append(Result("BP312", fid, "The report says %d %s; the captures hold %s." % (
                        printed, words, actual), where=ctx.report_name))
    if not register:
        return out
    rx = re.compile(r"(?<![\w-])(?:%s)(?![\w-])" % "|".join(re.escape(i) for i in sorted(register, key=len, reverse=True)))
    current, done = None, set()
    for block in doc.blocks:
        if block.kind.startswith("code"):
            continue
        # Walk the block in reading order so an id and a severity on one line pair up.
        events = [(m.start(), "id", m.group(0)) for m in rx.finditer(block.text)]
        events += [(m.start(), "sev", m.group(1).lower()) for m in _SEVERITY.finditer(block.text)]
        for _pos, kind, value in sorted(events):
            if kind == "id":
                current = value
                continue
            if current is None or current in done:
                continue
            done.add(current)
            f = register[current]
            recorded = str(f.get("severity") or "").strip().lower()
            if not recorded and isinstance(f.get("score"), (int, float)):
                recorded = match.band("3", f["score"]).lower()
            printed = _SEV_ALIAS.get(value, value)
            if recorded and _SEV_ALIAS.get(recorded, recorded) != printed:
                out.append(Result("BP505", current, "The report says %s; the register says %s." % (
                    printed.capitalize(), recorded.capitalize()), where="%s, %s" % (ctx.report_name, block.where)))
    return out


# ------------------------------------------------------------------- coverage
TERMINAL = {"pass", "finding", "not_applicable", "waived"}
OPEN = {"gap", "pending", "validate", "todo", ""}
_ID_SEGMENT = re.compile(r"^(?:\d+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{24,})$", re.I)


def endpoint_key(text):
    """Normalise 'GET /a/{id}' to ('GET', '/a/{}')."""
    parts = str(text).split(None, 1)
    if len(parts) != 2:
        return None
    method, path = parts[0].upper(), parts[1].split("?", 1)[0].strip()
    path = re.sub(r"\{[^{}/]*\}|:[A-Za-z_]\w*|<[^<>/]*>", "{}", path)
    return method, path


def _template_rx(path):
    return re.compile("^" + "[^/]+".join(re.escape(p) for p in path.split("{}")) + "/?$")


def observed_endpoints(index, in_scope=None):
    seen = {}
    for e in index.exchanges:
        if not e.method or (in_scope and not in_scope(e.host)):
            continue
        segments = ["{}" if _ID_SEGMENT.match(s) else s for s in e.path.split("/")]
        seen.setdefault((e.method, "/".join(segments)), e.label())
    return seen


def check_coverage(ctx):
    out = []
    surface = [endpoint_key("%s %s" % (r.get("method", ""), r.get("path", ""))) if isinstance(r, dict)
               else endpoint_key(r) for r in ctx.surface]
    surface = [s for s in surface if s]
    rows = {}
    for row in ctx.coverage or []:
        key = endpoint_key(row.get("endpoint", ""))
        if key:
            rows[key] = row
    finding_ids = {str(f.get("id")) for f in (ctx.findings or [])}
    stats = {"endpoints": len(surface), "closed": 0}
    for key in surface:
        name = "%s %s" % (key[0], key[1].replace("{}", "{id}"))
        row = rows.get(key)
        if row is None:
            out.append(Result("BP401", name, "Nothing is recorded for this endpoint."))
            continue
        disposition = str(row.get("disposition", "")).strip().lower().replace(" ", "_")
        if disposition in OPEN or disposition not in TERMINAL:
            out.append(Result("BP404", name, "Disposition is %r." % (row.get("disposition") or "empty")))
            continue
        problems = len(out)
        if disposition in ("pass", "finding"):
            rx = _template_rx(key[1])
            hit = False
            for ref in as_list(row.get("evidence")):
                k = ctx.index.resolve(ref)
                if k and any(e.method == key[0] and rx.match(e.path) and e.status is not None
                             for e in ctx.index.effective(k)):
                    hit = True
            if not hit:
                out.append(Result("BP402", name, "Marked %s. %s" % (disposition, (
                    "No capture is listed." if not as_list(row.get("evidence")) else
                    "None of the listed captures holds a %s request to this path with a response." % key[0]))))
            if disposition == "finding" and str(row.get("finding", "")) not in finding_ids:
                out.append(Result("BP405", name, "Finding %r is not in the register." % row.get("finding")))
        elif disposition == "waived":
            if not str(row.get("reason", "")).strip() or not str(row.get("authority", "")).strip():
                out.append(Result("BP403", name, "A waiver needs both a reason and the name of the person who allowed it."))
        elif disposition == "not_applicable" and not str(row.get("reason", "")).strip():
            out.append(Result("BP403", name, "Not applicable needs a reason."))
        if len(out) == problems:
            stats["closed"] += 1
    for key in rows:
        if key not in surface:
            out.append(Result("BP407", "%s %s" % (key[0], key[1].replace("{}", "{id}")),
                              "The row is not part of the surface map."))
    in_scope = (lambda h: match.host_in_scope(h, ctx.scope_hosts)) if ctx.scope_hosts else None
    templates = [(m, _template_rx(p)) for m, p in surface]
    extra = [(k, label) for k, label in sorted(observed_endpoints(ctx.index, in_scope).items())
             if not any(m == k[0] and rx.match(k[1].replace("{}", "0")) for m, rx in templates)]
    for (method, path), label in extra[:25]:
        out.append(Result("BP406", "%s %s" % (method, path.replace("{}", "{id}")),
                          "Tested, according to the evidence, but absent from the surface map.", where=label))
    ctx.stats["coverage"] = stats
    return out


# -------------------------------------------------------------------- scoring
def check_scoring(ctx):
    out = []
    for f in ctx.findings:
        fid = str(f.get("id") or "?")
        vector = str(f.get("cvss") or f.get("cvss_vector") or "").strip()
        if not vector or status_of(f) in ("withdrawn",):
            continue
        kind, calc = cvss.scores(vector)
        if kind is None or (kind != "4" and not calc):
            out.append(Result("BP503", fid, "%r could not be read as a CVSS 2.0, 3.0 or 3.1 vector." % vector[:80]))
            continue
        if kind == "4":
            out.append(Result("BP504", fid, "Check this score by hand or with the FIRST calculator."))
            continue
        allowed = sorted(set(calc.values()))
        stated = f.get("score")
        score = allowed[0]
        if stated is not None:
            try:
                score = float(stated)
            except (TypeError, ValueError):
                out.append(Result("BP501", fid, "The score %r is not a number." % stated))
                continue
            if score not in allowed:
                out.append(Result("BP501", fid, "The record says %s; the vector gives %s." % (
                    stated, " or ".join(map(str, allowed)))))
                score = calc.get("base_3.1", allowed[0])
        severity = str(f.get("severity") or "").strip()
        if severity and severity.lower() not in ("informational", "info"):
            expected = match.band(kind, score)
            if severity.lower() != expected.lower():
                out.append(Result("BP502", fid, "Labelled %s; a score of %s is %s." % (severity, score, expected)))
    return out


# ---------------------------------------------------------------------- scope
def _parse_day(text, end=False):
    try:
        dt = datetime.fromisoformat(str(text).replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    if end and len(str(text)) <= 10:
        dt += timedelta(days=1)
    return dt


def check_scope(ctx):
    out, seen = [], set()
    if ctx.scope_hosts:
        for e in ctx.index.exchanges:
            if e.host and not match.host_in_scope(e.host, ctx.scope_hosts) and (e.source, e.host) not in seen:
                seen.add((e.source, e.host))
                out.append(Result("BP601", e.host, "Not in the declared scope.", where=e.label()))
        for f in ctx.findings or []:
            asset = match.asset_host(f.get("asset"))
            if asset and status_of(f) != "withdrawn" and not match.host_in_scope(asset, ctx.scope_hosts):
                out.append(Result("BP602", str(f.get("id")), "Asset %s is not in the declared scope." % asset))
    start, end = _parse_day(ctx.window.get("start", "")), _parse_day(ctx.window.get("end", ""), end=True)
    if start or end:
        flagged = set()
        for e in ctx.index.exchanges:
            t = e.when()
            if t and e.source not in flagged and ((start and t < start) or (end and t >= end)):
                flagged.add(e.source)
                out.append(Result("BP603", e.source, "Dated %s; the window is %s to %s." % (
                    t.strftime("%Y-%m-%d %H:%M UTC"), ctx.window.get("start", "open"), ctx.window.get("end", "open")),
                    where=e.label()))
    return out


# -------------------------------------------------------------------- secrets
def check_secrets(ctx):
    out = []
    if ctx.document is not None:
        seen = set()
        for kind, masked, _pos in match.find_secrets(ctx.document.text):
            if (kind, masked) not in seen:
                seen.add((kind, masked))
                out.append(Result("BP701", kind, "Value starting %s. Redact it before the report leaves your hands." % masked,
                                  where=ctx.report_name))
    hits = {}
    for key in sorted(ctx.index.files):
        info = ctx.index.files[key]
        if info["kind"] in ("binary", "too_large"):
            continue
        try:
            text = http.decode_bytes((ctx.base / key).read_bytes())
        except OSError:
            continue
        if info["kind"] in ("burp_xml", "har"):
            text += "\n" + "\n".join(
                "\n".join("%s: %s" % h for h in e.req_headers + e.resp_headers) + "\n" + e.req_body + "\n" + e.resp_body
                for e in ctx.index.by_file(key))
        kinds = sorted({kind for kind, _masked, _pos in match.find_secrets(text)})
        if kinds:
            hits[key] = kinds
    if hits:
        if ctx.external:
            for key, kinds in hits.items():
                out.append(Result("BP702", key, "Holds: %s. This pack is marked external." % ", ".join(kinds),
                                  where=key, level=BLOCK))
        else:
            kinds = sorted({k for v in hits.values() for k in v})
            names = list(hits)
            out.append(Result("BP702", "%d capture(s)" % len(hits), "Types seen: %s. First files: %s%s. Redact before "
                              "the evidence is shared." % (", ".join(kinds), "; ".join(names[:3]),
                                                           " and %d more" % (len(names) - 3) if len(names) > 3 else ""),
                              where=names[0]))
    return out
