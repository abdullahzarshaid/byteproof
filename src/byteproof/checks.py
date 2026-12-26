"""The checks. Each function takes the loaded engagement and returns results."""
from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone

from . import cvss, evidence, http, match
from .rules import Result, BLOCK

STATUSES = {"draft", "confirmed", "fixed", "not_fixed", "accepted", "withdrawn"}
_STATUS_ALIASES = {
    "risk_accepted": "accepted", "accepted_risk": "accepted",
    "open": "confirmed", "verified": "confirmed", "valid": "confirmed", "true_positive": "confirmed", "reported": "confirmed",
    "closed_fixed": "fixed", "resolved": "fixed", "remediated": "fixed", "closed": "fixed",
    "notfixed": "not_fixed", "unresolved": "not_fixed", "still_present": "not_fixed", "not_remediated": "not_fixed",
    "false_positive": "withdrawn", "invalid": "withdrawn", "rejected": "withdrawn", "duplicate": "withdrawn",
}
NEEDS_EVIDENCE = {"confirmed", "fixed", "not_fixed", "accepted"}
_VOLATILE = {"date", "set-cookie", "etag", "age", "expires", "last-modified", "x-request-id", "x-correlation-id",
             "x-trace-id", "traceparent", "cf-ray", "x-amzn-requestid", "x-amzn-trace-id", "report-to", "nel", "server-timing"}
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
        return out + _unread(ctx)
    for problem in ctx.ledger_problems:
        out.append(Result("BP101", "ledger", problem, where=ctx.ledger_name))
    state = evidence.latest_entries(ctx.ledger_entries)
    head = evidence.ledger_head(ctx.ledger_raw)
    if ctx.expect_head and not (len(ctx.expect_head) >= 12 and head.startswith(ctx.expect_head)):
        out.append(Result("BP110", "ledger", "Head is %s...; the recorded head is %s%s." % (
            head[:16], ctx.expect_head[:16], "..." if len(ctx.expect_head) > 16 else ""), where=ctx.ledger_name))
    for key in sorted(ctx.tracked):
        if key not in state:
            out.append(Result("BP108", key, "A ledger exists and this file is not in it.", where=key))
    replaced = sorted({e["path"] for e in ctx.ledger_entries if e.get("replaces")})
    if replaced:
        out.append(Result("BP109", "ledger", "%d file(s): %s%s" % (
            len(replaced), ", ".join(replaced[:4]), " and more" if len(replaced) > 4 else ""), where=ctx.ledger_name))
    for name, why in ctx.index.skipped[:10]:
        out.append(Result("BP107", name, "Left out: %s." % why, where=name))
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
    return out + _unread(ctx)


def _unread(ctx):
    unread = sorted(k for k, info in ctx.index.files.items()
                    if not info.get("exchanges") and not info.get("paired_with") and not info.get("note"))
    if not unread:
        return []
    return [Result("BP107", "evidence", "%d file(s): %s%s" % (
        len(unread), ", ".join(unread[:4]), " and more" if len(unread) > 4 else ""))]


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
    return _pool_meets(exp, ctx.index.effective(key), key)


def _pool_meets(exp, pool, key="the capture"):
    """Return (ok, message): does any exchange in the pool meet every condition?"""
    method = str(exp.get("method", "")).upper()
    target = exp.get("target") or exp.get("path")
    if method:
        pool = [e for e in pool if e.method == method]
    if target:
        pool = [e for e in pool if match.target_match(str(target), e.target)]
    if not pool:
        return False, "no request in %s matches %s %s" % (key, method or "any method", target or "any target")
    wanted = [int(s) for s in as_list(exp.get("status")) if str(s).strip().isdigit()]
    if len(wanted) != len(as_list(exp.get("status"))):
        return False, "status must be a number or a list of numbers"
    for name in ("header", "request_header"):
        if exp.get(name) is not None and not isinstance(exp.get(name), dict):
            return False, "%s must be an object of header names and text" % name
    reasons = []
    for ex in pool:
        why = []
        if wanted and ex.status not in wanted:
            why.append("status is %s, expected %s" % (ex.status, " or ".join(map(str, wanted))))
        body = match.squash_w(ex.resp_body)
        for text in as_list(exp.get("body_contains")):
            if match.fragment_in(str(text), body) is not True:
                why.append("response body does not contain %r" % str(text)[:60])
        for text in as_list(exp.get("body_not_contains")):
            if match.squash(str(text)) in match.squash(ex.resp_body):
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
    counted = ctx.stats.setdefault("findings", {"records": len(ctx.findings), "with_evidence": 0, "with_expect": 0})
    counted.update(records=len(ctx.findings), with_evidence=0, with_expect=0)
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
        if status == "accepted" and not any(_names_someone(f.get(k)) for k in ("accepted_by", "closure_authority", "authority")):
            out.append(Result("BP219", fid, "Status is accepted and accepted_by does not name a person."))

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
        notes = [k for k in keys if k in ctx.index.notes]
        if notes and len(notes) == len(keys):
            out.append(Result("BP214", fid, "Every file behind this finding was typed in, not imported from a capture file."))
            continue

        exchanges = [e for k in keys for e in ctx.index.effective(k)]
        answered = [e for e in exchanges if e.status is not None]
        hashes = {ctx.index.files[k]["sha256"] for k in keys}
        if len(hashes) == 1:
            sole_proof.setdefault(next(iter(hashes)), []).append(fid)

        expectations = as_list(f.get("expect"))
        counted["with_evidence"] += 1
        counted["with_expect"] += 1 if expectations else 0
        if expectations and answered and all(is_refusal(e) for e in answered) and status != "fixed":
            out.append(Result("BP220", fid, "Responses seen: %s." % ", ".join(sorted({str(e.status) for e in answered})),
                              where=keys[0]))
        if not any(e.complete for e in exchanges):
            out.append(Result("BP203", fid, "No file in the evidence list holds a request together with its response.",
                              where=keys[0]))
        elif not any(x.get("status") not in (None, "", []) for x in expectations if isinstance(x, dict)):
            # Only an expectation that names the status can say "the refusal is the proof".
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
    asked = {_ekey(e) for e in exchanges if e.method}
    again = {_ekey(e) for e in rex if e.method}
    if asked and again and not asked & again:
        m, p = sorted(asked)[0]
        out.append(Result("BP218", fid, "The original evidence holds %s %s; the retest holds %s." % (
            m, p, ", ".join("%s %s" % k for k in sorted(again)[:3])), where=rkeys[0]))
        return out
    if status != "fixed":
        return out
    for exp in as_list(f.get("expect")):
        # What the finding states about the original capture must no longer hold in the retest.
        named = {k: v for k, v in exp.items() if k != "capture"} if isinstance(exp, dict) else {}
        if any(named.get(k) not in (None, "", [], {}) for k in ("status", "body_contains", "header")) and \
                _pool_meets(named, [e for e in rex if e.status is not None])[0]:
            out.append(Result("BP217", fid, "The retest capture still meets what the finding states about the original.",
                              where=rkeys[0]))
            return out
    for exp in as_list(retest.get("expect")):
        if isinstance(exp, dict) and _pool_meets(exp, [e for e in exchanges if e.status is not None])[0]:
            out.append(Result("BP217", fid, "The retest expectation is met by the original capture as well, "
                                            "so it does not describe a change.", where=str(exp.get("capture", ""))))
            return out
    old = {_behaviour(e): e for e in exchanges if e.status is not None}
    for e in rex:
        if e.status is not None and _behaviour(e) in old:
            out.append(Result("BP217", fid, "%s %s: status %s, the same headers and the same body before and in the retest." % (
                e.method, e.path, e.status), where=e.label()))
            return out
    if not retest.get("expect"):
        before = {(e.method, e.path, e.status) for e in exchanges if e.status is not None and not is_refusal(e)}
        after = {(e.method, e.path, e.status) for e in rex if e.status is not None}
        same = sorted(before & after)
        if same:
            m, p, s = same[0]
            out.append(Result("BP212", fid, "%s %s returned %s before and returns %s in the retest." % (m, p, s, s)))
    return out


def _ekey(ex):
    """Method and path with identifier segments blanked, to say two captures hit one endpoint."""
    parts = ["{}" if _ID_SEGMENT.match(seg) else seg for seg in ex.path.split("/")]
    return ex.method, "/".join(parts).rstrip("/") or "/"


def _behaviour(ex):
    headers = tuple(sorted((k.lower(), " ".join(v.split()).lower()) for k, v in ex.resp_headers
                           if k.lower() not in _VOLATILE and k.lower() != "content-length"))
    return _ekey(ex), ex.status, headers, match.squash(ex.resp_body)


# --------------------------------------------------------------------- report
def _where(block, ex, line=0):
    if block.where.startswith("line "):
        return "line %d" % (int(block.where.split()[1]) + max(line or ex.line, 1) - 1)
    return block.where


_PROOFISH = re.compile(
    r"(?im)^\W{0,8}(?:\d+\W+)?(?:%s)\s+\S|\bHTTP/\d|^\s*[1-5]\d\d\s+[A-Z][a-z]|\brequests\.(?:get|post|put|patch|delete|head|request)\("
    r"|\bInvoke-(?:WebRequest|RestMethod)\b|\bhttp(?:ie)?\s+(?:-\S+\s+)*(?:GET|POST|PUT|PATCH|DELETE)\b|\bfetch\(\s*[\"']"
    r"|\bXMLHttpRequest\b|\bwget\s+\S|\baxios\.(?:get|post|put|patch|delete)\(|\bhttpx?\.(?:get|post|put|patch|delete)\("
    % http.MORE_METHODS)
_RESPONSE_HEADERS = {
    "server", "set-cookie", "location", "www-authenticate", "x-powered-by", "access-control-allow-origin",
    "access-control-allow-credentials", "access-control-allow-methods", "access-control-allow-headers",
    "content-security-policy", "strict-transport-security", "x-frame-options", "x-content-type-options",
    "cache-control", "content-type", "x-aspnet-version", "x-aspnetmvc-version", "via", "x-debug-token",
    "referrer-policy", "permissions-policy", "x-xss-protection", "content-disposition", "allow",
}
# Request headers that say who is asking or steer an access decision. Changing one changes the claim.
_IDENTITY = {"authorization", "proxy-authorization", "cookie", "origin"}
_REASONS = (r"OK|Created|Accepted|No Content|Moved Permanently|Found|See Other|Not Modified|Temporary Redirect|"
            r"Permanent Redirect|Bad Request|Unauthorized|Forbidden|Not Found|Method Not Allowed|Not Acceptable|"
            r"Conflict|Gone|Unprocessable(?: Entity| Content)?|Too Many Requests|Internal Server Error|"
            r"Not Implemented|Bad Gateway|Service Unavailable|Gateway Time-?out")
_STATED_STATUS = re.compile(
    r"\bHTTP/\d(?:\.\d)?\s+([1-5]\d\d)\b|\b([1-5]\d\d)\s+(?:%s)\b"
    r"|\b(?:status(?: code)?|code|returned|returns|responded with|responds with|answered|answers with|response of|replied with)"
    r"\s+(?:a\s+|an\s+|with\s+|of\s+|was\s+|is\s+|code\s+|HTTP\s+)*([1-5]\d\d)\b" % _REASONS, re.I)
_INLINE_REQUEST = re.compile(r"(?<![\w/.-])(%s)\s+(/[^\s|`'\"<>),;]*)" % http.METHODS)


# Headers that say whose request it was. The last one is a plain label a tester adds to every
# request of a test account, so that a capture names its sender even when the credential is masked.
_ACCOUNT_HEADERS = ("authorization", "cookie", "x-api-key", "x-test-account")


def _is_identity(name):
    low = name.lower()
    return low in _IDENTITY or low.startswith("x-")


def _proofs(document, finding_ids=(), unread=None, remarks=None):
    """Return [(block, exchange, finding id)] for every request or response printed as proof.

    The finding id is the last one named in the prose before the block, or
    None. It tells which finding a piece of proof is meant to support. Code
    blocks that gave no exchange are appended to unread, when it is a list.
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
        styled, origin, taken = match.house_style(block.text)
        if remarks is not None:
            remarks.extend((block, line + 1, text) for line, text in taken)
        parsed = http.parse_text(styled, loose=True)
        for ex in parsed:                            # line numbers back to the lines of the block as printed
            for name in ("line", "req_body_line", "resp_body_line"):
                at = getattr(ex, name)
                if 0 < at <= len(origin):
                    setattr(ex, name, origin[at - 1] + 1)
        if not parsed and unread is not None:
            unread.append((block, current))
        for ex in parsed:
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


def _reads_as_data(line):
    """Text printed outside a code block is compared only where it reads as data, not as a sentence."""
    line = line.strip()
    return bool(line) and (line[0] in "{[<\"'" or line[-1] in "{}[],;>" or '":' in line or "=" in line and " " not in line)


_STRUCTURED = re.compile(r'\s*(?:[{\[]\s*(?:["{\[\]}0-9tfn-]|$)|<[A-Za-z!?/])')
_STRING_FIELD = re.compile(r'"[^"\\]{1,80}"\s*:\s*"\s*(?=[{\[])')


def _unescaped(frag, squashed):
    """A printed line that shows JSON carried inside a JSON string, without its backslashes.

    Returns the capture with that one string unescaped, or None when the line
    does not show the field the string belongs to or the capture has no such
    field. Redaction marks do not count as showing it.
    """
    shown = _STRING_FIELD.search(match.MARK_BODY.sub("", frag))
    key = match.squash_w(shown.group(0)) if shown else ""
    at = squashed.find(key) if key else -1
    if at == -1:
        return None
    start = end = at + len(key)
    while end < len(squashed) and squashed[end] != '"':
        end += 2 if squashed[end] == "\\" else 1
    return squashed[:start] + squashed[start:end].replace('\\"', '"').replace("\\\\", "\\") + squashed[end:]


def _held(piece, hay):
    """Is a quoted piece in a body? A few words lifted out of a longer message count; a number cut short does not."""
    hit = match.fragment_in(piece, hay)
    return hit is True or (hit == "cut" and not re.search(r"\d", piece))


def _quoted_check(text, own, all_bodies):
    """What commentary puts in quotation marks is data: (rule, piece, what is wrong) for the first that fails, or None."""
    for piece in match.quoted_in(text):
        if own and _held(piece, own):
            continue
        if _held(piece, all_bodies()):
            return "BP306", piece, "which is in another capture and not in the one compared"
        return "BP305", piece, "which no capture holds"
    return None


def _own_text(frag):
    """True for a matched line that is long and specific enough to belong to one answer."""
    literal = match.squash_w(match.MARK_BODY.sub("", frag).replace("...", ""))
    return len(literal) >= 20 and bool(re.search(r':"[^"]{3,}"|\d{2,}|^[^{\["]', literal))


def _differences(written, captured, check_body, all_bodies, wrapped=False, complete=False, narration=None,
                 response_only=False, matched=None):
    """List what a printed exchange states that a captured one does not show.

    Each item is (rule, message, line), where line is the line of the printed
    text inside its block, or 0 when it is the request line itself.
    check_body is True, False or "data" (only lines that read as data).
    """
    diffs = []
    for response, pairs in ((False, written.req_headers), (True, written.resp_headers)):
        for name, value in pairs:
            if name.startswith(":") or (response_only and not response):
                continue
            have = [v for k, v in (captured.resp_headers if response else captured.req_headers)
                    if k.lower() == name.lower()]
            if not have and not response and name.lower() == "host" and captured.host:
                have = [captured.host]
            rule = "BP303" if response else ("BP315" if _is_identity(name) or name.lower() == "host" else "BP304")
            side = "response" if response else "request"
            if not have:
                diffs.append((rule, "%s header %s is not in the capture" % (side, name), 0))
            elif not any(match.value_matches(value, v, wrapped=wrapped, name=name) or (
                    name.lower() == "host" and http.clean_host(value) == http.clean_host(v)) for v in have):
                diffs.append((rule, "%s header %s is %r in the capture, %r in the report" % (
                    side, name, match.mask_secrets("%s: %s" % (name, have[0]))[len(name) + 2:][:70],
                    match.mask_secrets("%s: %s" % (name, value))[len(name) + 2:][:70]), 0))
    if check_body:
        for label, text, start, hay in (("request", written.req_body, written.req_body_line, captured.req_body),
                                        ("response", written.resp_body, written.resp_body_line, captured.resp_body)):
            if response_only and label == "request":
                continue
            # A sentence can be told from the data where the captured body is JSON or markup, or is
            # empty. In a body of plain text a sentence may be the answer itself, so there every line
            # is compared.
            structured = not hay.strip() or bool(_STRUCTURED.match(hay))
            if wrapped:
                # A header that wrapped on the page continues on a line that reads as body text.
                hay = hay + "\n" + "\n".join("%s: %s" % h for h in captured.req_headers + captured.resp_headers)
            squashed = match.squash_w(hay)
            frags = [(o, f) for o, f in match.body_fragments(text) if check_body is True or _reads_as_data(f)]
            for n, (offset, frag) in enumerate(frags):
                hit = match.fragment_in(frag, squashed)
                if hit is True:
                    if matched is not None and label == "response":
                        matched.append(frag)
                    continue
                if hit is False and "\\" in squashed:
                    # JSON carried inside a JSON string is often printed without its backslashes. Only where
                    # the printed line shows the field that string belongs to, and only for that string.
                    opened = _unescaped(frag, squashed)
                    if opened and match.fragment_in(frag.replace('\\"', '"').replace("\\\\", "\\"), opened) is True:
                        continue
                if structured and match.is_narration(frag):
                    # The author's own sentence inside the block is not captured text. What it quotes is.
                    bad = _quoted_check(frag, squashed, all_bodies)
                    if bad:
                        diffs.append((bad[0], "%s body line %r quotes %r, %s" % (label, frag[:80], bad[1][:60], bad[2]),
                                      start + offset if start else 0))
                    elif narration is not None:
                        narration.append(frag)
                    continue
                if hit == "cut":
                    # A long value broken over two printed lines continues on the next line.
                    joined = [frag + frags[n + 1][1]] if n + 1 < len(frags) else []
                    joined += [frags[n - 1][1] + frag] if n else []
                    if wrapped or any(match.fragment_in(j, squashed) is True for j in joined):
                        continue
                    diffs.append(("BP305", "%s body line %r stops in the middle of a longer value in the capture" % (
                        label, frag[:80]), start + offset if start else 0))
                    continue
                short = match.shortened(frag, squashed)
                if short:
                    if short == "unmarked":
                        diffs.append(("BP321", "%s body line %r" % (label, frag[:80]), start + offset if start else 0))
                    continue
                elsewhere = match.fragment_in(frag, all_bodies()) is True
                if elsewhere and complete:
                    diffs.append(("BP305", "%s body line %r is not in this exchange; it is in another capture" % (
                        label, frag[:80]), start + offset if start else 0))
                else:
                    near = None if elsewhere else match.first_difference(frag, squashed)
                    # Only the report's own words are quoted: text of the capture is never put in a message.
                    hint = "" if not near else "; after %r the report has %r, and the capture differs there" % near
                    diffs.append(("BP306" if elsewhere else "BP305", "%s body line %r%s" % (label, frag[:80], hint),
                                  start + offset if start else 0))
    return diffs


_HARD = ("BP303", "BP305", "BP315")


def check_report(ctx):
    out = []
    stats = {"requests": 0, "matched": 0, "request_only": 0, "placeholder": 0, "responses_only": 0,
             "skipped": 0, "unread_blocks": 0, "loose_blocks": 0, "stated_in_text": 0}
    doc = ctx.document
    register = {str(f.get("id")): f for f in (ctx.findings or []) if f.get("id")}
    unread = []
    remarks = []
    proofs = _proofs(doc, list(register), unread, remarks)
    cache, narrated, settled = {}, [], []
    stats.update(response_only=0, narration=0)
    wrapped = doc.format == "pdf"
    position = {id(b): n for n, b in enumerate(doc.blocks)}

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
            cache["v"] = match.squash_w("\n".join(e.req_body + "\n" + e.resp_body for e in ctx.index.exchanges))
        return cache["v"]

    def pool_for(method, target, host="", loose=False):
        kinds = {}
        for e in ctx.index.exchanges:
            if e.method != method or (host and e.host and e.host != host):
                continue
            kind = match.target_match(target, e.target, wrapped=loose)
            if kind:
                kinds[id(e)] = kind
        return [e for e in ctx.index.exchanges if id(e) in kinds], kinds

    for block, written, fid in proofs:
        where = "%s, %s" % (ctx.report_name, _where(block, written))
        check_body = True if block.kind == "code" else "data"
        if written.method:
            stats["requests"] += 1
            subject = "%s %s" % (written.method, written.target)
            pool, kinds = pool_for(written.method, written.target, written.host, wrapped and not written.version)
            if not pool:
                # Captures written as a response alone (curl -D and -o) can still back the printed answer.
                lone = [e for e in ctx.index.exchanges if not e.method and e.status is not None]
                if written.status is not None and lone:
                    words = [w for w in re.split(r"[^a-z0-9]+", written.path.lower())
                             if len(w) >= 3 and w not in ("api", "rest", "http", "https", "www")]
                    named = lambda e: -sum(w in e.source.lower() for w in words)   # the file name often says which request it was
                    fit, agree = [], []
                    for e in lone:
                        if e.status != written.status:
                            continue
                        same = []
                        found = _differences(written, e, check_body, all_bodies, wrapped, response_only=True, matched=same)
                        fit.append((found, e))
                        # Something has to tie the file to this request: its name, or a line of the
                        # printed answer that is long enough to be its own. A status, a common header
                        # or the author's commentary would agree with any response.
                        tied = named(e) < 0 or any(_own_text(f) for f in same)
                        if tied and all(d[0] == "BP321" for d in found):
                            agree.append((found, e))
                    fit.sort(key=lambda pair: (sum(1 for d in pair[0] if d[0] in _HARD), len(pair[0]), named(pair[1])))
                    agree.sort(key=lambda pair: (len(pair[0]), named(pair[1])))
                    if agree:
                        stats["response_only"] += 1
                        left, best = agree[0]
                        settled.append((id(block), written.line, best))
                        _differences(written, best, check_body, all_bodies, wrapped, narration=narrated, response_only=True)
                        out.append(Result("BP319", subject, "The printed response agrees with %s%s. No capture records the request." % (
                            best.label(), "" if len(agree) == 1 else " and %d other response(s)" % (len(agree) - 1)),
                            where=where))
                        for rule, message, line in left:
                            out.append(Result(rule, subject, "%s (compared with %s)" % (message, best.label()),
                                              where="%s, %s" % (ctx.report_name, _where(block, written, line))))
                        continue
                near = sorted({"%s %s" % (e.method, e.target) for e in ctx.index.exchanges
                               if e.path == written.path and e.method})[:2]
                hint = " Closest in the evidence: %s." % "; ".join(near) if near else ""
                if lone:
                    hint += " %d capture(s) hold a response with no request; none agrees with what is printed here." % len(lone)
                    if written.status is not None and fit:
                        diffs, nearest = min(fit, key=lambda pair: (named(pair[1]), len(pair[0])))
                        if not diffs:
                            hint = (" A response with this status is in %s, but the report prints only the status and "
                                    "nothing ties that file to this request." % nearest.label())
                        elif named(nearest) < 0 or len(diffs) <= 2:
                            hint += " The nearest is %s: %s." % (nearest.label(), diffs[0][1])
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
            answers = sorted({e.status for e in pool if e.status is not None})
            before = pool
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
            complete = written.status is not None
            scored = sorted(((_differences(written, e, check_body, all_bodies, wrapped, complete), e) for e in pool),
                            key=lambda pair: (sum(1 for d in pair[0] if d[0] in _HARD), len(pair[0])))
            diffs, best = scored[0]
            settled.append((id(block), written.line, best))
            _differences(written, best, check_body, all_bodies, wrapped, complete, narration=narrated)
            shown = [v for k, v in written.req_headers if k.lower() in _ACCOUNT_HEADERS
                     and not match.MARK_BODY.search(v)]
            who = lambda e: tuple(sorted((k.lower(), v) for k, v in e.req_headers
                                         if k.lower() in _ACCOUNT_HEADERS))
            others = {who(e) for e in before if e.status is not None and e.status != written.status}
            if written.status is not None and not shown and others - {who(e) for e in pool}:
                out.append(Result("BP316", subject, "The evidence holds this request answered %s. The report prints %d "
                                  "and does not show which account sent it." % (
                                      " and ".join(map(str, answers)), written.status), where=where))
            if not any(d[0] in _HARD for d in diffs):
                if kinds.get(id(best)) == "placeholder":
                    stats["placeholder"] += 1
                elif written.status is None and not written.resp_body.strip() and not written.resp_headers:
                    stats["request_only"] += 1
                    nxt = doc.blocks[position[id(block)] + 1:position[id(block)] + 2]
                    said = _STATED_STATUS.search(nxt[0].text[:400]) if nxt and not nxt[0].kind.startswith("code") else None
                    if said:
                        code = int(next(g for g in said.groups() if g))
                        if answers and code not in answers:
                            stats["stated_in_text"] += 1
                            out.append(Result("BP313", subject, "The text after the request says %d. The evidence shows %s." % (
                                code, ", ".join(map(str, answers))), where="%s, %s" % (ctx.report_name, nxt[0].where)))
                else:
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
                            key=lambda pair: (sum(1 for d in pair[0] if d[0] in _HARD), len(pair[0])))
            diffs, best = scored[0]
            settled.append((id(block), written.line, best))
            _differences(written, best, check_body, all_bodies, wrapped, narration=narrated)
            for rule, message, line in diffs:
                out.append(Result(rule, subject, "%s (closest capture %s)" % (message, best.label()),
                                  where="%s, %s" % (ctx.report_name, _where(block, written, line))))

    for block, line, text in remarks:
        # A remark taken off a line of proof is commentary too. It is counted, and what it quotes is
        # looked up in the capture its exchange was compared with.
        at = [capture for b, start, capture in settled if b == id(block) and start <= line]
        own = match.squash_w(at[-1].req_body + "\n" + at[-1].resp_body) if at else ""
        bad = _quoted_check(text, own, all_bodies)
        if bad:
            out.append(Result(bad[0], "remark in a proof block", "The remark %r quotes %r, %s." % (text[:80], bad[1][:60], bad[2]),
                              where="%s, %s" % (ctx.report_name, block.where)))
        else:
            narrated.append(text)
    if narrated:
        stats["narration"] = len(narrated)
        out.append(Result("BP320", "%d line(s)" % len(narrated), "For example %r." % narrated[0][:70], where=ctx.report_name))

    # Blocks that gave no exchange: say so when they read like proof, compare loose headers and data.
    for block, _fid in unread:
        where = "%s, %s" % (ctx.report_name, block.where)
        lines = [l.strip() for l in block.text.splitlines() if l.strip()]
        if not lines:
            continue
        if _PROOFISH.search(block.text):
            stats["unread_blocks"] += 1
            out.append(Result("BP314", lines[0][:70], "Nothing in this block was compared with the evidence.", where=where))
            continue
        heads = [http.HEADER_LINE.match(l) for l in lines]
        if all(heads) and any(h.group(1).lower() in _RESPONSE_HEADERS for h in heads):
            stats["loose_blocks"] += 1
            for h in heads:
                name, value = h.group(1), h.group(2).strip()
                have = [v for e in ctx.index.exchanges for k, v in e.resp_headers + e.req_headers if k.lower() == name.lower()]
                if not any(match.value_matches(value, v, name=name) for v in have):
                    out.append(Result("BP317", "%s: %s" % (name, value[:50]), "No capture holds this header with this value%s." % (
                        "" if not have else "; the evidence has %r" % have[0][:60]), where=where))
        elif lines[0][0] in "{[" and block.kind == "code":
            frags = [f for _o, f in match.body_fragments(block.text)]
            hits = [(f, match.fragment_in(f, all_bodies())) for f in frags]
            # On a PDF page a long value breaks where the line ends, so a cut value is not held against it.
            missing = [f for f, hit in hits if hit is False or (hit == "cut" and not wrapped)]
            if frags:
                stats["loose_blocks"] += 1
            if missing:
                out.append(Result("BP317", lines[0][:60], "%d of %d line(s) of this block are in no capture, for example %r." % (
                    len(missing), len(frags), missing[0][:60]), where=where))

    # A request and a status named together in running text or a table row.
    seen_inline = set()
    for block in doc.blocks:
        if block.kind.startswith("code"):
            continue
        base = int(block.where.split()[1]) if block.where.startswith("line ") else None
        for n, line in enumerate(block.text.splitlines()):
            if "/" not in line:
                continue
            stated = {int(g) for m in _STATED_STATUS.finditer(line) for g in m.groups() if g}
            if not stated:
                continue
            for m in _INLINE_REQUEST.finditer(line):
                method, target = m.group(1), m.group(2).rstrip(".")
                if (method, target, tuple(sorted(stated))) in seen_inline or len(target) < 2:
                    continue
                seen_inline.add((method, target, tuple(sorted(stated))))
                pool, _kinds = pool_for(method, target)
                answers = sorted({e.status for e in pool if e.status is not None})
                if stated & set(answers):
                    continue
                stats["stated_in_text"] += 1
                where = "%s, %s" % (ctx.report_name, "line %d" % (base + n) if base is not None else block.where)
                if re.match(r"\s+HTTP/\d", line[m.end():]) and re.search(r"HTTP/\d(?:\.\d)?\s+[1-5]\d\d\b", line):
                    # Written as a request line and a status line: that is proof, wherever it is printed.
                    if not pool:
                        out.append(Result("BP301", "%s %s" % (method, target), "No capture holds this request.", where=where))
                    else:
                        out.append(Result("BP302", "%s %s" % (method, target), "The report prints %s. The evidence shows %s." % (
                            ", ".join(map(str, sorted(stated))), ", ".join(map(str, answers)) or "no response"), where=where))
                    continue
                out.append(Result("BP313", "%s %s" % (method, target), (
                    "The text says %s. No capture holds this request." % ", ".join(map(str, sorted(stated))) if not pool else
                    "The text says %s. The evidence shows %s." % (", ".join(map(str, sorted(stated))),
                                                                  ", ".join(map(str, answers)) or "no response")), where=where))

    compared = stats["requests"] + stats["responses_only"] + stats["loose_blocks"]
    if not compared:
        out.append(Result("BP310", ctx.report_name, "No request, response or curl command could be read from the report."))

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
            if fid and status_of(f) == "draft" and re.search(r"(?<![\w-])%s(?![\w-])" % re.escape(fid), text):
                out.append(Result("BP318", fid, "Named in the report; held as a draft, so its evidence was not checked.",
                                  where=ctx.report_name))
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
    stats = {"endpoints": len(surface), "closed": 0, "tested": 0, "untested": 0}
    soft = []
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
            elif hit and disposition == "pass" and all(e.status == 401 for ref in as_list(row.get("evidence")) for e in ctx.index.effective(
                    ctx.index.resolve(ref) or "") if e.method == key[0] and rx.match(e.path) and e.status is not None):
                if not str(row.get("reason", "")).strip():
                    soft.append(Result("BP408", name, "Every captured answer is a 401."))
        elif disposition == "waived":
            if not _says_something(row.get("reason")) or not _names_someone(row.get("authority")):
                out.append(Result("BP403", name, "A waiver needs a reason in words and the name of the person who allowed it."))
        elif disposition == "not_applicable" and not _says_something(row.get("reason")):
            out.append(Result("BP403", name, "Not applicable needs a reason in words."))
        if len(out) == problems:
            stats["closed"] += 1
            stats["tested" if disposition in ("pass", "finding") else "untested"] += 1
    for key in rows:
        if key not in surface:
            out.append(Result("BP407", "%s %s" % (key[0], key[1].replace("{}", "{id}")),
                              "The row is not part of the surface map."))
    in_scope = (lambda h: match.host_in_scope(h, ctx.scope_hosts)) if ctx.scope_hosts else None
    templates = [(m, _template_rx(p)) for m, p in surface]
    extra = [(k, label) for k, label in sorted(observed_endpoints(ctx.index, in_scope).items())
             if not any(m == k[0] and rx.match(k[1].replace("{}", "0")) for m, rx in templates)]
    if surface and len(extra) > len(surface):
        out.append(Result("BP410", "surface map", "The map lists %d endpoint(s); the evidence reaches %d more, for example %s %s." % (
            len(surface), len(extra), extra[0][0][0], extra[0][0][1].replace("{}", "{id}"))))
    stats["not_on_map"] = len(extra)
    for (method, path), label in extra[:25]:
        out.append(Result("BP406", "%s %s" % (method, path.replace("{}", "{id}")),
                          "Tested, according to the evidence, but absent from the surface map.", where=label))
    if stats["endpoints"] >= 4 and stats["untested"] * 2 > stats["endpoints"]:
        soft.append(Result("BP409", "coverage", "%d of %d endpoint(s) are closed as waived or not applicable; %d with a capture." % (
            stats["untested"], stats["endpoints"], stats["tested"])))
    ctx.stats["coverage"] = stats
    return out + soft


_EMPTY_WORDS = {"", "n/a", "na", "none", "nil", "-", "--", ".", "x", "xx", "tbd", "todo", "r", "ok", "skip", "skipped", "no"}
_NOBODY = _EMPTY_WORDS | {"me", "myself", "i", "self", "tester", "the tester", "agent", "ai", "assistant", "client",
                          "the client", "team", "someone", "user", "admin", "manager", "unknown"}


def _says_something(value):
    text = " ".join(str(value or "").split())
    return text.lower() not in _EMPTY_WORDS and len(text) >= 12 and len(text.split()) >= 2


def _names_someone(value):
    text = " ".join(str(value or "").split())
    return text.lower() not in _NOBODY and len(text) >= 3


# -------------------------------------------------------------------- scoring
def check_scoring(ctx):
    out = []
    for f in ctx.findings:
        fid = str(f.get("id") or "?")
        vector = str(f.get("cvss") or f.get("cvss_vector") or "").strip()
        if not vector or status_of(f) in ("withdrawn", "draft"):
            continue     # a draft states nothing yet; it is checked when it is confirmed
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
            if asset and status_of(f) not in ("withdrawn", "draft") and not match.host_in_scope(asset, ctx.scope_hosts):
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
