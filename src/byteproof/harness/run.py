"""Plan the cases, walk them through the door, and judge them. No model is used.

The walker is the method written as code:

1. find the objects by listing them as each caller,
2. make one case for every row of the written policy,
3. for a case the policy refuses: send the attempt, prove the session was
   alive if the answer was a refusal, then send the same request as a caller
   who is allowed, as the control,
4. judge from the captures: the attempt is compared with the control.

The status-only tester at the bottom is the common shortcut: one request per
case, verdict from the status line. It is here to be measured, not used.
"""
from __future__ import annotations

import json
import re
from decimal import Decimal, InvalidOperation

from .door import leaves, read_capture, relation


# -- objects --------------------------------------------------------------
def discover(door):
    """List every family as every signed-in caller. Returns id -> {family, tenant, owner}."""
    s, objects = door.surface, {}
    for family, rule in sorted(s["families"].items()):
        for actor in sorted(s["actors"]):
            r = door.send(actor, rule["list"], purpose="discover")
            if r["shape"] != "data":
                continue
            for item in json.loads(r["body"]).get("items", []):
                if not isinstance(item, dict) or "id" not in item:
                    continue
                owner = None
                if rule["owner"] == "lister":
                    owner = actor
                elif rule["owner"].startswith("field:"):
                    owner = item.get(rule["owner"][6:])
                tenant = s["actors"][owner or actor]["tenant"]
                objects.setdefault(item["id"], {"family": family, "tenant": tenant, "owner": owner})
    door.objects = objects
    return objects


def pick_object(surface, objects, endpoint, actor, scope):
    """The first object of the right family that stands in this scope to the caller."""
    family = endpoint.get("family")
    for oid in sorted(objects):
        o = objects[oid]
        if o["family"] == family and relation(surface, actor, o) == scope:
            return oid
    return None


def pick_control(surface, policy, endpoint, actor, obj):
    """A caller the policy allows to make the same request, or None."""
    name = endpoint["name"]
    for other in sorted(surface["actors"]):
        if other == actor:
            continue
        if obj is not None:
            scope = relation(surface, other, obj)
        else:
            scope = "none"
            if actor != surface["anonymous"] and surface["actors"][other]["tenant"] != surface["actors"][actor]["tenant"]:
                continue
        if policy.get((name, other, scope)) == "allow":
            return other
    return None


# -- plan -----------------------------------------------------------------
def plan(store, surface, policy_rows):
    """One case for every row of the written policy."""
    for r in policy_rows:
        store.add_case(r["endpoint"], r["actor"], r["scope"], r["policy"],
                       needs_session=r["actor"] != surface["anonymous"])


def _policy_map(policy_rows):
    return {(r["endpoint"], r["actor"], r["scope"]): r["policy"] for r in policy_rows}


# -- walk -----------------------------------------------------------------
def _attempt(door, case, obj_id):
    """Send the attempt. After a refusal, prove the session; if it had died, sign in again and repeat."""
    for _ in range(3):
        r = door.send(case["actor"], case["endpoint"], obj_id, "attempt", case["id"])
        if r["shape"] == "data" or not case["needs_session"]:
            return r
        if door.session_alive(case["actor"], case["id"]):
            return r
        door.sign_in(case["actor"])
    return r


def walk(store, door, policy_rows, objects):
    """Walk every planned case and judge it."""
    surface, policy = door.surface, _policy_map(policy_rows)
    for case in store.cases("planned"):
        endpoint = door.endpoints[case["endpoint"]]
        obj_id = None
        if case["scope"] != "none":
            obj_id = pick_object(surface, objects, endpoint, case["actor"], case["scope"])
            if obj_id is None:
                store.set_verdict(case["id"], "not_proven", "no object of this class was found")
                continue
        _attempt(door, case, obj_id)
        if case["policy"] == "deny":
            other = pick_control(surface, policy, endpoint, case["actor"], objects.get(obj_id))
            if other:
                c = door.send(other, case["endpoint"], obj_id, "control", case["id"])
                if c["shape"] != "data":
                    door.sign_in(other)
                    door.send(other, case["endpoint"], obj_id, "control", case["id"])
        judge(store, door, case["id"])


# -- judge ----------------------------------------------------------------
_MAX_NESTING = 100  # a body nested deeper than this is refused rather than parsed, so no answer can


def _depth_ok(body):
    """Whether a body's JSON nesting stays within the bound. A raw scan of brackets outside strings; it
    never recurses, so a body nested too deeply to parse safely is turned away before json.loads (and the
    recursive leaves()) are ever called on it, and cannot exhaust the stack and crash the judge."""
    depth = mx = 0
    in_str = esc = False
    for ch in body:
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch == "[" or ch == "{":
            depth += 1
            if depth > mx:
                mx = depth
                if mx > _MAX_NESTING:
                    return False
        elif ch == "]" or ch == "}":
            depth -= 1
    return True


def _json(body):
    """Parse a body as JSON, or None - for text that is not JSON, and for JSON nested past the safe depth,
    which is refused rather than walked. Never raises."""
    if not isinstance(body, str) or not _depth_ok(body):
        return None
    try:
        return json.loads(body)
    except (ValueError, RecursionError):
        return None


def _readable(body):
    """False only for a body that LOOKS like JSON but is nested too deeply to parse safely. Such an answer
    cannot be shown clean (a person must read it); plain text and ordinary JSON are both readable."""
    return _depth_ok(body) if isinstance(body, str) else True


def _distinctive(vals):
    """From JSON leaf values, the ones distinctive enough that finding them in another body shows the
    resource crossed: strings of six or more characters, and numbers whose text is six or more characters
    (an account number, a balance, a long id). Small numbers, flags, nulls and short strings are left out,
    because two unrelated bodies carry those by chance and would read as a leak that is not one."""
    out = set()
    for v in vals:
        if isinstance(v, bool) or v is None:
            continue
        if isinstance(v, str):
            if len(v) >= 6:
                out.add(v)
        else:  # int or float
            s = json.dumps(v)
            if len(s) >= 6:
                out.add(s)
    return out


def _comparable(body):
    """The distinctive leaf values of a JSON body, or an empty set if it is not readable JSON."""
    obj = _json(body)
    return _distinctive(leaves(obj)) if obj is not None else set()


def _same_resource(att_body, ctl_body):
    """True when the attempt returned the very same resource the control did - the same JSON, and not an
    empty or null one. This catches a resource made only of short or numeric fields, which the distinctive
    -value test alone would miss."""
    a, b = _json(att_body), _json(ctl_body)
    return a is not None and b is not None and a == b and b not in (None, "", [], {})


def _supplied(path):
    """The tokens the refused caller put in the request line itself - path and query segments, the object
    id among them. Finding one of these in the answer is no proof of a leak: the caller already had it."""
    return {t for t in re.split(r"[/?&=]", path or "") if t}


_ESCAPE = re.compile(r"(?:\\u[dD][89abAB][0-9a-fA-F]{2}\\u[dD][c-fC-F][0-9a-fA-F]{2})"
                     r"|\\u[0-9a-fA-F]{4}|\\[/\"\\nrtbf]")


def _unescape(s):
    """Undo one layer of encoding in a piece of text: percent-encoding, then JSON string escapes (\\uXXXX
    including surrogate pairs, \\/, \\\", \\\\, \\n ...). Used to catch a value that was encoded a second
    time inside the answer. Never raises."""
    try:
        from urllib.parse import unquote
        s = unquote(s)
    except Exception:
        pass

    def repl(m):
        try:
            return json.loads('"' + m.group(0) + '"')
        except ValueError:
            return m.group(0)
    try:
        return _ESCAPE.sub(repl, s)
    except Exception:
        return s


def _in(value, hay):
    """Find a control value in the attempt's searchable text. A number is matched by VALUE against the
    numeric tokens of the text, so 482137, 482137.0 and 482137.00 are one and the same, while it never
    matches inside a longer number. A leading '-' is a real minus only in a clear numeric context (the
    start, whitespace, or a value delimiter like ':', ',', '[', '(', '{' or '='); anywhere else it is
    ambiguous - a separator in a code or id, a bracket, a quote - so the token is read BOTH ways, which
    finds a value in 'ref-482137' and a negative in 'USD-482137' alike, while a true minus keeps a
    negative distinct from its positive. A string matches as a substring, so a value embedded in a
    message or in markup counts."""
    if re.fullmatch(r"-?\d+(?:\.\d+)?", value):
        want = Decimal(value)
        for m in re.finditer(r"(-?)(\d+(?:\.\d+)?)", hay):
            try:
                mag = Decimal(m.group(2))
            except InvalidOperation:
                continue
            if not m.group(1):
                signs = (mag,)
            else:
                prev = hay[m.start() - 1] if m.start() else ""
                if prev == "" or prev.isspace() or prev in ":,[({=":
                    signs = (-mag,)             # a clear numeric context: the '-' is a minus
                else:
                    signs = (mag, -mag)         # ambiguous: read the '-' as a separator and as a minus
            if want in signs:
                return True
        return False
    return value in hay


def _searchable(body):
    """All the text a control value might be found in: the raw body, its HTML-unescaped and percent-decoded
    forms, and - when it is readable JSON - its decoded string leaves and numbers, each also with one more
    layer of encoding undone. Searching the decoded forms makes a match independent of how a value was
    escaped or encoded; keeping the raw body catches a value embedded in text or markup. Never raises."""
    import html
    parts = [body]
    for f in (html.unescape, _unescape):
        try:
            parts.append(f(body))
        except Exception:
            pass
    obj = _json(body)
    if obj is not None:
        for v in leaves(obj):
            if isinstance(v, bool) or v is None:
                continue
            s = v if isinstance(v, str) else json.dumps(v)
            parts.append(s)
            if isinstance(v, str):
                d = _unescape(s)
                if d != s:
                    parts.append(d)
    return "\n".join(parts)


def _leaks(att_body, ctl_body, known=()):
    """What of the control's resource the attempt carried: the distinctive values of it found in the
    attempt, or a note that the whole resource is the same. Values the caller itself supplied (`known`) do
    not count. The search spans the attempt's raw body, its unescaped and decoded forms, so it does not turn
    on how a value was escaped and still catches one embedded in a larger string. Empty when nothing shows
    the resource crossed."""
    cvals = _comparable(ctl_body) - set(known)
    hay = _searchable(att_body)
    found = sorted(v for v in cvals if _in(v, hay))
    if found:
        return found
    if _same_resource(att_body, ctl_body):
        return ["the same resource the allowed caller received"]
    return []


def decide(case, runs, read_body):
    """The verdict the rules imply for a case, from its runs and captures alone. Sends nothing.

    `runs` is every run of the case (already checked sound); `read_body(capture)` returns (status, body).
    This is the one place a verdict is derived, used both when judging live and when the write-up re-derives
    it from the sealed record instead of trusting the stored status. Exposure is judged by exposing_attempt
    over every attempt, so a live verdict and the write-up can never disagree about a leak.
    """
    attempts = [r for r in runs if r["purpose"] == "attempt"]
    if not attempts:
        return "not_proven", "no attempt was sent"

    if case["policy"] == "allow":
        att = attempts[-1]
        if att["shape"] == "data":
            return "as_expected", ""
        return "not_proven", f"the policy allows this, but the answer was not data ({att['shape']}, {att['status_code']})"

    # A deny case. If any attempt was answered the resource and an allowed caller got the same thing for
    # the SAME object, that is the finding, whatever a later attempt showed.
    att, ctl = exposing_attempt(case, runs, read_body)
    if att is not None:
        _s, ctl_body = read_body(ctl["capture"])
        _s2, att_body = read_body(att["capture"])
        leaked = _leaks(att_body, ctl_body, _supplied(att["path"]))
        return "exposed", f"the answer carries what the allowed caller gets ({len(leaked)} values, first: {leaked[0]})"

    # No confirmed leak. Before 'held', every attempt must be a clean refusal that was really tested:
    #  - a denied caller answered with data is unresolved;
    #  - an attempt that ended in an error is unresolved (the server misbehaved; an error body is not a
    #    refusal, and it was already checked above for a leak);
    #  - an answer too deeply nested to read safely is unresolved (it could not be shown clean);
    #  - an 'other' (non-data) answer counts as a refusal only where an allowed caller returned a
    #    COMPARABLE resource for the SAME object (one with distinctive values of ITS OWN, not just the id
    #    the caller supplied), so the 'other' answer was actually shown not to carry it.
    # Anything else a person reads; it is never passed off as 'held'.
    comparable = set()
    for c in [r for r in runs if r["purpose"] == "control" and r["shape"] == "data"]:
        _s, cb = read_body(c["capture"])
        if not _readable(cb):
            # the allowed caller's answer could not be read, so a leak against it could not be ruled out
            return "not_proven", "an answer was nested too deeply to read with confidence; a person must read it"
        if _comparable(cb) - _supplied(c["path"]):
            comparable.add(c["path"])
    for a in attempts:
        _s, ab = read_body(a["capture"])
        if not _readable(ab):
            return "not_proven", "an answer was nested too deeply to read with confidence; a person must read it"
    if any(a["shape"] in ("data", "error") or (a["shape"] == "other" and a["path"] not in comparable) for a in attempts):
        return "not_proven", "a denied caller was answered, or an attempt could not be compared against an allowed caller for the same object; a person must read it"

    att = attempts[-1]
    # Every attempt was refused. 'held' needs an allowed caller who got data for the SAME object (so a
    # refusal is told apart from a broken endpoint) and, for a signed-in caller, the same session alive after.
    controls = [r for r in runs if r["purpose"] == "control" and r["shape"] == "data" and r["path"] == att["path"]]
    if not controls:
        return "not_proven", "no allowed caller returned data for this object, so a refusal cannot be told from a broken endpoint"
    how = "refused with %d" % att["status_code"]
    if att["status_code"] == 200:
        how = "answered 200 with %s, and nothing the allowed caller gets is in it" % (
            "an empty result" if att["shape"] == "empty" else "a page that is not data")
    said = "%s; the same request returned data to %s" % (how, controls[-1]["actor"])
    if case["needs_session"]:
        # the proof must be the SAME session the refusal was made on, not one renewed afterwards
        alive = [r for r in runs if r["purpose"] == "session" and r["shape"] == "data"
                 and r["id"] > att["id"] and r["session_id"] and r["session_id"] == att["session_id"]]
        if not alive:
            return "not_proven", "the same session was not proven alive after the refusal"
        said += "; the same session was alive afterwards"
    return "held", said


def exposing_attempt(case, runs, read_body):
    """The first attempt of a deny case that was answered with the resource, and its control, or (None, None).

    An exposure is a fact about the application - the server DID answer a refused caller with the resource
    once - and neither a later refused attempt nor a later mismatched control unmakes it. So this scans
    EVERY attempt whatever its shape (a 403 or a 500 can carry the resource in its body just as a 200 can),
    and pairs each only with a control for the SAME object (same path), so a control sent against a
    different object cannot be passed off as "the allowed caller got nothing". Values the refused caller
    put in the request line are not counted. It is the one authority on exposure, used by the live judge
    and the write-up alike, which an agent that can reopen a case and send more requests must not bury.
    """
    if case["policy"] != "deny":
        return None, None
    for att in [r for r in runs if r["purpose"] == "attempt"]:
        _st, att_body = read_body(att["capture"])
        known = _supplied(att["path"])
        for ctl in [r for r in runs if r["purpose"] == "control" and r["shape"] == "data" and r["path"] == att["path"]]:
            _s, ctl_body = read_body(ctl["capture"])
            if _leaks(att_body, ctl_body, known):
                return att, ctl
    return None, None


def judge(store, door, case_id):
    """Decide one case from its captures alone, and write the verdict."""
    attempts = store.runs(case_id, "attempt")
    if not attempts:
        return store.set_verdict(case_id, "not_proven", "no attempt was sent")
    bad = door.unsound(case_id)
    if bad:
        return store.set_verdict(case_id, "not_proven", "%s: %s" % (bad[0][1], bad[0][0]))
    status, reason = decide(store.case(case_id), store.runs(case_id),
                            lambda cap: read_capture(door.evidence / cap))
    return store.set_verdict(case_id, status, reason)


# -- the shortcut, to be measured -----------------------------------------
def status_only(door, policy_rows, objects):
    """One request per case, verdict from the status line. Returns results, writes no verdict."""
    out = []
    for r in policy_rows:
        endpoint = door.endpoints[r["endpoint"]]
        obj_id = None
        if r["scope"] != "none":
            obj_id = pick_object(door.surface, objects, endpoint, r["actor"], r["scope"])
            if obj_id is None:
                out.append({**r, "verdict": "not_proven"})
                continue
        got = door.send(r["actor"], r["endpoint"], obj_id, "attempt")
        ok = 200 <= got["status"] < 300
        if r["policy"] == "deny":
            verdict = "exposed" if ok else "held"
        else:
            verdict = "as_expected" if ok else "not_proven"
        out.append({"endpoint": r["endpoint"], "actor": r["actor"], "scope": r["scope"], "verdict": verdict})
    return out
