"""Comparison helpers: redaction-tolerant matching, scope, secrets, CVSS in text."""
from __future__ import annotations

import base64
import ipaddress
import json
import re

from . import cvss
from .http import clean_host, split_target

# Text a writer puts where a value was removed or cut short.
_MARK_BODY = (r"\[\s*redacted[^\]\n]{0,24}\]|<\s*redacted[^>\n]{0,24}>|\bREDACTED\b|\*{3,}|\.{3,}|\u2026"
              r"|\[\s*(?:snip|snipped|truncated|\.\.\.)\s*\]|<\s*(?:snip|snipped|truncated)\s*>"
              r"|\(\s*truncated\s*\)|X{6,}")
MARK_BODY = re.compile(_MARK_BODY, re.I)
MARK_TARGET = re.compile(_MARK_BODY + r"|<[^<>\s/?&=]{1,40}>|\{[^{}\s/?&=]{1,40}\}", re.I)


def _wild(text, marks, squash=False):
    """Compile text with redaction marks as gaps. Returns None when there is no mark."""
    if not marks.search(text):
        return None
    parts = marks.split(text)
    if squash:
        parts = [re.sub(r"\s+", "", p) for p in parts]
    return re.compile(".*?".join(re.escape(p) for p in parts), re.S)


def value_matches(written, captured, marks=MARK_BODY, wrapped=False):
    """True when a written value equals the captured one, allowing redaction marks.

    With wrapped=True the written value may be the first part of the captured
    one, which is what a line wrapped by a PDF page looks like.
    """
    a, b = " ".join(written.split()), " ".join(captured.split())
    if a == b or (wrapped and len(a) >= 20 and b.startswith(a)):
        return True
    rx = _wild(a, marks)
    return bool(rx and (rx.fullmatch(b) or (wrapped and rx.match(b))))


def target_match(written, captured, wrapped=False):
    """Compare a request target in a report with one in the evidence.

    Returns "exact", "path" (the report left the query string out), "prefix"
    (only with wrapped=True: the written target is the start of the captured
    one) or None.
    """
    _host, w = split_target(written)
    if w == captured:
        return "exact"
    rx = _wild(w, MARK_TARGET)
    if rx and rx.fullmatch(captured):
        return "exact"
    if "?" not in w:
        cpath = captured.split("?", 1)[0]
        if w == cpath or (rx and rx.fullmatch(cpath)):
            return "path"
    if wrapped and len(w) >= 30 and captured.startswith(w):
        return "prefix"
    return None


def squash(text):
    return re.sub(r"\s+", "", text)


def body_fragments(body):
    """Yield (line offset, text) for the printed body lines that can be checked."""
    for offset, line in enumerate(body.splitlines()):
        text = line.strip()
        if not text or MARK_BODY.fullmatch(text):
            continue
        core = MARK_BODY.sub("", squash(text))
        if len(re.sub(r"[\W_]+", "", core)) < 2:
            continue
        yield offset, text


def fragment_in(fragment, squashed_haystack):
    """True when a printed line occurs in a captured body, ignoring whitespace."""
    needle = squash(fragment)
    if needle in squashed_haystack or (needle.endswith(",") and needle[:-1] in squashed_haystack):
        return True
    rx = _wild(fragment, MARK_BODY, squash=True)
    return bool(rx and rx.search(squashed_haystack))


# ---------------------------------------------------------------------- scope
def host_in_scope(host, patterns):
    host = clean_host(host)
    if not host:
        return True
    for pattern in patterns:
        p = clean_host(str(pattern))
        if p.startswith("*."):
            if host.endswith(p[1:]) and host != p[2:]:
                return True
            continue
        if "/" in str(pattern):
            try:
                if ipaddress.ip_address(host) in ipaddress.ip_network(str(pattern).strip(), strict=False):
                    return True
            except ValueError:
                pass
            continue
        if host == p:
            return True
    return False


def asset_host(asset):
    asset = str(asset or "").strip()
    host, _ = split_target(asset)
    if host:
        return clean_host(host)
    return clean_host(asset.split("/", 1)[0])


# -------------------------------------------------------------------- secrets
SECRETS = {
    "jwt": re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    "aws_access_key": re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    "private_key_block": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY"),
    "github_token": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
    "slack_token": re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}"),
    "google_api_key": re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    "basic_auth_header": re.compile(r"(?i)Authorization:\s*Basic\s+([A-Za-z0-9+/=]{8,})"),
    "bearer_header": re.compile(r"(?i)Authorization:\s*Bearer\s+([A-Za-z0-9._~+/=-]{20,})"),
    "session_cookie": re.compile(
        r"(?i)\b(?:set-)?cookie:[^\r\n]*?\b(?:[\w.-]*(?:sess|sid|auth|token|jwt)[\w.-]*)=([A-Za-z0-9%._~+/-]{20,})"),
    "api_key_header": re.compile(r"(?i)\bx-api-key:\s*([A-Za-z0-9._~+/=-]{16,})"),
}


def _b64url_json(part):
    try:
        raw = base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))
        obj = json.loads(raw.decode("utf-8"))
        return obj if isinstance(obj, dict) else None
    except Exception:
        return None


def mask(value):
    return "%s...(%d chars)" % (value[:4], len(value))


def find_secrets(text):
    """Return secret-shaped strings as (type, masked value, position).

    A value is reported once, under the most specific type. The value itself
    is never kept, only its first characters and its length.
    """
    found, seen = [], set()
    for name, rx in SECRETS.items():
        for m in rx.finditer(text):
            value = m.group(1) if m.groups() else m.group(0)
            if value in seen or re.search(r"(?i)redact|example|dummy|placeholder|xxxx|<|\*\*\*", value):
                continue
            if name == "jwt":
                header = _b64url_json(value.split(".")[0])
                if not header or "alg" not in header:
                    continue
            if name == "basic_auth_header":
                try:
                    dec = base64.b64decode(value + "=" * (-len(value) % 4)).decode("utf-8")
                except Exception:
                    continue
                if ":" not in dec:
                    continue
            seen.add(value)
            found.append((name, mask(value), m.start()))
    return found


# ------------------------------------------------------------- CVSS in a text
_METRIC = (r"(?:MAV|MAC|MPR|MUI|AV|AC|PR|UI|Au|AT|VC|VI|VA|SC|SI|SA|RL|RC|CR|IR|AR|"
           r"MS|MC|MI|MA|S|C|I|A|E)")
VECTOR = re.compile(
    r"(?<![A-Za-z0-9])(?:CVSS:?\s?v?(?P<ver>\d\.\d)/)?"
    r"(?P<vec>" + _METRIC + r":[A-Za-z](?:/" + _METRIC + r":[A-Za-z]){5,})")
NUMBER = re.compile(r"(?<![\w.:/])(10(?:\.0)?|\d\.\d)(?![\w.])")
LABELLED = re.compile(
    r"(?i)\b(?:score|cvss(?:\s?v?\d(?:\.\d)?)?)\s*(?:\([^)]{0,14}\))?\s*[:=\-]?\s*\(?"
    r"(10(?:\.0)?|\d\.\d)(?![\w.])")
VERSION_VALUES = {"2.0", "3.0", "3.1", "4.0"}
VERSION_TAIL = re.compile(r"(?i)^\s*(?:score|vector|base|rating|severity|temporal|\)|:|/|-)")
WINDOW = 250


def _is_version_number(text, m):
    return m.group(1) in VERSION_VALUES and bool(VERSION_TAIL.match(text[m.end():m.end() + 14]))


def cvss_in_text(text):
    """Find each CVSS vector and compare it with a score printed near it."""
    text = re.sub(r"[ \t]*\n?[ \t]*([/:])[ \t]*\n?[ \t]*(?=[A-Za-z])", r"\1", text)
    out = []
    for m in VECTOR.finditer(text):
        vec = m.group("vec")
        kind, calc = cvss.scores(vec)
        if kind is None:
            continue
        lo, hi = max(0, m.start() - WINDOW), min(len(text), m.end() + WINDOW)
        before, after = text[lo:m.start()], text[m.end():hi]
        candidates, labelled = set(), set()
        for seg in (before, after):
            for n in NUMBER.finditer(seg):
                if not _is_version_number(seg, n):
                    candidates.add(float(n.group(1)))
            for n in LABELLED.finditer(seg):
                if not _is_version_number(seg, n):
                    labelled.add(float(n.group(1)))
        tail = re.match(r"[\s)\]:=\-,;|(]{0,6}(10(?:\.0)?|\d\.\d)(?![\w.])", after)
        if tail:
            labelled.add(float(tail.group(1)))
        expected = sorted(set(calc.values()))
        if kind == "4" or not expected:
            status = "not_scored"
        elif any(e in candidates for e in expected):
            status = "consistent"
        elif labelled:
            status = "mismatch"
        else:
            status = "unpaired"
        out.append({"vector": vec, "kind": kind, "computed": expected,
                    "printed": sorted(labelled), "status": status})
    return out


def band(kind, score):
    if kind == "2":
        return "Low" if score < 4 else ("Medium" if score < 7 else "High")
    return cvss.severity_v3(score)
