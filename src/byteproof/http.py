"""Read HTTP captures into request and response records.

Supported sources: raw HTTP text (one or many exchanges in a file), curl
verbose output, curl commands followed by a response, HAR files and Burp
Suite XML exports. Nothing here contacts a network.
"""
from __future__ import annotations

import base64
import json
import re
import shlex
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from urllib.parse import urlsplit

METHODS = "GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE|CONNECT"
REQ_LINE = re.compile(r"^(%s)[ \t]+(\S+)[ \t]+(HTTP/\d(?:\.\d)?)$" % METHODS)
REQ_LINE_LOOSE = re.compile(
    r"^(%s)[ \t]+(/\S*|https?://\S+)(?:[ \t]+(HTTP/\d(?:\.\d)?))?$" % METHODS)
# A report writer is less exact than a proxy: other verbs, lower case, a label or a line
# number in front, an address printed with its spaces decoded.
MORE_METHODS = METHODS + "|PROPFIND|PROPPATCH|MKCOL|COPY|MOVE|LOCK|UNLOCK|REPORT|SEARCH|PURGE|LINK|UNLINK|QUERY"
REQ_LINE_REPORT = re.compile(
    r"^(%s)[ \t]+((?:/|https?://)\S*(?:[ \t]+\S+)*?)(?:[ \t]+(HTTP/\d(?:\.\d)?))?$" % MORE_METHODS, re.I)
_LABEL = re.compile(r"^(?:\d{1,4}[ \t]*[:.|)]?[ \t]+|(?:request|response|req|resp|sent|received|answer)[ \t]*[:>-]+[ \t]*)", re.I)
BARE_STATUS = re.compile(r"^([1-5]\d\d)[ \t]+([A-Z][A-Za-z-]+(?: [A-Za-z-]+){0,4})$")
_PSEUDO = re.compile(r"^:(method|path|authority|scheme|status):[ \t]*(.*)$", re.I)
_OPEN_TAG = re.compile(r"<(/?)(html|body|pre|code|textarea|script)\b", re.I)
STATUS_LINE = re.compile(r"^(HTTP/\d(?:\.\d)?)[ \t]+(\d{3})(?:[ \t]+(.*))?$")
HEADER_LINE = re.compile(r"^(:?[A-Za-z][A-Za-z0-9!#$%&'*+.^_`|~-]*):[ \t]?(.*)$")   # '02:20:35Z' is a time
CURL_LINE = re.compile(r"^(?:[$>#]\s+|PS [^>]*>\s*)?curl(?:\.exe)?\s+(.+)$")
_CURL_NOISE = re.compile(
    r"^(?:\* |[{}] \[\d+ bytes data\]|\s*% Total|\s*Dload|\s*\d+\s+\d+\s+\d+.*--:--:--)")

MAX_TEXT = 25 * 1024 * 1024


@dataclass
class Exchange:
    """One request, its response, or both."""
    source: str = ""
    index: int = 0
    method: str = ""
    target: str = ""
    version: str = ""
    req_headers: list = field(default_factory=list)
    req_body: str = ""
    status: int | None = None
    reason: str = ""
    resp_version: str = ""
    resp_headers: list = field(default_factory=list)
    resp_body: str = ""
    host: str = ""
    started: str = ""
    from_curl: bool = False
    line: int = 0
    req_body_line: int = 0
    resp_body_line: int = 0

    @property
    def path(self):
        return self.target.split("?", 1)[0].split("#", 1)[0]

    @property
    def complete(self):
        return bool(self.method) and self.status is not None

    def header(self, name, response=True):
        want = name.lower()
        for key, value in (self.resp_headers if response else self.req_headers):
            if key.lower() == want:
                return value
        return None

    def when(self):
        """Return the response time as an aware datetime, or None."""
        raw = self.header("date")
        if raw:
            try:
                dt = parsedate_to_datetime(raw)
                return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
            except (TypeError, ValueError, IndexError):
                pass
        if self.started:
            try:
                dt = datetime.fromisoformat(self.started.replace("Z", "+00:00"))
                return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
            except ValueError:
                pass
        return None

    def label(self):
        ref = "%s #%d" % (self.source, self.index + 1) if self.source else "#%d" % (self.index + 1)
        return ref

    def as_text(self, redact=False):
        """Return the exchange as it was captured, ready to be quoted in a report."""
        def clean(name, value):
            low = name.lower()
            if not redact:
                return value
            if low in ("authorization", "proxy-authorization"):
                return value.split(" ", 1)[0] + " [REDACTED]" if " " in value else "[REDACTED]"
            if low == "cookie":
                return "; ".join(p.split("=", 1)[0] + "=[REDACTED]" if "=" in p else p for p in value.split("; "))
            if low == "set-cookie":
                first, _, rest = value.partition(";")
                first = first.split("=", 1)[0] + "=[REDACTED]" if "=" in first else first
                return first + (";" + rest if rest else "")
            if low == "x-api-key":
                return "[REDACTED]"
            return value
        def hide(body):
            if not redact:
                return body
            from .match import mask_secrets
            return mask_secrets(body)
        lines = []
        if self.method:
            lines.append(" ".join(x for x in (self.method, hide(self.target), self.version or "HTTP/1.1") if x))
            lines += ["%s: %s" % (k, clean(k, v)) for k, v in self.req_headers]
            lines.append("")
            if self.req_body:
                lines += [hide(self.req_body), ""]
        if self.status is not None:
            lines.append(" ".join(x for x in (self.resp_version or "HTTP/1.1", str(self.status), self.reason) if x))
            lines += ["%s: %s" % (k, clean(k, v)) for k, v in self.resp_headers]
            lines.append("")
            if self.resp_body:
                lines.append(hide(self.resp_body))
        return "\n".join(lines).rstrip("\n") + "\n"

    def summary(self):
        return {
            "capture": self.source, "exchange": self.index + 1, "method": self.method,
            "target": self.target, "host": self.host, "status": self.status,
            "response_bytes": len(self.resp_body),
        }


def decode_bytes(data):
    """Decode capture bytes, honouring a byte order mark (PowerShell writes UTF-16).

    Text that is not valid UTF-8 is read as Windows-1252, which is what an
    older proxy or a Western European server page usually is.
    """
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16", errors="replace")
    if data[:3] == b"\xef\xbb\xbf":
        data = data[3:]
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("cp1252", errors="replace")


def is_binary(data):
    head = data[:4096]
    if head[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return False
    return b"\x00" in head


def split_target(target):
    """Return (host, path_and_query) for a request target or a full URL."""
    if re.match(r"^https?://", target, re.I):
        parts = urlsplit(target)
        tail = parts.path or "/"
        if parts.query:
            tail += "?" + parts.query
        return parts.netloc.lower(), tail
    return "", target.split("#", 1)[0]


def clean_host(value):
    """Lower-case a host and drop a default or explicit port."""
    value = (value or "").strip().lower()
    if value.startswith("["):
        return value.split("]", 1)[0].strip("[")
    return value.rsplit(":", 1)[0] if re.search(r":\d+$", value) else value


def _join_continuations(lines):
    out, buf = [], None
    for line in lines:
        if buf is not None:
            buf += " " + line.strip()
            if buf.endswith("\\") or buf.endswith(" ^") or buf.endswith(" `"):
                buf = buf[:-1].rstrip()
                continue
            out.append(buf)
            buf = None
            continue
        if CURL_LINE.match(line.strip()) and re.search(r"(\\|\s\^|\s`)$", line.rstrip()):
            buf = line.rstrip()[:-1].rstrip()
            continue
        out.append(line)
    if buf is not None:
        out.append(buf)
    return out


def _decurl(lines):
    """Turn curl verbose output into plain request and response text."""
    if not any(l.startswith("> ") and REQ_LINE.match(l[2:].strip()) for l in lines):
        return lines
    out = []
    for line in lines:
        bare = line.rstrip()
        if line.startswith("> ") or line.startswith("< "):
            out.append(line[2:])
        elif bare in (">", "<"):
            out.append("")
        elif _CURL_NOISE.match(line):
            continue
        else:
            out.append(line)
    return out


def _from_curl(argline):
    """Build a request from a curl command line. Returns None if it has no URL."""
    try:
        tokens = shlex.split(argline, posix=True)
    except ValueError:
        tokens = argline.split()
    ex = Exchange(from_curl=True)
    method, url, data, head = "", "", [], False
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        nxt = tokens[i + 1] if i + 1 < len(tokens) else ""
        if tok in ("-X", "--request"):
            method, i = nxt.upper(), i + 1
        elif tok.startswith("-X") and len(tok) > 2:
            method = tok[2:].upper()
        elif tok in ("-H", "--header"):
            if ":" in nxt:
                name, value = nxt.split(":", 1)
                ex.req_headers.append((name.strip(), value.strip()))
            i += 1
        elif tok in ("-d", "--data", "--data-raw", "--data-binary", "--data-urlencode", "--json"):
            data.append(nxt)
            i += 1
        elif tok in ("-I", "--head"):
            head = True
        elif tok == "--url":
            url, i = nxt, i + 1
        elif tok in ("-u", "--user", "-o", "--output", "-A", "--user-agent", "-b", "--cookie",
                     "-e", "--referer", "-x", "--proxy", "-w", "--write-out", "--connect-to",
                     "--resolve", "-m", "--max-time", "-c", "--cookie-jar", "--cacert", "-E", "--cert"):
            i += 1
        elif re.match(r"^https?://", tok, re.I) and not url:
            url = tok
        i += 1
    if not url:
        return None
    host, target = split_target(url)
    ex.host = clean_host(host)
    ex.target = target
    ex.req_body = "&".join(data)
    ex.method = method or ("HEAD" if head else ("POST" if data else "GET"))
    return ex


def _depseudo(lines):
    """Rewrite HTTP/2 pseudo-header blocks (:method, :path, :status) as ordinary lines."""
    if not any(l.lstrip()[:1] == ":" and _PSEUDO.match(l.strip()) for l in lines):
        return lines
    out, i = [], 0
    while i < len(lines):
        if not _PSEUDO.match(lines[i].strip()):
            out.append(lines[i])
            i += 1
            continue
        fields, j = {}, i
        while j < len(lines) and _PSEUDO.match(lines[j].strip()):
            m = _PSEUDO.match(lines[j].strip())
            fields[m.group(1).lower()] = m.group(2).strip()
            j += 1
        if "status" in fields:
            first, used = "HTTP/2 %s" % fields["status"], "status"
        elif "method" in fields and "path" in fields:
            first, used = "%s %s HTTP/2" % (fields["method"].upper(), fields["path"]), "method"
        else:
            out += lines[i:j]
            i = j
            continue
        out.append(first)
        for line in lines[i:j]:      # same number of lines out as in, so line numbers stay true
            name, value = _PSEUDO.match(line.strip()).groups()
            if name.lower() == used:
                continue
            out.append("Host: %s" % value.strip() if name.lower() == "authority" else line.strip())
        i = j
    return out


def _declared_end(lines, start, cur, crlf, req_rx):
    """Last line of a response body, when Content-Length agrees with the text that follows.

    The length is trusted only when the body it describes ends at the end of
    the file or right before the next request or status line. Inside that
    span, text that reads like HTTP is body text (a help page, an echo
    endpoint), not another exchange.
    """
    raw = cur.header("content-length")
    if raw is None or not raw.strip().isdigit():
        return 0
    want, cost, total = int(raw.strip()), (2 if crlf else 1), 0
    if want == 0:
        return 0
    for k in range(start, len(lines)):
        total += len(lines[k].encode("utf-8", "replace"))
        if total > want:
            return 0
        if want in (total, total + cost):
            rest = next((l.strip() for l in lines[k + 1:] if l.strip()), "")
            if not rest or req_rx.match(rest) or STATUS_LINE.match(rest) or CURL_LINE.match(rest):
                return k + 1
            return 0
        total += cost
    return 0


def _inside_markup(body):
    """True when the body so far has an HTML element still open (a page, a pre block)."""
    depth = {}
    for _n, raw in body:
        for m in _OPEN_TAG.finditer(raw):
            name = m.group(2).lower()
            depth[name] = depth.get(name, 0) + (-1 if m.group(1) else 1)
    return any(v > 0 for v in depth.values())


def parse_text(text, source="", loose=False):
    """Parse raw HTTP text.

    With loose=True (text printed in a report) a request line may omit the
    version, use other verbs or lower case, and carry a label in front.
    """
    crlf = "\r\n" in text
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    lines = _depseudo(_decurl(_join_continuations(lines)))
    req_rx = REQ_LINE_REPORT if loose else REQ_LINE
    out, cur, mode, body = [], None, None, []
    protect = 0

    def flush():
        nonlocal body
        while body and not body[0][1].strip():
            body.pop(0)
        if cur is not None and body:
            text_body = "\n".join(raw for _n, raw in body).rstrip("\n")
            if mode == "req_body":
                cur.req_body, cur.req_body_line = text_body, body[0][0]
            elif mode == "resp_body":
                cur.resp_body, cur.resp_body_line = text_body, body[0][0]
        body = []

    for number, raw in enumerate(lines, 1):
        line = raw.strip()
        if mode == "resp_body" and number <= protect:
            body.append((number, raw))
            continue
        if loose and mode not in ("req_headers", "resp_headers"):
            line = _LABEL.sub("", line, count=1) if _LABEL.match(line) and (
                req_rx.match(_LABEL.sub("", line, count=1)) or STATUS_LINE.match(_LABEL.sub("", line, count=1))) else line
            bare = BARE_STATUS.match(line)
            if bare and (cur is None or cur.status is None or mode in ("resp_body", None)) and mode != "req_body":
                line = "HTTP/1.1 %s %s" % (bare.group(1), bare.group(2))
        curl = None
        if mode not in ("req_headers", "resp_headers") and "http" in line.lower():
            curl = CURL_LINE.match(line)
        if curl:
            built = _from_curl(curl.group(1))
            if built is not None:
                flush()
                cur = built
                cur.line = number
                out.append(cur)
                mode = "after_curl"
                continue
        m = req_rx.match(line)
        if m and loose and not m.group(3) and (" " in m.group(2).strip() or not m.group(1).isupper()):
            m = None        # words after a verb, with no version: a sentence, not a request line
        if (m or STATUS_LINE.match(line)) and mode == "resp_body" and not loose and _inside_markup(body):
            body.append((number, raw))
            continue
        if m:
            flush()
            if not (cur is not None and cur.from_curl and cur.status is None and mode == "after_curl"):
                cur = Exchange(line=number)
                out.append(cur)
            cur.method, cur.version = m.group(1).upper(), m.group(3) or ""
            host, cur.target = split_target(m.group(2).strip().replace(" ", "%20"))
            if host:
                cur.host = clean_host(host)
            cur.req_headers, cur.from_curl = [], False
            mode = "req_headers"
            continue
        s = STATUS_LINE.match(line)
        if s:
            flush()
            if cur is None or (cur.status is not None and not 100 <= cur.status < 200):
                cur = Exchange(line=number)
                out.append(cur)
            cur.status, cur.reason = int(s.group(2)), (s.group(3) or "").strip()
            cur.resp_version = s.group(1)
            cur.resp_headers = []
            mode = "resp_headers"
            continue
        if mode in ("req_headers", "resp_headers"):
            if line == "":
                mode = "req_body" if mode == "req_headers" else "resp_body"
                if mode == "resp_body" and not loose:
                    protect = _declared_end(lines, number, cur, crlf, req_rx)
                continue
            h = HEADER_LINE.match(line)
            if h and not h.group(2).startswith("//"):
                target = cur.req_headers if mode == "req_headers" else cur.resp_headers
                target.append((h.group(1), h.group(2).strip()))
                continue
            mode = "req_body" if mode == "req_headers" else "resp_body"
            body.append((number, raw))
            continue
        if mode in ("req_body", "resp_body"):
            body.append((number, raw))
    flush()

    kept = []
    for ex in out:
        if not ex.method and ex.status is None:
            continue
        if not ex.host:
            ex.host = clean_host(ex.header("host", response=False) or ex.header(":authority", response=False) or "")
        ex.source, ex.index = source, len(kept)
        kept.append(ex)
    return kept


def _obj(value):
    return value if isinstance(value, dict) else {}


def _har_headers(value):
    return [(str(h.get("name", "")), str(h.get("value", ""))) for h in (value if isinstance(value, list) else [])
            if isinstance(h, dict)]


def parse_har(text, source=""):
    data = _obj(json.loads(text))
    entries = _obj(data.get("log")).get("entries")
    if not isinstance(entries, list):
        raise ValueError("the HAR file has no list of entries")
    out = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        req, resp = _obj(entry.get("request")), _obj(entry.get("response"))
        ex = Exchange(source=source, index=len(out))
        ex.method = str(req.get("method") or "").upper()
        host, ex.target = split_target(str(req.get("url") or ""))
        ex.host = clean_host(host)
        ex.version = str(req.get("httpVersion") or "")
        ex.req_headers = _har_headers(req.get("headers"))
        ex.req_body = str(_obj(req.get("postData")).get("text") or "")
        status = resp.get("status")
        if isinstance(status, int) and not isinstance(status, bool) and status > 0:
            ex.status = status
            ex.reason = str(resp.get("statusText") or "")
            ex.resp_headers = _har_headers(resp.get("headers"))
            content = _obj(resp.get("content"))
            body = content.get("text") or ""
            if content.get("encoding") == "base64" and body:
                try:
                    body = base64.b64decode(body).decode("utf-8", errors="replace")
                except (ValueError, TypeError):
                    body = ""
            ex.resp_body = str(body)
        ex.started = str(entry.get("startedDateTime") or "")
        if ex.method or ex.status is not None:
            out.append(ex)
    return out


def _burp_part(node):
    if node is None or node.text is None:
        return ""
    if (node.get("base64") or "").lower() == "true":
        try:
            return decode_bytes(base64.b64decode(node.text))
        except (ValueError, TypeError):
            return ""
    return node.text


def safe_xml(text, allow_dtd=False):
    """Parse XML with no document type and no entity declarations.

    Burp writes an internal DTD that holds element declarations only; with
    allow_dtd it is removed before parsing. Anything else that declares a
    document type or an entity is refused, so the parser has nothing to expand.
    """
    if isinstance(text, bytes):
        text = decode_bytes(text)
    if allow_dtd:
        text = re.sub(r"<!DOCTYPE[^\[>]*(\[.*?\])?\s*>", "", text, count=1, flags=re.S)
    if re.search(r"<!(?:DOCTYPE|ENTITY)", text, re.I):
        raise ValueError("XML with a document type or entity declaration is refused")
    return ET.fromstring(text.encode("utf-8"))


def parse_burp(text, source=""):
    """Parse a Burp Suite 'Save items' XML export."""
    root = safe_xml(text, allow_dtd=True)
    out = []
    for item in root.iter("item"):
        reqs = parse_text(_burp_part(item.find("request")), source)
        if not reqs:
            continue
        ex = reqs[0]
        resps = parse_text(_burp_part(item.find("response")), source)
        if resps and resps[0].status is not None:
            r = resps[0]
            ex.status, ex.reason, ex.resp_headers, ex.resp_body = r.status, r.reason, r.resp_headers, r.resp_body
        host = item.findtext("host")
        if host and not ex.host:
            ex.host = clean_host(host)
        ex.started = _burp_time(item.findtext("time") or "")
        ex.source, ex.index = source, len(out)
        out.append(ex)
    return out


def _burp_time(value):
    for fmt in ("%a %b %d %H:%M:%S %Z %Y", "%a %b %d %H:%M:%S %Y"):
        try:
            return datetime.strptime(value.strip(), fmt).replace(tzinfo=timezone.utc).isoformat()
        except ValueError:
            continue
    return ""


_PS_CALL = re.compile(r"(?im)^.*\b(?:Invoke-WebRequest|Invoke-RestMethod|iwr|irm)\b(.*)$")
_PS_RAW = re.compile(r"(?m)^RawContent\s*:\s?(HTTP/\d.*)$")


def _from_powershell(text):
    """A PowerShell web request printed with its RawContent field, rewritten as an exchange.

    Only the request line and the Host can be known from the command, so that is all
    that is written for the request. Without RawContent there is no answer to read.
    """
    call, raw = _PS_CALL.search(text), _PS_RAW.search(text)
    if not call or not raw or raw.start() < call.start():
        return ""
    args = call.group(1)
    url = re.search(r"(?i)(?:-Uri\s+)?[\"']?(https?://[^\s\"']+)", args)
    if not url:
        return ""
    method = re.search(r"(?i)-Method\s+[\"']?([A-Za-z]+)", args)
    host, target = split_target(url.group(1))
    answer = [raw.group(1)]
    for line in text[raw.end():].split("\n")[1:]:
        if re.match(r"^[A-Za-z]\w*\s*:", line):       # the next field of the printed object
            break
        answer.append(re.sub(r"^ {1,20}", "", line.rstrip("\r")))
    request = ["%s %s HTTP/1.1" % ((method.group(1) if method else "GET").upper(), target or "/")]
    if host:
        request.append("Host: " + host)
    return "\n".join(request + [""] + answer).rstrip() + "\n"


def parse_capture(data, source=""):
    """Return (kind, exchanges) for the bytes of one evidence file."""
    if len(data) > MAX_TEXT:
        return "too_large", []
    if is_binary(data):
        return "binary", []
    text = decode_bytes(data)
    head = text.lstrip()[:400]
    try:
        if head.startswith("{") and '"log"' in text[:2000]:
            return "har", parse_har(text, source)
        if head.startswith("<") and "<items" in text[:4000] and "<item>" in text:
            return "burp_xml", parse_burp(text, source)
    except (ValueError, ET.ParseError, json.JSONDecodeError, TypeError, AttributeError, KeyError):
        return "unreadable", []
    shell = _from_powershell(text)
    if shell:
        return "powershell", parse_text(shell, source)
    exchanges = parse_text(text, source)
    return ("http" if exchanges else "other"), exchanges
