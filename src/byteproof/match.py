"""Comparison helpers: redaction-tolerant matching, scope, secrets, CVSS in text."""
from __future__ import annotations

import base64
import ipaddress
import json
import re
from urllib.parse import unquote

from . import cvss
from .http import clean_host, split_target

# Text a writer puts where a value was removed or cut short.
_MARK_BODY = (r"<!--\s*(?:snip|snipped|truncated|redacted|cut|\.\.\.)[^>\n]{0,24}-->|"
              r"\[\s*redacted[^\]\n]{0,24}\]|<\s*redacted[^>\n]{0,24}>|\bREDACTED\b|\*{3,}|\.{3,}|\u2026"
              r"|\[\s*(?:snip|snipped|truncated|\.\.\.)\s*\]|<\s*(?:snip|snipped|truncated)\s*>"
              r"|\(\s*truncated\s*\)|X{6,}")
MARK_BODY = re.compile(_MARK_BODY, re.I)
MARK_TARGET = re.compile(_MARK_BODY + r"|<[^<>\s/?&=]{1,40}>|\{[^{}\s/?&=]{1,40}\}", re.I)


# Element names that are real markup. Any other <word in angle brackets> printed in a report is
# a placeholder the author put where a value was removed, such as <test JWT> or <order-token>.
_TAGS = set("""a abbr address area article aside audio b base bdi bdo blockquote body br button canvas caption cite
code col colgroup data datalist dd del details dfn dialog div dl dt em embed fieldset figcaption figure font footer
form frame frameset h1 h2 h3 h4 h5 h6 head header hr html i iframe image img input ins isindex kbd label legend li
link main map mark marquee math menu meta meter nav noscript object ol optgroup option output p param picture pre
progress q rp rt ruby s samp script section select slot small source span strong style sub summary sup svg table
tbody td template textarea tfoot th thead time title tr track u ul var video wbr xml xss x""".split())
_BOOLEAN = set("""async autofocus autoplay checked controls default defer disabled hidden loop multiple muted nomodule
novalidate open readonly required reversed selected""".split())
_ANGLE = re.compile(r"<([A-Za-z][^<>=\n\"']{0,70})>")
_ARROW = re.compile(r"^(.*?)(?:^|\s)(?:-{1,3}>|={1,2}>|\u2192|\u21d2)\s*(?:HTTP(?:/\d(?:\.\d)?)?\s+)?([1-5]\d\d)(?=$|[\s:;,.(\[{\"'])(.*)$")
_NOTED_REQUEST = re.compile(r"^(\s*[A-Za-z]{3,10}\s+\S+\s+HTTP/\d(?:\.\d)?)\s+[(\[#].*$")
_REMARK_AFTER_DATA = re.compile(r"^(\s*[{\[\"].*?[}\]\"])\s{2,}\((.*)$")
_HEADERISH = re.compile(r"^\s*[A-Za-z][A-Za-z0-9-]{1,40}:\s+\S")
_HEADER_GAP = re.compile(r"\s{2,}(?=[A-Za-z][A-Za-z0-9-]{1,40}:\s+\S)")
_REQUESTISH = re.compile(r"^\s*([A-Z]{3,10})\s+(\S+)(?:\s+HTTP/\d(?:\.\d)?)?\s*$")
_REASON = re.compile(r"^\s*(?:OK|Created|Accepted|No Content|Moved Permanently|Found|See Other|Not Modified|Bad Request|"
                     r"Unauthorized|Forbidden|Not Found|Method Not Allowed|Conflict|Gone|Unprocessable (?:Entity|Content)|"
                     r"Too Many Requests|Internal Server Error|Bad Gateway|Service Unavailable|Gateway Timeout)\b[ \t:;,.-]*")


def _placeholders(line):
    def swap(m):
        inner = m.group(1).strip()
        name = re.split(r"[\s/]", inner, 1)[0].lower()
        words = inner.lower().split()
        if inner.endswith("/") or (name in _TAGS and (len(words) == 1 or words[1] in _BOOLEAN)):
            return m.group(0)             # markup: <b>, <br/>, <input disabled>. <address removed> is a placeholder.
        if re.search(r"</%s\s*>" % re.escape(name), line, re.I):
            return m.group(0)             # an element with its closing tag is data, not a placeholder
        return "[REDACTED]"
    return _ANGLE.sub(swap, line)


def _plain_words(line):
    """True for a line that carries no data: no quote, bracket, name and value, request or status."""
    s = line.strip()
    return bool(s) and not re.search(r'["{}\[\]<>=]|\bHTTP/\d|^\s*[A-Z]{3,10}\s+/|^[\w-]+:\s', s) and not _ARROW.match(line)


def _closes(text):
    """Index just past the bracket that closes a remark whose opening bracket was already read, or -1."""
    depth = 1
    for i, c in enumerate(text):
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return i + 1
    return -1


def house_style(text):
    """Rewrite the ways a person annotates printed proof into plain HTTP.

    Returns (text, origin, remarks): origin[n] is the line of the given text
    that line n of the result came from, both counted from 0; remarks is a
    list of (line, text) for every remark in brackets that was taken out, so
    that the caller can report it. Nothing is dropped without being returned,
    and a remark is taken out only when it reads as commentary: one that holds
    a name and a value, runs on over data or has text after its closing
    bracket stays where it is and is compared like any other line.

    'GET /a -> 404 "not found"' becomes a request line, a status line and a
    body line; '-> HTTP/2 200 OK  (empty body)' becomes a status line; a
    placeholder in angle brackets becomes a redaction mark.
    """
    out, origin, remarks = [], [], []
    lines = text.split("\n")

    def emit(line, n):
        out.append(line)
        origin.append(n)

    def remark_at(rest, n):
        """A remark on line n, read from just after its opening bracket: (following lines it uses, its text) or None."""
        end = _closes(rest)
        if end != -1:
            if rest[end:].strip():
                return None
            said, more = rest[:end - 1], 0
        else:
            parts, depth, more = [rest.strip()], 1 + rest.count("(") - rest.count(")"), 0
            while depth > 0:
                more += 1
                if more > 3 or n + more >= len(lines):
                    return None
                nxt = lines[n + more]
                if not _plain_words(nxt.replace("(", "").replace(")", "")):
                    return None
                depth += nxt.count("(") - nxt.count(")")
                parts.append(nxt.strip())
            if not parts[-1].endswith(")"):
                return None
            said = " ".join(parts)[:-1]
        return (more, said) if is_narration("(%s)" % said) else None

    def split_remark(text, n):
        """Data with a remark after it: (the data, lines to skip, a line to compare in place of the remark or None)."""
        noted = _REMARK_AFTER_DATA.match(text)
        if not noted:
            return text, 0, None
        got = remark_at(noted.group(2), n)
        if got:                                      # {"ok":true}   (the record was saved; ...
            remarks.append((n, got[1]))
            return noted.group(1), got[0], None
        # Not plain commentary: it gets a line of its own and is compared like any other.
        return noted.group(1), 0, "(" + noted.group(2)

    skip = 0
    for n, line in enumerate(lines):
        if skip:
            skip -= 1
            continue
        line, skip, kept = split_remark(line, n)
        arrow = _ARROW.match(line)
        if arrow:
            before, status, rest = arrow.group(1), arrow.group(2), _REASON.sub("", arrow.group(3), 1).strip()
            if rest.startswith("(") and _closes(rest[1:]) == len(rest) - 1 and is_narration(rest):
                remarks.append((n, rest[1:-1]))      # -> 200 OK  (empty body)
                rest = ""
            elif kept is None:                       # -> 200 {"ok":true}   (the same answer as before; ...
                rest, skip, kept = split_remark(rest, n)
            request = _REQUESTISH.match(before)
            if request:
                if out and out[-1].strip():
                    emit("", n)                      # a request written on one line starts a new exchange
                emit("%s %s HTTP/1.1" % (request.group(1), _placeholders(request.group(2))), n)
            elif before.strip():
                emit(_placeholders(before), n)
            emit("HTTP/1.1 %s" % status, n)
            parts = [p for p in _HEADER_GAP.split(rest) if p.strip()] if rest else []
            while parts and _HEADERISH.match(parts[0]):
                emit(_placeholders(parts.pop(0).strip()), n)       # headers written after the status, on its line
            if parts or kept:
                emit("", n)
            if parts:
                emit(_placeholders("   ".join(parts)), n)
            if kept:
                emit(_placeholders(kept), n)
            continue
        noted = _NOTED_REQUEST.match(line)
        if noted:                                    # POST /a HTTP/1.1   (as the member)   {"id":7}
            said = line[len(noted.group(1)):].strip()
            end = _closes(said[1:]) if said.startswith("(") else -1
            note, body = (said[1:end], said[end + 1:].strip()) if end != -1 else (said.lstrip("#[").rstrip("]").strip(), "")
            emit(_placeholders(noted.group(1)), n)
            if is_narration("(%s)" % note):
                remarks.append((n, note))
            else:
                body = said                          # a note that holds data is compared as the body it sits in
            if body:
                emit("", n)
                emit(_placeholders(body), n)
            if kept:
                emit(_placeholders(kept), n)
            continue
        emit(_placeholders(line), n)
        if kept:
            emit(_placeholders(kept), n)
    return "\n".join(out), origin, remarks


_WORD = re.compile(r"(?<![\w/\\.@=:\"'-])[A-Za-z][a-z'\u2019-]*(?![\w/\\@=\"'(])")


_QUOTED = re.compile(r'"((?:[^"\\]|\\.)+)"|(?<![A-Za-z0-9])\'((?:[^\'\\]|\\.)+)\'(?![A-Za-z0-9])|(\{[^{}]+\})')
_PAIR = re.compile(r'"[^"]{1,80}"\s*:')
_CURLY = {"\u201c": '"', "\u201d": '"', "\u201e": '"', "\u00ab": '"', "\u00bb": '"', "\u2018": "'", "\u2019": "'"}


def _straight(text):
    """Typographic quotation marks as plain ones, the way a word processor's are read."""
    return "".join(_CURLY.get(c, c) for c in text)


def is_narration(line):
    """True for a line that reads as the author's sentence and not as captured data.

    A line that starts with a quote, a bracket or a name and value is never a
    sentence, and neither is one that holds a "name": pair or a quotation mark
    that does not close. What a sentence quotes is still data: see quoted_in().
    """
    s = _straight(line).strip()
    if s.startswith("(") and s.endswith(")") and s.count("(") == s.count(")"):
        s = s[1:-1].strip()                # a remark in brackets is judged by what it says
        if s and not re.search(r'["{}\[\]<>=:]', s):
            return True
    if not s or s[0] in "{[<\"'" or re.match(r"^[\w.-]+\s*[=:]\s*\S+$", s):
        return False
    if _PAIR.search(s) or s.count('"') % 2:
        return False
    lead = re.split(r"[{\[<\"]", s, 1)[0]
    words = _WORD.findall(lead)
    letters = sum(c.isalpha() or c == " " for c in lead)
    return len(words) >= 4 and letters * 10 >= len(lead) * 7


def quoted_in(line):
    """The pieces of data a sentence quotes: text in quotation marks of any length, and anything in braces."""
    return [next(g for g in m.groups() if g) for m in _QUOTED.finditer(_straight(line))]


_FIELD_SPLIT = re.compile(r',(?=\s*"[^"\\]{1,80}"\s*:)')
_STRING = re.compile(r'"(?:[^"\\]|\\.)*"')


def _whole_fields(skipped):
    """True when text passed over between two printed fields is whole sibling fields of the same object."""
    return _gap_state(_STRING.sub("", skipped)) == 1


_KEY_NEXT = re.compile(r'\s*"[^"\\]{1,80}"\s*:')


def _pieces(text):
    """Split printed JSON at the places where fields can have been left out.

    Yields ("lit", text) and the links between them: "comma" before a field
    name, "open" after an opening bracket, "close" before a closing one.
    """
    out, cur, i, quoted = [], "", 0, False
    while i < len(text):
        ch = text[i]
        if quoted:
            cur += ch
            if ch == "\\" and i + 1 < len(text):
                cur += text[i + 1]
                i += 1
            elif ch == '"':
                quoted = False
        elif ch == '"':
            quoted = True
            cur += ch
        elif ch == "," and _KEY_NEXT.match(text, i + 1):
            if cur.strip():
                out.append(("lit", cur))
            out.append(("comma",))
            cur = ""
        elif ch in "{[":
            cur += ch
            if ch == "{" and _KEY_NEXT.match(text, i + 1):
                out.append(("lit", cur))
                out.append(("open",))
                cur = ""
        elif ch in "}]":
            if cur.strip():
                out.append(("lit", cur))
            if out and out[-1][0] == "lit":
                out.append(("close",))
            out.append(("lit", ch))
            cur = ""
        else:
            cur += ch
        i += 1
    if cur.strip():
        out.append(("lit", cur))
    return out


def shortened(frag, hay):
    """Is a printed line the capture with some fields left out?  hay is the body after squash_w.

    Returns None when it is not, "marked" when every place where fields were
    left out carries a mark, and "unmarked" when at least one does not. The
    printed fields must be in the capture in this order and inside the same
    objects, with only whole sibling fields passed over, so a changed value,
    a field of a child object or fields taken from two records are not excused.
    """
    if not _KEY_NEXT.search(frag):
        return None
    tokens, seen, last = [], "", 0                 # ("lit", text) | ("string",) | ("field",) | ("comma",) | ("open",) | ("close",)
    for mark in list(MARK_BODY.finditer(frag)) + [None]:
        before = frag[last:mark.start() if mark else len(frag)]
        seen += before
        inside = bool(mark) and len(re.findall(r'(?<!\\)"', seen)) % 2 == 1
        if tokens and tokens[-1] == ("field",):
            before = before.lstrip().lstrip(",")
        if mark and not inside:
            before = before.rstrip().rstrip(",")
        if tokens and tokens[-1] == ("string",):
            # the rest of the string the mark stood in, up to and with its closing quote, is one piece
            end = re.match(r'(?:[^"\\]|\\.)*"', before)
            if end:
                tokens.append(("lit", end.group(0)))
                before = before[end.end():]
                if before.startswith(",") and _KEY_NEXT.match(before, 1):
                    tokens.append(("comma",))
                    before = before[1:]
                elif before[:1] in ("}", "]"):
                    tokens.append(("close",))
        tokens.extend(_pieces(before))
        if mark:
            tokens.append(("string",) if inside else ("field",))
            last = mark.end()
    tokens = [("lit", squash_w(t[1])) if t[0] == "lit" else t for t in tokens]
    tokens = [t for t in tokens if t[0] != "lit" or t[1]]
    literals = [n for n, t in enumerate(tokens) if t[0] == "lit"]
    if len(literals) < 2 or not any(t[0] in ("comma", "field", "open", "close") for t in tokens):
        return None
    # Closing brackets after the last mark say nothing: the mark stands for whatever came before them.
    stop = len(tokens)
    fields = [n for n, t in enumerate(tokens) if t == ("field",)]
    if fields and all(not tokens[n][1].strip("}],") for n in literals if n > fields[-1]):
        stop = fields[-1]

    def scan(lit, begin, good):
        nxt, tries = hay.find(lit, begin), 0
        while nxt != -1 and tries < 400:
            verdict = good(nxt)
            if verdict:
                return nxt
            if verdict is None:
                return -1                          # the search left the record it began in
            nxt, tries = hay.find(lit, nxt + 1), tries + 1
        return -1

    def state(text):
        got = _gap_state(_STRING.sub("", text))
        return True if got == 1 else (None if got == -1 else False)

    def attempt(start):
        pos, link, unmarked = start + len(tokens[literals[0]][1]), None, False
        for at in range(literals[0] + 1, stop):
            token = tokens[at]
            if token[0] != "lit":
                link = "field" if "field" in (link, token[0]) else token[0]
                continue
            lit, found, skipped = token[1], -1, False
            if link is None:
                found = pos if hay.startswith(lit, pos) else -1
            elif link == "string":
                nxt = hay.find(lit, pos)
                if nxt != -1 and not re.search(r'(?<!\\)"', hay[pos:nxt]):
                    found = nxt
            elif link == "field":
                found = pos if hay.startswith(lit, pos) else scan(lit, pos, lambda n: state(hay[pos:n]))
            elif link == "comma":
                if hay[pos:pos + 1] != ",":
                    return None
                if hay.startswith(lit, pos + 1):
                    found = pos + 1
                else:
                    found, skipped = scan(lit, pos + 2, lambda n: state(hay[pos + 1:n - 1]) if hay[n - 1] == "," else
                                          (None if state(hay[pos:n]) is None else False)), True
            elif link == "open":
                if hay.startswith(lit, pos):
                    found = pos
                else:
                    found, skipped = scan(lit, pos + 1, lambda n: state(hay[pos:n - 1]) if hay[n - 1] == "," else
                                          (None if state(hay[pos:n]) is None else False)), True
            elif link == "close":
                if hay.startswith(lit, pos):
                    found = pos
                elif hay[pos:pos + 1] == ",":
                    found, skipped = scan(lit, pos + 1, lambda n: state(hay[pos + 1:n])), True
            if found == -1:
                return None
            unmarked = unmarked or skipped
            pos, link = found + len(lit), None
        if _is_word(hay[pos - 1:pos]) and _is_word(hay[pos:pos + 1]):
            return None                            # "count":1 is not "count":10
        return "unmarked" if unmarked else "marked"

    first = tokens[literals[0]][1]
    start, tries = hay.find(first), 0
    while start != -1 and tries < 3000:
        if not (_is_word(hay[start]) and start and _is_word(hay[start - 1])):
            result = attempt(start)
            if result:
                return result
        start, tries = hay.find(first, start + 1), tries + 1
    return None


def first_difference(frag, hay):
    """Where a printed line stops agreeing with captured text: (last agreed text, what the report has next).

    Both are text of the report. Nothing that only the capture holds is
    returned, so a message built from this cannot carry a value out of the
    evidence. None when not even the start of the line is in the capture.
    """
    part = next((p for p in MARK_BODY.split(squash_w(frag)) if len(p) >= 4), "")
    if len(part) < 8:
        return None
    low, high = 0, len(part)
    while low < high:                      # the longest start of the line that the capture holds
        mid = (low + high + 1) // 2
        if part[:mid] in hay:
            low = mid
        else:
            high = mid - 1
    if low < 6 or low == len(part):
        return None
    show = lambda text: text.replace(BREAK, " ")
    return show(part[max(0, low - 24):low]), show(part[low:low + 28])


def _wild(text, marks, squash=False):
    """Compile text with redaction marks as gaps. Returns None when there is no mark."""
    if not marks.search(text):
        return None
    parts = marks.split(text)
    if squash:
        parts = [squash_w(p) for p in parts]
    return re.compile("(.*?)".join(re.escape(p) for p in parts), re.S)


# Header values that mean the same in any letter case and with any spacing after a comma.
_LOOSE_HEADERS = {
    "content-type", "content-encoding", "transfer-encoding", "connection", "cache-control", "vary", "pragma",
    "accept", "accept-encoding", "accept-language", "accept-ranges", "access-control-allow-methods",
    "access-control-allow-headers", "access-control-expose-headers", "access-control-allow-credentials",
    "x-frame-options", "x-content-type-options", "strict-transport-security", "keep-alive", "upgrade",
    "content-language", "allow", "referrer-policy", "x-xss-protection", "cross-origin-opener-policy",
    "cross-origin-resource-policy", "cross-origin-embedder-policy",
}


def _header_form(name, value):
    value = " ".join(value.split())
    if name.lower() in _LOOSE_HEADERS:
        value = re.sub(r"\s*([,;=])\s*", r"\1", value).lower()
    return value


def value_matches(written, captured, marks=MARK_BODY, wrapped=False, name=""):
    """True when a written value equals the captured one, allowing redaction marks.

    With wrapped=True the written value may be the first part of the captured
    one, which is what a line wrapped by a PDF page looks like. With a header
    name, values that HTTP reads without regard to case are compared that way.
    """
    a, b = _header_form(name, written), _header_form(name, captured)
    if a == b or (wrapped and len(a) >= 20 and b.startswith(a)):
        return True
    if name.lower() in ("content-type", "accept") and ";" not in a and b.split(";")[0] == a:
        return True                        # the media type printed without its parameters
    rx = _wild(a, marks)
    return bool(rx and (rx.fullmatch(b) or (wrapped and rx.match(b))))


def norm_target(target):
    """A request target in one spelling: hex in upper case, no trailing slash, query sorted."""
    path, mark, query = target.partition("?")
    path = unquote(path)
    if len(path) > 1 and path.endswith("/"):
        path = path.rstrip("/") or "/"
    if not mark:
        return path
    return path + "?" + "&".join(sorted(unquote(q.replace("+", " ")) for q in query.split("&") if q))


def target_match(written, captured, wrapped=False):
    """Compare a request target in a report with one in the evidence.

    Returns "exact", "path" (the report left the query string out),
    "placeholder" (part of the path is a mark such as {id} or [REDACTED], so
    the address itself was not compared), "prefix" (only with wrapped=True:
    the written target is the start of the captured one) or None.
    """
    _host, w = split_target(written)
    nw, nc = norm_target(w), norm_target(captured)
    if nw == nc:
        return "exact"
    cpath = nc.split("?", 1)[0]
    if "?" not in nw and nw == cpath:
        return "path"
    rx = _wild(w, MARK_TARGET)
    if rx:
        wpath = w.split("?", 1)[0]
        in_path = bool(MARK_TARGET.search(wpath))
        fixed = [seg for seg in MARK_TARGET.sub("", wpath).split("/") if re.search(r"[A-Za-z0-9]", seg)]
        if in_path and not fixed:
            return None          # an address that is only a mark names no request
        kind = "placeholder" if in_path else "exact"
        if rx.fullmatch(captured) or rx.fullmatch(nc):
            return kind
        if "?" not in w and (rx.fullmatch(captured.split("?", 1)[0]) or rx.fullmatch(cpath)):
            return kind if in_path else "path"
    if wrapped and len(w) >= 30 and captured.startswith(w):
        return "prefix"
    return None


def squash(text):
    return re.sub(r"\s+", "", text)


BREAK = "\x00"


def squash_w(text):
    """Drop whitespace, but keep one marker where it separated two words.

    Without the marker "user is not admin" and "userisnotadmin" would read
    the same, and the end of a word could not be told from its middle.
    """
    return re.sub(r"\s+", "", re.sub(r"(?<=\w)\s+(?=\w)", BREAK, text))


def body_fragments(body):
    """Yield (line offset, text) for the printed body lines that can be checked."""
    lines = [l for l in body.splitlines() if l.strip()]
    least = 1 if len(lines) == 1 else 2
    for offset, line in enumerate(body.splitlines()):
        text = line.strip()
        if not text or MARK_BODY.fullmatch(text):
            continue
        core = MARK_BODY.sub("", squash(text))
        if len(re.sub(r"[\W_]+", "", core)) < least:
            continue
        yield offset, text


def _is_word(ch):
    return bool(ch) and (ch.isalnum() or ch == "_")


def _clean_edges(hay, start, end):
    """False when the hit begins or ends in the middle of a word or a number."""
    if _is_word(hay[start:start + 1]) and start and _is_word(hay[start - 1]):
        return False
    if _is_word(hay[end - 1:end]) and _is_word(hay[end:end + 1]):
        return False
    return True


def _gap_state(gap):
    """1: the gap stays inside the record it began in. 0: still inside a nested value. -1: it left the record."""
    depth = 0
    for ch in gap:
        if ch in "{[":
            depth += 1
        elif ch in "}]":
            depth -= 1
            if depth < 0:
                return -1
    return 1 if depth == 0 else 0


def _gapped_find(parts, hay):
    """Find the parts in order, each gap being text a redaction mark may stand for."""
    open_start, open_end = not parts[0], not parts[-1]
    parts = [p for p in parts if p]
    if not parts:
        return True
    first = parts[0]
    start, tries = hay.find(first), 0
    while start != -1 and tries < 60:
        pos, ok = start + len(first), True
        for part in parts[1:]:
            nxt, n, found = hay.find(part, pos), 0, False
            while nxt != -1 and n < 200:
                state = _gap_state(hay[pos:nxt])
                if state == 1:
                    found = True
                    break
                if state == -1:
                    break
                nxt, n = hay.find(part, nxt + 1), n + 1
            if not found:
                ok = False
                break
            pos = nxt + len(part)
        if ok:
            left = open_start or not (_is_word(hay[start]) and start and _is_word(hay[start - 1]))
            right = open_end or not (_is_word(hay[pos - 1]) and _is_word(hay[pos:pos + 1]))
            if left and right:
                return True
        start, tries = hay.find(first, start + 1), tries + 1
    return False


_SIMPLE = re.compile(r"^\w{1,15}$")


def fragment_in(fragment, hay):
    """Is a printed line in a captured body? hay is the body after squash_w.

    Returns True, False, or "cut" when the text is there but stops in the
    middle of a word or a number ("count":1 against "count":10), or is one
    word lifted out of a sentence.
    """
    needle = squash_w(fragment)
    if not needle:
        return True
    cut = False
    for cand in ((needle, needle[:-1]) if needle.endswith(",") and len(needle) > 1 else (needle,)):
        pos, tries = hay.find(cand), 0
        while pos != -1 and tries < 200:
            end = pos + len(cand)
            lifted = _SIMPLE.match(cand) and (hay[pos - 1:pos] == BREAK and pos or hay[end:end + 1] == BREAK)
            if _clean_edges(hay, pos, end) and not lifted:
                return True
            cut = True
            pos, tries = hay.find(cand, pos + 1), tries + 1
    if MARK_BODY.search(fragment) and _gapped_find([squash_w(p) for p in MARK_BODY.split(fragment)], hay):
        return True
    return "cut" if cut else False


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
    "stripe_key": re.compile(r"\b[sr]k_live_[0-9A-Za-z]{16,}\b"),
    "password_field": re.compile(
        r"(?i)[\"']?\b(?:password|passwd|pwd|pass|secret|client_secret|api[_-]?key|apikey|access[_-]?token|"
        r"auth[_-]?token|private[_-]?key)\b[\"']?\s*[:=]\s*[\"']?([^\s\"'&,;<>{}\[\]]{8,})"),
    "url_credentials": re.compile(r"\b[a-z][a-z0-9+.-]{1,15}://[^\s/:@\"']{1,64}:([^\s/@\"']{4,})@[\w.-]"),
    "aws_secret_key": re.compile(r"(?i)aws.{0,24}?secret.{0,24}?[\"'=:\s]([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+])"),
    "reset_token_link": re.compile(r"(?i)https?://\S*(?:reset|recover|activate|verify|invite)\S*[?&](?:token|code|key)=([A-Za-z0-9._~-]{16,})"),
}
_NOT_SECRET = re.compile(r"(?i)redact|example|dummy|placeholder|xxxx|<|\*\*\*|^(?:true|false|null|none|string|required|changeme)$")


def mask_secrets(text):
    """Replace every secret-shaped value in a text with [REDACTED]."""
    for name, rx in SECRETS.items():
        def repl(m, name=name):
            value = m.group(1) if m.groups() else m.group(0)
            if _NOT_SECRET.search(value) or (name == "password_field" and value.startswith("$")):
                return m.group(0)
            return m.group(0).replace(value, "[REDACTED]")
        text = rx.sub(repl, text)
    return text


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
            if value in seen or _NOT_SECRET.search(value):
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
