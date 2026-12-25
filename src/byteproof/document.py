"""Read a report into prose and code blocks.

Markdown and plain text are read directly. Word documents are read from the
package XML: a paragraph counts as code when its style or its font is a
monospace one. PDF needs the optional PyMuPDF package and uses the same font
test. Only code blocks are treated as proof; prose is searched for finding
identifiers, scores and secrets.
"""
from __future__ import annotations

import re
import zipfile
from html.parser import HTMLParser
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path

from . import http

W = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
MONO = re.compile(
    r"(?i)courier|consolas|mono|menlo|lucida console|source code|cascadia|fira code|"
    r"andale|letter gothic|ocr ?a|terminal|fixedsys|inconsolata|hack\b")
CODE_STYLE = re.compile(r"(?i)code|evidence|mono|preformat|source|verbatim|http|console|listing|poc")
FENCE = re.compile(r"^\s{0,3}(```+|~~~+)")
MAX_ZIP_MEMBER = 60 * 1024 * 1024


@dataclass
class Block:
    kind: str      # "code" or "prose"
    text: str
    where: str     # "line 41", "paragraph 212", "page 7"


class Document:
    def __init__(self, path, blocks, fmt, notes=None):
        self.path = str(path)
        self.blocks = blocks
        self.format = fmt
        self.notes = notes or []

    @property
    def text(self):
        return "\n".join(b.text for b in self.blocks)

    @property
    def code(self):
        return [b for b in self.blocks if b.kind.startswith("code")]


_QUOTE = re.compile(r"^(?:>\s?)+(?=[A-Z]{3,}\s|HTTP/)")


def _is_proof_line(line, strict=False):
    """A request line, a status line or a curl command.

    With strict=True the request line must carry its HTTP version, which is
    what separates printed proof from an endpoint mentioned in a sentence.
    """
    line = line.strip()
    request = http.REQ_LINE if strict else http.REQ_LINE_LOOSE
    return bool(request.match(line) or http.STATUS_LINE.match(line)
                or (http.CURL_LINE.match(line) and "http" in line.lower()))


def read_markdown(text):
    blocks, buf, kind, start, fence = [], [], "prose", 1, None
    for number, line in enumerate(text.splitlines(), 1):
        m = FENCE.match(line)
        if m and (fence is None or line.strip().startswith(fence)):
            if buf:
                blocks.append(Block(kind, "\n".join(buf), "line %d" % start))
            buf, start = [], number + 1
            if fence is None:
                fence, kind = m.group(1)[:3], "code"
            else:
                fence, kind = None, "prose"
            continue
        buf.append(line)
    if buf:
        blocks.append(Block(kind, "\n".join(buf), "line %d" % start))
    return blocks


def split_plain(blocks, strict=False):
    """Find proof regions inside prose: text printed as proof without code markup.

    A region starts at a request line, a status line or a curl command and
    runs to the first blank line that is followed by ordinary prose. Markdown
    quote marks and HTML pre tags around such text are dropped.
    """
    out = []
    for block in blocks:
        if block.kind != "prose":
            out.append(block)
            continue
        base = int(block.where.split()[1]) if block.where.startswith("line ") else None
        lines = [_QUOTE.sub("", re.sub(r"</?(?:pre|code)\b[^>]*>", "", l)) if strict else l
                 for l in block.text.splitlines()]
        i, prose_start, prose = 0, 0, []

        def where(idx):
            return "line %d" % (base + idx) if base is not None else block.where

        while i < len(lines):
            if not _is_proof_line(lines[i], strict):
                if not prose:
                    prose_start = i
                prose.append(lines[i])
                i += 1
                continue
            if prose:
                out.append(Block("prose", "\n".join(prose), where(prose_start)))
                prose = []
            j, region = i, []
            while j < len(lines):
                line = lines[j]
                if line.strip() == "":
                    nxt = next((l for l in lines[j + 1:] if l.strip()), "")
                    if not nxt or _looks_like_prose(nxt):
                        break
                region.append(line)
                j += 1
            out.append(Block("code_auto" if strict else "code", "\n".join(region), where(i)))
            i = j
        if prose:
            out.append(Block("prose", "\n".join(prose), where(prose_start)))
    return out


def _looks_like_prose(line):
    line = line.strip()
    if _is_proof_line(line) or http.HEADER_LINE.match(line) and len(line.split(":")[0].split()) == 1:
        return False
    if line[:1] in "{[<\"'" or line[-1:] in "{}[],;>":
        return False
    return len(line.split()) >= 4


def _docx_styles(zf):
    styles = {}
    try:
        root = http.safe_xml(zf.read("word/styles.xml"))
    except (KeyError, ValueError, ET.ParseError):
        return styles
    for style in root.iter(W + "style"):
        sid = style.get(W + "styleId") or ""
        name = style.find(W + "name")
        fonts = style.find(".//" + W + "rFonts")
        based = style.find(W + "basedOn")
        styles[sid] = {
            "name": name.get(W + "val") if name is not None else "",
            "font": (fonts.get(W + "ascii") or fonts.get(W + "hAnsi") or "") if fonts is not None else "",
            "based": based.get(W + "val") if based is not None else "",
        }
    return styles


def _style_is_code(styles, sid, depth=0):
    info = styles.get(sid)
    if not info or depth > 6:
        return False
    if CODE_STYLE.search(info["name"] or "") or CODE_STYLE.search(sid) or MONO.search(info["font"] or ""):
        return True
    return _style_is_code(styles, info["based"], depth + 1) if info["based"] else False


def read_docx(path):
    with zipfile.ZipFile(path) as zf:
        info = zf.getinfo("word/document.xml")
        if info.file_size > MAX_ZIP_MEMBER:
            raise ValueError("the Word document body is too large to read safely")
        styles = _docx_styles(zf)
        root = http.safe_xml(zf.read("word/document.xml"))
    blocks, buf, kind, start = [], [], None, 1
    number = 0
    for para in root.iter(W + "p"):
        number += 1
        parts, mono_chars, all_chars = [], 0, 0
        ppr = para.find(W + "pPr")
        pstyle = ppr.find(W + "pStyle") if ppr is not None else None
        is_code = _style_is_code(styles, pstyle.get(W + "val")) if pstyle is not None else False
        for run in para.iter(W + "r"):
            text = ""
            for node in run:
                if node.tag == W + "t":
                    text += node.text or ""
                elif node.tag in (W + "br", W + "cr"):
                    text += "\n"
                elif node.tag == W + "tab":
                    text += "\t"
            rpr = run.find(W + "rPr")
            fonts = rpr.find(W + "rFonts") if rpr is not None else None
            rstyle = rpr.find(W + "rStyle") if rpr is not None else None
            font = (fonts.get(W + "ascii") or fonts.get(W + "hAnsi") or "") if fonts is not None else ""
            mono = bool(MONO.search(font)) or (rstyle is not None and _style_is_code(styles, rstyle.get(W + "val")))
            all_chars += len(text.strip())
            mono_chars += len(text.strip()) if mono else 0
            parts.append(text)
        text = "".join(parts)
        if not is_code and all_chars and mono_chars >= 0.6 * all_chars:
            is_code = True
        this = "code" if is_code else "prose"
        if text.strip() == "" and kind == "code" and this == "prose":
            buf.append("")
            continue
        if this != kind:
            if buf and kind:
                blocks.append(Block(kind, "\n".join(buf).rstrip("\n"), "paragraph %d" % start))
            buf, kind, start = [], this, number
        buf.append(text)
    if buf and kind:
        blocks.append(Block(kind, "\n".join(buf).rstrip("\n"), "paragraph %d" % start))
    return blocks


def read_pdf(path):
    try:
        import pymupdf
    except ImportError:
        try:
            import fitz as pymupdf
        except ImportError as exc:
            raise RuntimeError("reading a PDF needs the PyMuPDF package: pip install byteproof[pdf]") from exc
    blocks = []
    try:
        pymupdf.TOOLS.mupdf_display_errors(False)
    except AttributeError:
        pass
    doc = pymupdf.open(path)
    try:
        for page_no, page in enumerate(doc, 1):
            buf, kind = [], None
            for blk in page.get_text("dict").get("blocks", []):
                for line in blk.get("lines", []):
                    spans = line.get("spans", [])
                    text = "".join(s.get("text", "") for s in spans)
                    chars = sum(len(s.get("text", "").strip()) for s in spans)
                    mono = sum(len(s.get("text", "").strip()) for s in spans
                               if (s.get("flags", 0) & 8) or MONO.search(s.get("font", "")))
                    this = "code" if chars and mono >= 0.6 * chars else "prose"
                    if not chars and kind == "code":
                        buf.append("")       # an empty line inside printed proof does not end it
                        continue
                    if this != kind:
                        if buf and kind:
                            blocks.append(Block(kind, "\n".join(buf), "page %d" % page_no))
                        buf, kind = [], this
                    buf.append(text)
            if buf and kind:
                blocks.append(Block(kind, "\n".join(buf), "page %d" % page_no))
    finally:
        doc.close()
    return blocks


def blocks_of_text(text):
    """Blocks for report text held in memory (Markdown), with proof outside fences located too."""
    blocks = read_markdown(text)
    if any(b.kind == "code" for b in blocks):
        return split_plain(blocks, strict=True)
    blocks = split_plain(blocks)
    for b in blocks:
        if b.kind == "code":
            b.kind = "code_auto"
    return blocks


class _HtmlReader(HTMLParser):
    """Text of an HTML report: pre and code elements are code, the rest is prose."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.blocks, self.buf, self.depth, self.skip, self.start = [], [], 0, 0, 1

    def _flush(self, kind):
        text = "".join(self.buf)
        if text.strip():
            self.blocks.append(Block(kind, text.strip("\n"), "line %d" % self.start))
        self.buf, self.start = [], self.getpos()[0]

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style"):
            self.skip += 1
        elif tag in ("pre", "code", "samp", "kbd"):
            if not self.depth:
                self._flush("prose")
            self.depth += 1
        elif tag in ("br", "p", "div", "tr", "li", "h1", "h2", "h3", "h4", "table"):
            self.buf.append("\n")
        elif tag in ("td", "th"):
            self.buf.append(" | ")

    def handle_endtag(self, tag):
        if tag in ("script", "style"):
            self.skip = max(0, self.skip - 1)
        elif tag in ("pre", "code", "samp", "kbd") and self.depth:
            self.depth -= 1
            if not self.depth:
                self._flush("code")
        elif tag in ("p", "div", "tr", "li", "h1", "h2", "h3", "h4"):
            self.buf.append("\n")

    def handle_data(self, data):
        if not self.skip:
            self.buf.append(data)


def read_html(text):
    reader = _HtmlReader()
    reader.feed(text)
    reader.close()
    reader._flush("code" if reader.depth else "prose")
    return reader.blocks


TEXT_TYPES = {".md": "markdown", ".markdown": "markdown", ".txt": "text", ".text": "text", ".rst": "text", "": "text"}


def read_document(path):
    """Return a Document. Raises RuntimeError or ValueError with a plain reason."""
    path = Path(path)
    suffix = path.suffix.lower()
    notes = []
    if suffix == ".docx":
        try:
            blocks, fmt = read_docx(path), "docx"
        except (zipfile.BadZipFile, ET.ParseError, KeyError, EOFError) as exc:
            raise ValueError("%s is not a readable Word document (%s)" % (path.name, exc.__class__.__name__)) from exc
    elif suffix == ".pdf":
        blocks, fmt = read_pdf(path), "pdf"
        notes.append("PDF text is read line by line as it is laid out on the page. A wrapped line is accepted "
                     "when its visible part matches, so a difference after the wrap can go unseen.")
    elif suffix in (".html", ".htm"):
        blocks, fmt = read_html(http.decode_bytes(path.read_bytes())), "html"
    elif suffix in TEXT_TYPES:
        data = path.read_bytes()
        if http.is_binary(data):
            raise ValueError("%s is not text" % path.name)
        text = http.decode_bytes(data)
        blocks, fmt = read_markdown(text), TEXT_TYPES[suffix]
    else:
        raise ValueError("%s: this format is not read. Save the report as Markdown, plain text, HTML, "
                         "Word (.docx) or PDF" % path.name)
    if any(b.kind == "code" for b in blocks):
        before = len(blocks)
        blocks = split_plain(blocks, strict=True)
        if len(blocks) != before:
            notes.append("Requests or responses printed outside the marked code blocks were also read; "
                         "body text in them was compared only where it reads as data.")
    else:
        blocks = split_plain(blocks)
        if any(b.kind == "code" for b in blocks):
            notes.append("No marked code blocks were found; proof regions were located by their HTTP lines, "
                         "and body text in them was compared only where it reads as data.")
            for b in blocks:
                if b.kind == "code":
                    b.kind = "code_auto"
    return Document(path, blocks, fmt, notes)
