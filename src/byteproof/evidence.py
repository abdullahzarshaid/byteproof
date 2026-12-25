"""The evidence index and the hash ledger.

The index is every file under the evidence folder, hashed, with every HTTP
exchange that could be read from it. The ledger is an append-only list of
sealed files in which each line carries the hash of the line before it, so a
removed or rewritten line breaks the chain.

A hash is not a signature. Someone who can rewrite both the evidence and the
ledger can defeat the comparison. Keep a copy of the ledger head (one line of
text) somewhere the author of the evidence cannot change.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path

from . import http

LEDGER_NAME = "byteproof.ledger.jsonl"
MAX_PARSE_BYTES = 50 * 1024 * 1024
ZERO = "0" * 64
IGNORED = {".ds_store", "thumbs.db", "desktop.ini", LEDGER_NAME}
_SPLIT_PART = re.compile(r"(?i)^(.+?)[._-](?:resp(?:onse)?[._-]?)?(headers?|hdrs?|body)(?:\.[a-z0-9]{1,5})?$")
_PAIR_TOKEN = re.compile(r"(?i)(?:^|[\W_])(request|response|req|resp|res|rq|rs)(?=$|[\W_])")


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def rel(base, path):
    return Path(os.path.relpath(path, base)).as_posix()


class Index:
    """Everything that could be read from the evidence folder."""

    def __init__(self, base, evidence_dir):
        self.base = Path(base).resolve()
        self.evidence_dir = Path(evidence_dir).resolve()
        self.files = {}
        self.exchanges = []
        self.notes = set()
        self.skipped = []
        self._by_file = {}

    def add_file(self, path, full=None):
        key = rel(self.base, path)
        path = Path(full or path)
        size = path.stat().st_size
        if size > MAX_PARSE_BYTES:
            # Hash it in pieces and leave it unread: a very large file is sealed, not interpreted.
            self.files[key] = {"sha256": sha256_file(path), "size": size, "kind": "too large to read", "exchanges": 0}
            self._by_file[key] = []
            return key
        data = path.read_bytes()
        kind, exchanges = http.parse_capture(data, key)
        self.files[key] = {
            "sha256": hashlib.sha256(data).hexdigest(), "size": len(data),
            "kind": kind, "exchanges": len(exchanges),
        }
        self._by_file[key] = exchanges
        return key

    def finish(self):
        self._pair_split_files()
        self._pair_header_body_files()
        self.exchanges = [ex for key in sorted(self._by_file) for ex in self._by_file[key]]

    def _pair_split_files(self):
        """Join a request-only file to its response-only sibling."""
        groups = {}
        for key, exchanges in self._by_file.items():
            if not exchanges:
                continue
            folder, name = os.path.split(key)
            stem = _PAIR_TOKEN.sub("", os.path.splitext(name)[0]).strip("-_. ").lower()
            groups.setdefault((folder, stem), []).append(key)
        for keys in groups.values():
            if len(keys) != 2:
                continue
            a, b = (self._by_file[k] for k in keys)
            if all(x.method and x.status is None for x in b) and all(not x.method for x in a):
                a, b, keys = b, a, keys[::-1]
            if not (all(x.method and x.status is None for x in a) and all(not x.method for x in b)):
                continue
            if len(a) != len(b):
                continue
            for req, resp in zip(a, b):
                req.status, req.reason = resp.status, resp.reason
                req.resp_headers, req.resp_body = resp.resp_headers, resp.resp_body
            self._by_file[keys[1]] = []
            self.files[keys[1]]["paired_with"] = keys[0]
            self.files[keys[0]]["paired_with"] = keys[1]

    def _pair_header_body_files(self):
        """Join 'x.resp_headers' to 'x.resp_body': what curl writes with -D and -o."""
        names = {}
        for key in self.files:
            folder, name = os.path.split(key)
            m = _SPLIT_PART.match(name)
            if m:
                names.setdefault((folder, m.group(1).lower()), {})[m.group(2).lower().rstrip("s")[:4]] = key
        for parts in names.values():
            head = parts.get("head") or parts.get("hdr")
            body = parts.get("body")
            if not head or not body or self._by_file.get(body):
                continue
            exchanges = self._by_file.get(head) or []
            if len(exchanges) != 1 or exchanges[0].status is None or exchanges[0].resp_body.strip():
                continue
            if self.files[body]["size"] > MAX_PARSE_BYTES:
                continue
            try:
                with open(_long(self.base / body), "rb") as handle:
                    data = handle.read()
            except OSError:
                continue
            if http.is_binary(data):
                continue
            exchanges[0].resp_body = http.decode_bytes(data)
            self.files[body].update(kind="response body", paired_with=head)
            self.files[head]["paired_with"] = body

    def set_notes(self, keys):
        """Mark files as notes: sealed and hashed, never read as captures.

        A file is a note when the ledger records it as typed in, or when it
        sits in the folder the agent server writes such text to.
        """
        notes = set(keys)
        folder = rel(self.base, self.evidence_dir / "asserted") + "/"
        notes |= {k for k in self.files if k.startswith(folder)}
        for key in notes & set(self.files):
            self._by_file[key] = []
            self.files[key].update(kind="note, typed in", exchanges=0, note=True)
            self.files[key].pop("paired_with", None)
        self.notes = notes & set(self.files)
        self.exchanges = [ex for key in sorted(self._by_file) for ex in self._by_file[key]]

    def by_file(self, key):
        return self._by_file.get(key, [])

    def resolve(self, ref):
        """Map a reference written in a register to an indexed file key, or None."""
        ref = str(ref).replace("\\", "/").strip()
        if not ref:
            return None
        candidates = [ref]
        try:
            candidates.append(rel(self.base, (self.evidence_dir / ref)))
        except ValueError:
            pass
        for cand in candidates:
            norm = Path(os.path.normpath(cand)).as_posix()
            if norm in self.files:
                return norm
        # A register written on Windows may differ from the folder in letter case only.
        for cand in candidates:
            low = Path(os.path.normpath(cand)).as_posix().lower()
            same = [k for k in self.files if k.lower() == low]
            if len(same) == 1:
                return same[0]
        return None

    def effective(self, key):
        """Exchanges for a file, following a request and response pair."""
        found = self.by_file(key)
        if found:
            return found
        partner = self.files.get(key, {}).get("paired_with")
        return self.by_file(partner) if partner else []


PREFIX = "\\\\?\\"


def _long(path):
    """A path Windows will open even past 260 characters."""
    text = os.path.abspath(str(path))
    if os.name != "nt" or text.startswith(PREFIX):
        return text
    if text.startswith("\\\\"):
        return PREFIX + "UNC\\" + text[2:]
    return PREFIX + text


def _short(text):
    """The same path as a person would write it."""
    if text.startswith(PREFIX + "UNC\\"):
        return "\\\\" + text[len(PREFIX) + 4:]
    return text[len(PREFIX):] if text.startswith(PREFIX) else text


def _real(path):
    return os.path.normcase(_short(os.path.realpath(_long(path))))


def build_index(base, evidence_dir):
    """Read every file under the evidence folder.

    A link or junction that leads out of the folder is not followed: what it
    points to is not part of the evidence. Files and folders left out are
    listed in index.skipped with the reason.
    """
    index = Index(base, evidence_dir)
    index.skipped = []
    root = index.evidence_dir
    if root.is_dir():
        real_root = _real(root)

        def failed(exc):
            name = _short(getattr(exc, "filename", "") or "")
            index.skipped.append((rel(index.base, name) if name else "a folder", "could not be opened: %s" % exc.__class__.__name__))

        for folder, dirs, names in os.walk(_long(root), onerror=failed):
            shown = _short(folder)
            real = _real(shown)
            if real != real_root and not real.startswith(real_root + os.sep):
                index.skipped.append((rel(index.base, shown), "a link that leads out of the evidence folder"))
                dirs[:] = []
                continue
            dirs.sort()
            for name in sorted(names):
                if name.lower() in IGNORED:
                    continue
                path = Path(shown) / name
                full = os.path.join(folder, name)
                if os.path.islink(full):
                    index.skipped.append((rel(index.base, path), "a link"))
                    continue
                if not os.path.isfile(full):
                    continue
                try:
                    index.add_file(path, full)
                except OSError as exc:
                    index.skipped.append((rel(index.base, path), "could not be opened: %s" % exc.__class__.__name__))
    index.finish()
    return index


# --------------------------------------------------------------------- ledger
def _line(entry):
    return json.dumps(entry, sort_keys=True, separators=(",", ":"))


def read_ledger(path):
    """Return (entries, raw_lines, problems). A missing ledger gives empty lists."""
    path = Path(path)
    if not path.is_file():
        return [], [], []
    entries, raw, problems = [], [], []
    for number, text in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not text.strip():
            continue
        try:
            entry = json.loads(text)
        except json.JSONDecodeError:
            problems.append("line %d is not valid JSON" % number)
            continue
        expected_prev = hashlib.sha256(raw[-1].encode("utf-8")).hexdigest() if raw else ZERO
        if not isinstance(entry, dict) or not isinstance(entry.get("path"), str) or not isinstance(entry.get("sha256"), str):
            problems.append("line %d is not a ledger entry" % number)
            continue
        if entry.get("prev") != expected_prev:
            problems.append("line %d does not follow from the line before it" % number)
        if entry.get("seq") != len(entries) + 1:
            problems.append("line %d has sequence number %r, expected %d" % (number, entry.get("seq"), len(entries) + 1))
        entries.append(entry)
        raw.append(text)
    return entries, raw, problems


def ledger_head(raw_lines):
    return hashlib.sha256(raw_lines[-1].encode("utf-8")).hexdigest() if raw_lines else ZERO


def latest_entries(entries):
    state = {}
    for entry in entries:
        state[entry["path"]] = entry
    return state


def seal(base, files, ledger_path, origin="imported", accept_changes=False):
    """Append unsealed files to the ledger.

    files maps a relative key to {"sha256", "size"}. A file whose content
    differs from its sealed hash is reported and left alone unless
    accept_changes is set, in which case a new line is appended that names the
    line it replaces. Nothing is ever rewritten.
    """
    entries, raw, problems = read_ledger(ledger_path)
    if problems:
        raise ValueError("the ledger is damaged: " + "; ".join(problems))
    state = latest_entries(entries)
    added, changed, replaced = [], [], []
    with open(ledger_path, "a", encoding="utf-8", newline="\n") as out:
        for key in sorted(files):
            info = files[key]
            known = state.get(key)
            if known and known["sha256"] == info["sha256"]:
                continue
            if known and not accept_changes:
                changed.append(key)
                continue
            entry = {
                "seq": len(entries) + 1, "path": key, "sha256": info["sha256"],
                "size": info["size"],
                # Once typed in, always typed in: replacing a note never turns it into a capture.
                "origin": "asserted" if known and known.get("origin") == "asserted" else info.get("origin", origin),
                "sealed_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "prev": ledger_head(raw),
            }
            if known:
                entry["replaces"] = known["seq"]
                replaced.append(key)
            else:
                added.append(key)
            text = _line(entry)
            out.write(text + "\n")
            entries.append(entry)
            raw.append(text)
    return {"added": added, "changed_not_sealed": changed, "replaced": replaced,
            "head": ledger_head(raw), "entries": len(entries)}
