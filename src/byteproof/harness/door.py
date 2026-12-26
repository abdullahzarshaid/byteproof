"""The one door to the target.

Every request of a test goes through here. The door:

* refuses any target that is not on this machine,
* refuses any endpoint that is not on the agreed surface,
* signs in for each caller and keeps the tokens to itself,
* writes each exchange to a capture file, hashes it, and records the run,
* says what shape the answer had, so nobody else gets to describe it.

A tester, human or agent, never holds a token and never writes a capture.
"""
from __future__ import annotations

import hashlib
import hmac
import http.client
import json
import os
import re
import secrets
from pathlib import Path
from urllib.parse import urlsplit

# A session token is put into an Authorization header, so it must be plain header
# text. This refuses anything else (a newline, a space, a control character) before
# it can reach the header and turn into a request-splitting or injection problem.
_TOKEN = re.compile(r"[A-Za-z0-9._~+/=-]+")

LOOPBACK = {"127.0.0.1", "localhost", "::1"}


class KeyMissing(Exception):
    """The record holds sealed runs and the key they were sealed with is gone."""


class OutOfScope(Exception):
    """The request is outside what this test may touch."""


class Unreachable(Exception):
    """The target did not answer, so there is nothing to record."""


def leaves(value):
    """Every scalar inside a JSON value."""
    if isinstance(value, dict):
        for v in value.values():
            yield from leaves(v)
    elif isinstance(value, list):
        for v in value:
            yield from leaves(v)
    else:
        yield value


def shape_of(status, content_type, body):
    """What kind of answer this is, from its bytes alone."""
    if status in (401, 403, 404):
        return "denied"
    if not 200 <= status < 300:
        return "error"
    if "json" not in (content_type or "").lower():
        return "other"
    try:
        value = json.loads(body.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return "other"
    return "data" if any(v not in (None, "", False) for v in leaves(value)) else "empty"


def relation(surface, actor, obj):
    """How an object stands to a caller: own, peer or foreign."""
    if actor == surface["anonymous"]:
        return "foreign"
    same = surface["actors"][actor]["tenant"] == obj["tenant"]
    if surface["families"][obj["family"]]["owner"] == "tenant":
        return "own" if same else "foreign"
    if obj["owner"] == actor:
        return "own"
    return "peer" if same else "foreign"


def read_capture(path):
    """(status, body text) of a capture file written by the door."""
    text = Path(path).read_text(encoding="utf-8")
    _request, head, body = (text.split("\n\n", 2) + ["", ""])[:3]
    return int(head.split(" ", 2)[1]), body


class Door:
    def __init__(self, store, base, evidence_dir, surface, policy_rows=()):
        u = urlsplit(base)
        if u.scheme != "http" or u.hostname not in LOOPBACK:
            raise OutOfScope(f"this build only tests a lab on this machine, not {u.hostname}")
        self.store, self.surface = store, surface
        self.host, self.port = u.hostname, u.port or 80
        self.evidence = Path(evidence_dir)
        self.evidence.mkdir(parents=True, exist_ok=True)
        self.endpoints = {e["name"]: e for e in surface["endpoints"]}
        self.anonymous = surface["anonymous"]
        self.policy = {(r["endpoint"], r["actor"], r["scope"]): r["policy"] for r in policy_rows}
        self.objects = {}
        self._tokens = {}
        self._sid = {}                 # a non-secret id for each caller's current session, stamped on every run
        self.sent = 0
        self._key = self._load_key()

    # -- the seal ---------------------------------------------------------
    def _load_key(self):
        """The key this record's runs are sealed with. It is kept outside the job folder, readable by this user only.

        A program running as the same user can still read it. For real separation, run the agent as
        another user or in a container, so that it cannot reach the key or the record at all.
        """
        record_id = self.store.meta("record_id")
        if record_id is None:
            record_id = secrets.token_hex(16)
            self.store.set_meta("record_id", record_id)
        if not re.fullmatch(r"[0-9a-f]{32}", record_id or ""):
            raise OutOfScope("the record id is not a 32-character hex string, so this record is refused")
        folder = Path(os.environ.get("BYTEPROOF_KEYS") or Path.home() / ".byteproof" / "keys")
        folder.mkdir(parents=True, exist_ok=True)
        f = self._key_file = folder / (record_id + ".key")
        if f.resolve().parent != folder.resolve():      # the key never lands outside the keys folder
            raise OutOfScope("the key path for this record would fall outside the keys folder")
        if not f.is_file():
            if self.store.runs():
                raise KeyMissing("the key this record was sealed with is not on this machine, so its requests cannot be checked")
            fd = os.open(str(f), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                os.write(fd, secrets.token_hex(32).encode("ascii"))
            finally:
                os.close(fd)
        return f.read_text(encoding="ascii").strip().encode("ascii")

    def forget_key(self):
        """Remove this record's key. For a throwaway record only: its runs can never be checked again."""
        try:
            self._key_file.unlink()
        except OSError:
            pass

    def _seal(self, case_id, purpose, actor, method, path, status, shape, capture, sha256, session_id):
        text = "|".join(str(x) for x in (case_id, purpose, actor, method, path, status, shape, capture, sha256, session_id))
        return hmac.new(self._key, text.encode("utf-8"), hashlib.sha256).hexdigest()

    def unsound(self, case_id=None):
        """Runs that cannot be trusted: not sealed by this door, or with a capture that is missing or changed."""
        bad = []
        for r in self.store.runs(case_id):
            want = self._seal(r["case_id"], r["purpose"], r["actor"], r["method"], r["path"], r["status_code"],
                              r["shape"], r["capture"], r["sha256"], r["session_id"])
            f = self.evidence / r["capture"]
            if not hmac.compare_digest(want, r["seal"] or ""):
                bad.append((r["capture"], "this request was not recorded by the door"))
            elif not f.is_file() or hashlib.sha256(f.read_bytes()).hexdigest() != r["sha256"]:
                bad.append((r["capture"], "the capture is missing or was changed after it was recorded"))
        return bad

    # -- sessions ---------------------------------------------------------
    def _exchange(self, method, path, headers, body=None):
        conn = http.client.HTTPConnection(self.host, self.port, timeout=15)
        try:
            conn.request(method, path, body=body, headers=headers)
            r = conn.getresponse()
            return r.status, r.reason, r.getheaders(), r.read()
        except OSError as exc:                            # an operating-system message, not the target's bytes
            raise Unreachable("the lab at %s:%d did not answer; start it with 'referee lab serve' (%s)"
                              % (self.host, self.port, exc.strerror or type(exc).__name__)) from None
        except http.client.HTTPException as exc:          # the reply was malformed; do not echo its bytes to the agent
            raise Unreachable("the lab at %s:%d gave a malformed reply (%s)"
                              % (self.host, self.port, type(exc).__name__)) from None
        except ValueError as exc:                         # an unsafe character in the path or a header; name the kind only
            raise Unreachable("the lab at %s:%d could not be called (%s)"
                              % (self.host, self.port, type(exc).__name__)) from None
        finally:
            conn.close()

    def sign_in(self, actor):
        """Start a fresh session for this caller. The token stays inside the door."""
        if actor == self.anonymous:
            return
        if actor not in self.surface["actors"]:
            raise OutOfScope(f"unknown caller: {actor}")
        login = self.surface["login"]
        status, _reason, _h, raw = self._exchange(
            "POST", login["path"], {"Content-Type": "application/json"},
            json.dumps({login["field"]: actor}).encode())
        if status != 200:
            raise OutOfScope("sign-in did not succeed (status %d)" % status)
        try:
            token = json.loads(raw).get(login["token"])
        except (ValueError, AttributeError):
            raise OutOfScope("the sign-in reply was not readable") from None
        if not isinstance(token, str) or not _TOKEN.fullmatch(token):
            raise OutOfScope("the sign-in reply did not contain a plain token")
        self._tokens[actor] = token
        self._sid[actor] = secrets.token_hex(8)   # a fresh session: a renewal gets a new id, so it cannot stand in for the old one

    # -- the door ---------------------------------------------------------
    def send(self, actor, endpoint, obj_id=None, purpose="attempt", case_id=None):
        """Send one request, capture it, record it. Returns what came back."""
        e = self.endpoints.get(endpoint)
        if e is None:
            raise OutOfScope(f"not on the surface: {endpoint}")
        if e["method"] != "GET":
            raise OutOfScope("this build sends read requests only")
        if actor != self.anonymous and actor not in self.surface["actors"]:
            raise OutOfScope(f"unknown caller: {actor}")
        path = e["template"]
        if "{id}" in path:
            if not obj_id or not str(obj_id).isalnum():
                raise OutOfScope("an object endpoint needs a plain object id")
            path = path.replace("{id}", str(obj_id))
        if case_id is not None or purpose == "discover":
            self._check_bound(actor, endpoint, obj_id, purpose, case_id, path)
        headers = {"Accept": "application/json", "X-Test-Account": actor}   # a plain label: a capture names its sender
        if actor != self.anonymous:
            if actor not in self._tokens:
                self.sign_in(actor)
            headers["Authorization"] = "Bearer " + self._tokens[actor]
        status, reason, rheaders, body = self._exchange("GET", path, headers)
        self.sent += 1
        ctype = dict((k.lower(), v) for k, v in rheaders).get("content-type", "")
        shape = shape_of(status, ctype, body)

        lines = [f"GET {path} HTTP/1.1", f"Host: {self.host}:{self.port}", "Accept: application/json"]
        lines.append("X-Test-Account: %s" % actor)
        if actor != self.anonymous:
            lines.append("Authorization: Bearer [REDACTED]")
        lines += ["", f"HTTP/1.1 {status} {reason}"]
        lines += [f"{k}: {v}" for k, v in rheaders if k.lower() in ("content-type", "content-length", "date")]
        text = "\n".join(lines) + "\n\n" + body.decode("utf-8", "replace")
        n = len(list(self.evidence.glob("*.txt"))) + 1
        name = f"{n:05d}-{purpose}-{endpoint}.txt"
        raw = text.encode("utf-8")
        (self.evidence / name).write_bytes(raw)
        digest = hashlib.sha256(raw).hexdigest()
        sid = self._sid.get(actor, "")     # which session this request was made on; "" for anonymous
        run_id = self.store.add_run(case_id, purpose, actor, "GET", path, status, shape, name, digest,
                                    self._seal(case_id, purpose, actor, "GET", path, status, shape, name, digest, sid), sid)
        return {"run": run_id, "status": status, "shape": shape, "capture": name,
                "body": body.decode("utf-8", "replace")}

    def _check_bound(self, actor, endpoint, obj_id, purpose, case_id, path):
        """A request that counts for a case must be the request that case asks for."""
        if purpose == "discover":
            if case_id is not None:
                raise OutOfScope("a discovery request does not belong to a case")
            return
        case = self.store.case(case_id)
        if case is None:
            raise OutOfScope(f"no such case: {case_id}")
        obj = self.objects.get(obj_id) if obj_id else None
        if obj_id and obj is None:
            raise OutOfScope("this object was not found by discovery, so its class is not known")
        if purpose == "attempt":
            if actor != case["actor"] or endpoint != case["endpoint"]:
                raise OutOfScope("the attempt must be sent by the case's caller to the case's endpoint")
            scope = relation(self.surface, actor, obj) if obj else "none"
            if scope != case["scope"]:
                raise OutOfScope(f"this object is '{scope}' to the caller; the case asks about '{case['scope']}'")
        elif purpose == "control":
            if endpoint != case["endpoint"]:
                raise OutOfScope("the control must use the case's endpoint")
            attempts = self.store.runs(case_id, "attempt")
            if not attempts or attempts[-1]["path"] != path:
                raise OutOfScope("the control must repeat the path of the last attempt")
            if actor == self.anonymous:
                raise OutOfScope("the control must be a signed-in caller the policy allows")
            scope = relation(self.surface, actor, obj) if obj else "none"
            if self.policy.get((endpoint, actor, scope)) != "allow":
                raise OutOfScope("the policy does not allow this caller, so it cannot be the control")
            if obj is None and case["actor"] != self.anonymous and (
                    self.surface["actors"][actor]["tenant"] != self.surface["actors"][case["actor"]]["tenant"]):
                raise OutOfScope("for a list, the control must be in the same tenant as the case's caller")
        elif purpose == "session":
            if actor != case["actor"] or endpoint != self.surface["session_check"]:
                raise OutOfScope("the session check is the case's caller asking the session-check endpoint")
        else:
            raise OutOfScope(f"unknown purpose: {purpose}")

    def session_alive(self, actor, case_id=None):
        """Ask the session-check endpoint as this caller. True if the session still answers."""
        r = self.send(actor, self.surface["session_check"], purpose="session", case_id=case_id)
        return r["shape"] == "data"
