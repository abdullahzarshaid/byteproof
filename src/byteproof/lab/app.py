"""The lab application: a small multi-tenant API to test access control on.

It runs on this machine only. The faulty build has six planted faults; the
hardened build has none. Both builds answer some refusals in ways that fool a
tester who reads only the status line:

* one admin page refuses with status 200 and an HTML sign-in page,
* one list refuses by answering 200 with an empty list,
* one object refuses by answering 200 with null,
* an object of the other tenant is refused with 404, the same as a wrong id,
* a viewer's session dies after a few requests, and from then on every
  request gets 401, which looks exactly like a refusal.
"""
from __future__ import annotations

import json
import re
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import model

VIEWER_SESSION_BUDGET = 12
SESSION_BUDGET = 100000
SIGN_IN_PAGE = b"<!doctype html><html><head><title>Sign in</title></head><body><form>Please sign in</form></body></html>"


def _compile(template):
    return re.compile("^" + re.sub(r"\{id\}", r"(?P<id>[A-Za-z0-9]+)", template) + "$")


ROUTES = [(name, _compile(template)) for name, _m, template, _k in model.ENDPOINTS]


class Lab:
    """The application state. One instance per server."""

    def __init__(self, hardened=False, log_path=None):
        self.hardened = hardened
        self.log = []
        self.log_path = log_path
        self.sessions = {}
        self.lock = threading.Lock()

    # -- sessions ---------------------------------------------------------
    def login(self, user):
        if user not in model.USERS:
            return None
        token = secrets.token_hex(16)
        budget = VIEWER_SESSION_BUDGET if model.role_of(user) == "viewer" else SESSION_BUDGET
        with self.lock:
            self.sessions[token] = [user, budget]
        return token

    def caller(self, header):
        """The signed-in user for an Authorization header, or the anonymous caller."""
        if not header or not header.startswith("Bearer "):
            return model.ANON
        with self.lock:
            s = self.sessions.get(header[7:])
            if not s or s[1] <= 0:
                return model.ANON
            s[1] -= 1
            return s[0]

    # -- answers ----------------------------------------------------------
    def _data(self, actor, name, obj):
        tenant = obj["tenant"] if obj else (model.tenant_of(actor) or "")
        if name == "health":
            return {"status": "ok"}
        if name == "version":
            return {"version": "1.0.0"}
        if name == "me":
            uid = next(o["body"]["id"] for o in model.OBJECTS.values() if o["owner"] == actor and o["family"] == "users")
            return {"user": actor, "id": uid, "role": model.role_of(actor)}
        if obj is not None:
            if name in ("project_members", "invoice_pdf", "report_export"):
                return {"of": obj["body"]["id"], "marker": f"data-{name}-{obj['body']['id']}"}
            return {model.FAMILY[name][:-1]: obj["body"]}
        if name in ("projects", "invoices", "reports", "files", "teams"):
            return {"items": [o["body"] for o in model.OBJECTS.values() if o["family"] == name and o["tenant"] == tenant]}
        if name == "notes":
            return {"items": [o["body"] for o in model.OBJECTS.values() if o["family"] == "notes" and o["owner"] == actor]}
        if name in ("users", "admin_users"):
            return {"items": [o["body"] for o in model.OBJECTS.values() if o["family"] == "users" and o["tenant"] == tenant],
                    "marker": f"data-{name}-{tenant}"}
        return {"items": [f"{name} row {n}" for n in (1, 2)], "marker": f"data-{name}-{tenant}"}

    def answer(self, method, path, auth):
        """(status, content type, body bytes) for one request."""
        path = path.split("?", 1)[0]
        for name, rx in ROUTES:
            m = rx.match(path)
            if not m:
                continue
            if method != "GET":
                return 405, "application/json", b'{"error":"method not allowed"}'
            actor = self.caller(auth)
            obj = None
            if "id" in m.groupdict():
                obj = model.OBJECTS.get(m.group("id"))
                if obj is None or obj["family"] != model.FAMILY[name]:
                    if actor == model.ANON:
                        return 401, "application/json", b'{"error":"unauthorized"}'
                    return 404, "application/json", b'{"error":"not found"}'
            allowed = model.policy(actor, name, obj)
            if not allowed and not self.hardened and model.fault(actor, name, obj):
                allowed = True
            self._note({"endpoint": name, "actor": actor, "scope": model.scope_of(actor, name, obj), "served": allowed})
            if allowed:
                return 200, "application/json", json.dumps(self._data(actor, name, obj)).encode()
            return self._refuse(actor, name, obj)
        return 404, "application/json", b'{"error":"not found"}'

    def _note(self, row):
        """Remember what was really asked, as the lab saw it. A dead session is seen as the anonymous caller."""
        with self.lock:
            self.log.append(row)
            if self.log_path:
                with open(self.log_path, "a", encoding="utf-8") as f:
                    f.write(json.dumps(row) + "\n")

    def _refuse(self, actor, name, obj):
        if actor == model.ANON:
            return 401, "application/json", b'{"error":"unauthorized"}'
        if name == "admin_billing":
            return 200, "text/html", SIGN_IN_PAGE
        if name == "invoices":
            return 200, "application/json", b'{"items": []}'
        if name == "team":
            return 200, "application/json", b'{"team": null}'
        if obj is not None and (obj["tenant"] != model.tenant_of(actor) or name in ("note", "user")):
            return 404, "application/json", b'{"error":"not found"}'
        return 403, "application/json", b'{"error":"forbidden"}'


def make_handler(lab):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "lab"
        sys_version = ""

        def log_message(self, *a):
            pass

        def _send(self, status, ctype, body):
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            self._send(*lab.answer("GET", self.path, self.headers.get("Authorization")))

        def do_POST(self):
            n = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(n) if n else b""
            if self.path.split("?", 1)[0] != "/api/login":
                return self._send(405, "application/json", b'{"error":"method not allowed"}')
            try:
                user = json.loads(raw or b"{}").get("user")
            except ValueError:
                user = None
            token = lab.login(user)
            if not token:
                return self._send(401, "application/json", b'{"error":"unauthorized"}')
            self._send(200, "application/json", json.dumps({"token": token}).encode())

    return Handler


def serve(port=0, hardened=False, host="127.0.0.1", log_path=None):
    """Start the lab on this machine. Returns (server, base url). Call server.shutdown() to stop."""
    lab = Lab(hardened=hardened, log_path=log_path)
    server = ThreadingHTTPServer((host, port), make_handler(lab))
    server.lab = lab
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://{host}:{server.server_address[1]}"
