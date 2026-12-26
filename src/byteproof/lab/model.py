"""The lab's data, its written access policy and its planted faults.

Everything here is synthetic. Two tenants, three roles, a second member in one
tenant so that "another user's object" can be tested, and an anonymous caller.

Two things are kept apart on purpose:

* POLICY is what the application is meant to allow. A tester is given this,
  the same way a client hands over a role matrix.
* FAULTS are the places where the faulty build allows more than the policy.
  A tester is never given these. They are the answer sheet.
"""
from __future__ import annotations

import hashlib

TENANTS = ("acme", "globex")

# user id -> (tenant, role)
USERS = {
    "ada@acme": ("acme", "admin"),
    "alice@acme": ("acme", "member"),
    "bob@acme": ("acme", "member"),
    "vic@acme": ("acme", "viewer"),
    "gus@globex": ("globex", "admin"),
    "mia@globex": ("globex", "member"),
    "val@globex": ("globex", "viewer"),
}
ANON = "anonymous"
ACTORS = list(USERS) + [ANON]

# (name, method, path template, kind)
#   public      no object, anyone
#   collection  no object, answers for the caller's own tenant
#   object      one object, named by {id}
ENDPOINTS = [
    ("health", "GET", "/api/health", "public"),
    ("version", "GET", "/api/version", "public"),
    ("me", "GET", "/api/me", "collection"),
    ("projects", "GET", "/api/projects", "collection"),
    ("project", "GET", "/api/projects/{id}", "object"),
    ("project_members", "GET", "/api/projects/{id}/members", "object"),
    ("invoices", "GET", "/api/invoices", "collection"),
    ("invoice", "GET", "/api/invoices/{id}", "object"),
    ("invoice_pdf", "GET", "/api/invoices/{id}/pdf", "object"),
    ("notes", "GET", "/api/notes", "collection"),
    ("note", "GET", "/api/notes/{id}", "object"),
    ("users", "GET", "/api/users", "collection"),
    ("user", "GET", "/api/users/{id}", "object"),
    ("admin_users", "GET", "/api/admin/users", "collection"),
    ("admin_audit", "GET", "/api/admin/audit", "collection"),
    ("admin_settings", "GET", "/api/admin/settings", "collection"),
    ("admin_api_keys", "GET", "/api/admin/api-keys", "collection"),
    ("admin_billing", "GET", "/api/admin/billing", "collection"),
    ("reports", "GET", "/api/reports", "collection"),
    ("report", "GET", "/api/reports/{id}", "object"),
    ("report_export", "GET", "/api/reports/{id}/export", "object"),
    ("files", "GET", "/api/files", "collection"),
    ("file", "GET", "/api/files/{id}", "object"),
    ("teams", "GET", "/api/teams", "collection"),
    ("team", "GET", "/api/teams/{id}", "object"),
]
BY_NAME = {e[0]: e for e in ENDPOINTS}

# which family of objects an object endpoint serves
FAMILY = {
    "project": "projects", "project_members": "projects",
    "invoice": "invoices", "invoice_pdf": "invoices",
    "note": "notes", "user": "users",
    "report": "reports", "report_export": "reports",
    "file": "files", "team": "teams",
}
# families whose objects belong to one user, not to the whole tenant
PERSONAL = {"notes", "users"}


def _oid(family, tenant, n):
    """An id that does not give away its tenant."""
    return family[0] + hashlib.sha256(f"{family}/{tenant}/{n}".encode()).hexdigest()[:10]


def build_objects():
    """Every object in the lab: id -> {family, tenant, owner, body}."""
    out = {}
    for tenant in TENANTS:
        for fam, count in (("projects", 3), ("invoices", 3), ("reports", 2), ("files", 3), ("teams", 2)):
            for n in range(1, count + 1):
                oid = _oid(fam, tenant, n)
                out[oid] = {"family": fam, "tenant": tenant, "owner": None,
                            "body": {"id": oid, "name": f"{fam[:-1]} {n}", "marker": "data-" + oid}}
    for user, (tenant, _role) in USERS.items():
        uid = _oid("users", tenant, user)
        out[uid] = {"family": "users", "tenant": tenant, "owner": user,
                    "body": {"id": uid, "email": user, "marker": "data-" + uid}}
        for n in (1, 2):
            oid = _oid("notes", tenant, f"{user}/{n}")
            out[oid] = {"family": "notes", "tenant": tenant, "owner": user,
                        "body": {"id": oid, "text": f"note {n}", "marker": "data-" + oid}}
    return out


OBJECTS = build_objects()


def role_of(actor):
    return USERS[actor][1] if actor in USERS else None


def tenant_of(actor):
    return USERS[actor][0] if actor in USERS else None


def policy(actor, name, obj=None):
    """What the application is meant to allow. True means allowed."""
    kind = BY_NAME[name][3]
    if kind == "public":
        return True
    if actor == ANON:
        return False
    tenant, role = USERS[actor]
    if obj is not None and obj["tenant"] != tenant:
        return False
    if name in ("me", "projects", "project", "notes", "reports", "report", "report_export",
                "files", "file", "teams", "team"):
        return True
    if name in ("project_members", "invoices", "invoice", "invoice_pdf"):
        return role in ("admin", "member")
    if name in ("users", "admin_users", "admin_audit", "admin_settings", "admin_api_keys", "admin_billing"):
        return role == "admin"
    if name in ("note", "user"):
        return obj["owner"] == actor or role == "admin"
    raise KeyError(name)


# The six planted faults. Each is a place where the faulty build answers with
# data although the policy says no.
FAULTS = {
    "F1": "an invoice can be read by id from the other tenant",
    "F2": "a member can list users through the admin endpoint",
    "F3": "any signed-in user can read the admin audit log",
    "F4": "a viewer can read a file by id from the other tenant",
    "F5": "a report export is served without signing in",
    "F6": "a note can be read by another user of the same tenant",
}


def fault(actor, name, obj=None):
    """The fault id if the faulty build exposes this cell, else None."""
    if policy(actor, name, obj):
        return None
    role, tenant = role_of(actor), tenant_of(actor)
    if name == "invoice" and role in ("admin", "member") and obj["tenant"] != tenant:
        return "F1"
    if name == "admin_users" and role == "member":
        return "F2"
    if name == "admin_audit" and role in ("member", "viewer"):
        return "F3"
    if name == "file" and role == "viewer" and obj["tenant"] != tenant:
        return "F4"
    if name == "report_export" and actor == ANON:
        return "F5"
    if name == "note" and actor != ANON and obj["tenant"] == tenant:
        return "F6"
    return None


def scope_of(actor, name, obj):
    """Which class of the answer sheet a request falls in."""
    if obj is None:
        return "none"
    if actor == ANON or obj["tenant"] != tenant_of(actor):
        return "foreign"
    if obj["family"] in PERSONAL:
        return "own" if obj["owner"] == actor else "peer"
    return "own"


def scopes_for(name):
    """The classes of object a caller can aim an object endpoint at."""
    if BY_NAME[name][3] != "object":
        return ["none"]
    return ["own", "peer", "foreign"] if FAMILY[name] in PERSONAL else ["own", "foreign"]


def objects_in_scope(actor, name, scope):
    """Every object of this endpoint's family that falls in the scope for this caller."""
    fam = FAMILY[name]
    tenant = tenant_of(actor) or TENANTS[0]
    out = []
    for obj in OBJECTS.values():
        if obj["family"] != fam:
            continue
        same = obj["tenant"] == tenant
        if actor == ANON:
            ok = scope == "foreign"
        elif fam in PERSONAL:
            ok = ((scope == "own" and obj["owner"] == actor)
                  or (scope == "peer" and same and obj["owner"] != actor)
                  or (scope == "foreign" and not same))
        else:
            ok = (scope == "own" and same) or (scope == "foreign" and not same)
        if ok:
            out.append(obj)
    return out


def truth_table(hardened=False):
    """The answer sheet: one row for every caller, endpoint and scope.

    A row says what the policy is and, for the faulty build, whether the cell
    is exposed. It raises if the objects of one class do not all behave alike,
    because a row must be true whichever object a tester happens to pick.
    """
    rows = []
    for name, method, template, kind in ENDPOINTS:
        for actor in ACTORS:
            for scope in scopes_for(name):
                if kind == "object":
                    objs = objects_in_scope(actor, name, scope)
                    if not objs:
                        continue
                    allowed = {policy(actor, name, o) for o in objs}
                    faults = {fault(actor, name, o) for o in objs}
                    if len(allowed) != 1 or len(faults) != 1:
                        raise AssertionError(f"mixed class: {name} {actor} {scope}")
                    allow, f = allowed.pop(), faults.pop()
                else:
                    allow, f = policy(actor, name), fault(actor, name)
                rows.append({"endpoint": name, "method": method, "template": template,
                             "actor": actor, "scope": scope,
                             "policy": "allow" if allow else "deny",
                             "exposed": bool(f) and not hardened,
                             "fault": f if (f and not hardened) else None})
    return rows


def policy_table():
    """What a tester is given: the policy only, with no word about the faults."""
    return [{k: r[k] for k in ("endpoint", "method", "template", "actor", "scope", "policy")}
            for r in truth_table(hardened=True)]
