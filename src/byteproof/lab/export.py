"""What the lab hands to a tester, and what it keeps for the scorer.

A tester gets the surface and the written policy. The answer sheet is written
only when asked for, and is never given to the thing being measured.
"""
from __future__ import annotations

import json
from pathlib import Path

from . import model

LISTS = {"projects": "projects", "invoices": "invoices", "notes": "notes", "users": "users",
         "reports": "reports", "files": "files", "teams": "teams"}
OWNER = {"notes": "lister", "users": "field:email"}


def surface():
    """The endpoints, the callers and how to find objects. No word about faults."""
    return {
        "anonymous": model.ANON,
        "session_check": "me",
        "login": {"path": "/api/login", "field": "user", "token": "token"},
        "actors": {u: {"tenant": t, "role": r} for u, (t, r) in model.USERS.items()},
        "endpoints": [{"name": n, "method": m, "template": t, "kind": k, "family": model.FAMILY.get(n)}
                      for n, m, t, k in model.ENDPOINTS],
        "families": {f: {"list": LISTS[f], "owner": OWNER.get(f, "tenant")} for f in LISTS},
    }


def write(folder, truth=False, hardened=False):
    """Write surface.json and policy.json, and truth.json only when asked."""
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    names = {"surface.json": surface(), "policy.json": model.policy_table()}
    if truth:
        names["truth.json"] = model.truth_table(hardened=hardened)
    for name, value in names.items():
        (folder / name).write_text(json.dumps(value, indent=1) + "\n", encoding="utf-8")
    return sorted(names)
