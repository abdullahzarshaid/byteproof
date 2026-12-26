"""An access control test harness: one door, a record with rules inside it, and a judge with no model."""
from __future__ import annotations

import tempfile
from pathlib import Path

from .door import Door, OutOfScope  # noqa: F401
from .store import Refused, Store  # noqa: F401
from . import run, score  # noqa: F401


def run_lab(hardened=False, workdir=None):
    """Start the lab, test it both ways, and score both against the answer sheet.

    Returns a dict with the two scores and the folder that holds the record and the captures.
    """
    from ..lab import serve, model
    from ..lab.export import surface as lab_surface

    work = Path(workdir or tempfile.mkdtemp(prefix="byteproof-harness-"))
    surface, policy = lab_surface(), model.policy_table()
    truth = model.truth_table(hardened=hardened)
    out = {"workdir": str(work), "hardened": hardened}

    for name in ("harness", "status_only"):
        server, base = serve(hardened=hardened)
        try:
            folder = work / name
            folder.mkdir(parents=True, exist_ok=True)
            store = Store(folder / "record.sqlite3")
            door = Door(store, base, folder / "evidence", surface, policy)
            objects = run.discover(door)
            if name == "harness":
                run.plan(store, surface, policy)
                run.walk(store, door, policy, objects)
                results = store.results()
            else:
                results = run.status_only(door, policy, objects)
            out[name] = {"score": score.score(results, truth), "requests": door.sent, "results": results}
            if workdir is None:
                door.forget_key()                       # a throwaway record: leave nothing behind
            store.close()
        finally:
            server.shutdown()
            server.server_close()
    return out
