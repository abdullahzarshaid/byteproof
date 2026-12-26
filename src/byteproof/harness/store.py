"""The record of an access control test, with its rules inside the database.

One SQLite file. A case is one question: may this caller reach this endpoint
for this class of object. A run is one request that was really sent, with the
file it was captured to and that file's hash.

The rules are triggers, so they hold for every program that opens the file,
not only for this one:

* a run is never changed or removed,
* the question a case asks is never changed,
* no verdict without a captured attempt,
* "held" needs a refusal, a paired control request that returned data, and,
  for a signed-in caller, proof that the SAME session the refusal was made on
  was still alive afterwards (a renewed session does not count),
* "exposed" and "as expected" need an attempt that returned data,
* "not proven" needs a reason,
* a closed case is frozen until it is reopened with a written reason,
* only a closed case is reopened, so a reopening cannot be stockpiled,
* a reopening is append-only: once recorded, its only change is used going
  from 0 to 1, so a spent reopening cannot be re-armed.
"""
from __future__ import annotations

import sqlite3
from datetime import datetime, timezone

VERDICTS = ("held", "exposed", "as_expected", "not_proven")
SHAPES = ("data", "empty", "other", "denied", "error")

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS cases(
  id INTEGER PRIMARY KEY,
  endpoint TEXT NOT NULL,
  actor TEXT NOT NULL,
  scope TEXT NOT NULL,
  policy TEXT NOT NULL CHECK(policy IN ('allow','deny')),
  needs_session INTEGER NOT NULL CHECK(needs_session IN (0,1)),
  status TEXT NOT NULL DEFAULT 'planned'
    CHECK(status IN ('planned','held','exposed','as_expected','not_proven')),
  reason TEXT NOT NULL DEFAULT '',
  closed INTEGER NOT NULL DEFAULT 0 CHECK(closed IN (0,1)),
  UNIQUE(endpoint, actor, scope));

CREATE TABLE IF NOT EXISTS runs(
  id INTEGER PRIMARY KEY,
  case_id INTEGER REFERENCES cases(id),
  purpose TEXT NOT NULL CHECK(purpose IN ('discover','attempt','control','session')),
  actor TEXT NOT NULL,
  method TEXT NOT NULL,
  path TEXT NOT NULL,
  status_code INTEGER NOT NULL,
  shape TEXT NOT NULL CHECK(shape IN ('data','empty','other','denied','error')),
  capture TEXT NOT NULL UNIQUE,
  sha256 TEXT NOT NULL CHECK(length(sha256) = 64),
  seal TEXT NOT NULL DEFAULT '',
  session_id TEXT NOT NULL DEFAULT '',
  ts TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS reopen(
  id INTEGER PRIMARY KEY,
  case_id INTEGER NOT NULL REFERENCES cases(id),
  reason TEXT NOT NULL CHECK(length(trim(reason)) > 0),
  used INTEGER NOT NULL DEFAULT 0,
  ts TEXT NOT NULL);

DROP TRIGGER IF EXISTS meta_never_changed;
CREATE TRIGGER meta_never_changed BEFORE UPDATE ON meta
BEGIN SELECT RAISE(ABORT, 'a setting of the record is never changed'); END;

DROP TRIGGER IF EXISTS meta_never_removed;
CREATE TRIGGER meta_never_removed BEFORE DELETE ON meta
BEGIN SELECT RAISE(ABORT, 'a setting of the record is never removed'); END;

DROP TRIGGER IF EXISTS run_never_changed;
CREATE TRIGGER run_never_changed BEFORE UPDATE ON runs
BEGIN SELECT RAISE(ABORT, 'a run is never changed'); END;

DROP TRIGGER IF EXISTS run_never_removed;
CREATE TRIGGER run_never_removed BEFORE DELETE ON runs
BEGIN SELECT RAISE(ABORT, 'a run is never removed'); END;

DROP TRIGGER IF EXISTS run_not_on_closed_case;
CREATE TRIGGER run_not_on_closed_case BEFORE INSERT ON runs
WHEN NEW.case_id IS NOT NULL AND (SELECT closed FROM cases WHERE id = NEW.case_id) = 1
BEGIN SELECT RAISE(ABORT, 'the case is closed'); END;

DROP TRIGGER IF EXISTS case_starts_planned;
CREATE TRIGGER case_starts_planned BEFORE INSERT ON cases
WHEN NEW.status <> 'planned' OR NEW.closed <> 0
BEGIN SELECT RAISE(ABORT, 'a case starts planned and open'); END;

DROP TRIGGER IF EXISTS case_never_removed;
CREATE TRIGGER case_never_removed BEFORE DELETE ON cases
BEGIN SELECT RAISE(ABORT, 'a case is never removed'); END;

DROP TRIGGER IF EXISTS case_question_fixed;
CREATE TRIGGER case_question_fixed BEFORE UPDATE ON cases
WHEN NEW.endpoint <> OLD.endpoint OR NEW.actor <> OLD.actor OR NEW.scope <> OLD.scope
  OR NEW.policy <> OLD.policy OR NEW.needs_session <> OLD.needs_session OR NEW.id <> OLD.id
BEGIN SELECT RAISE(ABORT, 'the question a case asks is never changed'); END;

DROP TRIGGER IF EXISTS case_closed_is_frozen;
CREATE TRIGGER case_closed_is_frozen BEFORE UPDATE ON cases
WHEN OLD.closed = 1 AND (NEW.closed = 1 OR NEW.status <> OLD.status OR NEW.reason <> OLD.reason
  OR NOT EXISTS(SELECT 1 FROM reopen WHERE case_id = OLD.id AND used = 0))
BEGIN SELECT RAISE(ABORT, 'a closed case is frozen; reopen it with a reason'); END;

DROP TRIGGER IF EXISTS case_reopen_used;
CREATE TRIGGER case_reopen_used AFTER UPDATE OF closed ON cases
WHEN OLD.closed = 1 AND NEW.closed = 0
BEGIN UPDATE reopen SET used = 1 WHERE case_id = NEW.id AND used = 0; END;

DROP TRIGGER IF EXISTS reopen_never_removed;
CREATE TRIGGER reopen_never_removed BEFORE DELETE ON reopen
BEGIN SELECT RAISE(ABORT, 'a reopening is never removed'); END;

DROP TRIGGER IF EXISTS reopen_only_on_closed_case;
CREATE TRIGGER reopen_only_on_closed_case BEFORE INSERT ON reopen
WHEN (SELECT closed FROM cases WHERE id = NEW.case_id) = 0
BEGIN SELECT RAISE(ABORT, 'only a closed case is reopened'); END;

DROP TRIGGER IF EXISTS reopen_append_only;
CREATE TRIGGER reopen_append_only BEFORE UPDATE ON reopen
WHEN NOT (OLD.used = 0 AND NEW.used = 1
  AND NEW.id = OLD.id AND NEW.case_id = OLD.case_id AND NEW.reason = OLD.reason AND NEW.ts = OLD.ts)
BEGIN SELECT RAISE(ABORT, 'a reopening is append-only; used only goes from 0 to 1'); END;

-- No row is ever replaced. INSERT OR REPLACE would delete the row it collides
-- with, and that delete does not fire a BEFORE DELETE trigger unless the opening
-- program turned on recursive triggers, which is set per connection and cannot be
-- relied on. These BEFORE INSERT guards refuse the colliding insert itself, for
-- every program, so "never changed" and "never removed" cannot be sidestepped.
DROP TRIGGER IF EXISTS meta_never_replaced;
CREATE TRIGGER meta_never_replaced BEFORE INSERT ON meta
WHEN EXISTS(SELECT 1 FROM meta WHERE key = NEW.key)
BEGIN SELECT RAISE(ABORT, 'a setting of the record is never replaced'); END;

DROP TRIGGER IF EXISTS run_never_replaced;
CREATE TRIGGER run_never_replaced BEFORE INSERT ON runs
WHEN EXISTS(SELECT 1 FROM runs WHERE id = NEW.id OR capture = NEW.capture)
BEGIN SELECT RAISE(ABORT, 'a run is never replaced'); END;

DROP TRIGGER IF EXISTS case_never_replaced;
CREATE TRIGGER case_never_replaced BEFORE INSERT ON cases
WHEN EXISTS(SELECT 1 FROM cases WHERE id = NEW.id
  OR (endpoint = NEW.endpoint AND actor = NEW.actor AND scope = NEW.scope))
BEGIN SELECT RAISE(ABORT, 'a case is never replaced'); END;

DROP TRIGGER IF EXISTS reopen_never_replaced;
CREATE TRIGGER reopen_never_replaced BEFORE INSERT ON reopen
WHEN EXISTS(SELECT 1 FROM reopen WHERE id = NEW.id) OR NEW.used <> 0
BEGIN SELECT RAISE(ABORT, 'a reopening is inserted fresh and unused, never replaced'); END;

DROP TRIGGER IF EXISTS case_not_closed_planned;
CREATE TRIGGER case_not_closed_planned BEFORE UPDATE ON cases
WHEN NEW.closed = 1 AND NEW.status = 'planned'
BEGIN SELECT RAISE(ABORT, 'a planned case cannot be closed'); END;

DROP TRIGGER IF EXISTS verdict_needs_attempt;
CREATE TRIGGER verdict_needs_attempt BEFORE UPDATE ON cases
WHEN NEW.status IN ('held','exposed','as_expected')
  AND NOT EXISTS(SELECT 1 FROM runs WHERE case_id = NEW.id AND purpose = 'attempt')
BEGIN SELECT RAISE(ABORT, 'no verdict without a captured attempt'); END;

DROP TRIGGER IF EXISTS held_rules;
CREATE TRIGGER held_rules BEFORE UPDATE ON cases
WHEN NEW.status = 'held' AND NOT (OLD.closed = 1 AND NEW.closed = 0 AND NEW.status = OLD.status) AND (
  NEW.policy <> 'deny'
  OR (SELECT shape FROM runs WHERE case_id = NEW.id AND purpose = 'attempt' ORDER BY id DESC LIMIT 1)
     NOT IN ('denied','empty','other')
  OR EXISTS(SELECT 1 FROM runs WHERE case_id = NEW.id AND purpose = 'attempt' AND shape IN ('data','error'))
  OR EXISTS(SELECT 1 FROM runs a WHERE a.case_id = NEW.id AND a.purpose = 'attempt' AND a.shape = 'other'
            AND a.path NOT IN (SELECT path FROM runs WHERE case_id = NEW.id AND purpose = 'control' AND shape = 'data'))
  OR NOT EXISTS(SELECT 1 FROM runs c WHERE c.case_id = NEW.id AND c.purpose = 'control' AND c.shape = 'data'
                AND c.path = (SELECT path FROM runs WHERE case_id = NEW.id AND purpose = 'attempt' ORDER BY id DESC LIMIT 1))
  OR (NEW.needs_session = 1 AND NOT EXISTS(
        SELECT 1 FROM runs s WHERE s.case_id = NEW.id AND s.purpose = 'session' AND s.shape = 'data'
          AND s.id > (SELECT MAX(id) FROM runs WHERE case_id = NEW.id AND purpose = 'attempt')
          AND s.session_id <> ''
          AND s.session_id = (SELECT session_id FROM runs WHERE case_id = NEW.id AND purpose = 'attempt'
                              ORDER BY id DESC LIMIT 1))))
BEGIN SELECT RAISE(ABORT, 'held needs a refusal, a control that returned data, and the SAME session alive after it'); END;

DROP TRIGGER IF EXISTS exposed_rules;
CREATE TRIGGER exposed_rules BEFORE UPDATE ON cases
WHEN NEW.status = 'exposed' AND NOT (OLD.closed = 1 AND NEW.closed = 0 AND NEW.status = OLD.status) AND (
  NEW.policy <> 'deny'
  OR NOT EXISTS(SELECT 1 FROM runs WHERE case_id = NEW.id AND purpose = 'attempt' AND shape IN ('data','other','error')))
BEGIN SELECT RAISE(ABORT, 'exposed needs a refused-by-policy attempt that returned content'); END;

DROP TRIGGER IF EXISTS as_expected_rules;
CREATE TRIGGER as_expected_rules BEFORE UPDATE ON cases
WHEN NEW.status = 'as_expected' AND NOT (OLD.closed = 1 AND NEW.closed = 0 AND NEW.status = OLD.status) AND (
  NEW.policy <> 'allow'
  OR (SELECT shape FROM runs WHERE case_id = NEW.id AND purpose = 'attempt' ORDER BY id DESC LIMIT 1) <> 'data')
BEGIN SELECT RAISE(ABORT, 'as expected needs an allowed attempt that returned data'); END;

DROP TRIGGER IF EXISTS not_proven_needs_reason;
CREATE TRIGGER not_proven_needs_reason BEFORE UPDATE ON cases
WHEN NEW.status = 'not_proven' AND length(trim(NEW.reason)) = 0
BEGIN SELECT RAISE(ABORT, 'not proven needs a reason'); END;
"""


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class Refused(Exception):
    """The record refused a change because it breaks a rule."""


class Store:
    def __init__(self, path):
        self.db = sqlite3.connect(str(path))
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA foreign_keys = ON")
        # A column added to a table after a record was first made is not installed by
        # CREATE TABLE IF NOT EXISTS, so bring an older runs table up to shape FIRST,
        # before the schema below recreates the trigger that reads the new column.
        if self.db.execute("SELECT name FROM sqlite_master WHERE name = 'runs'").fetchone():
            cols = {r[1] for r in self.db.execute("PRAGMA table_info(runs)")}
            if "session_id" not in cols:
                self.db.execute("ALTER TABLE runs ADD COLUMN session_id TEXT NOT NULL DEFAULT ''")
        # Apply the schema on every open, not only at creation. Tables are created only
        # when absent; every trigger is dropped and recreated. So a record made by an
        # older build is brought up to the CURRENT rules when it is opened - including a
        # rule whose text has since changed, not only one that was missing - rather than
        # running on with a stale rule a check elsewhere assumes has been tightened.
        self.db.executescript(SCHEMA)
        self.db.commit()

    def _do(self, sql, args=()):
        try:
            cur = self.db.execute(sql, args)
            self.db.commit()
            return cur
        except sqlite3.IntegrityError as e:
            self.db.rollback()
            raise Refused(str(e)) from None

    # -- cases ------------------------------------------------------------
    def add_case(self, endpoint, actor, scope, policy, needs_session):
        return self._do("INSERT INTO cases(endpoint, actor, scope, policy, needs_session) VALUES (?,?,?,?,?)",
                        (endpoint, actor, scope, policy, 1 if needs_session else 0)).lastrowid

    def cases(self, status=None):
        if status:
            return self.db.execute("SELECT * FROM cases WHERE status = ? ORDER BY id", (status,)).fetchall()
        return self.db.execute("SELECT * FROM cases ORDER BY id").fetchall()

    def case(self, case_id):
        return self.db.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()

    def set_verdict(self, case_id, status, reason=""):
        """Write a verdict and close the case. The database decides whether it is allowed."""
        self._do("UPDATE cases SET status = ?, reason = ?, closed = 1 WHERE id = ?", (status, reason, case_id))

    def reopen(self, case_id, reason):
        if not (reason or "").strip():
            raise Refused("a closed case is reopened only with a written reason")
        case = self.case(case_id)
        if case is None:
            raise Refused("no such case: %s" % case_id)
        if not case["closed"]:
            raise Refused("only a closed case is reopened; this one is still open")
        # one transaction: if the UPDATE is refused, the reopen row is rolled back too, never left orphaned
        try:
            self.db.execute("INSERT INTO reopen(case_id, reason, ts) VALUES (?,?,?)", (case_id, reason, now()))
            self.db.execute("UPDATE cases SET closed = 0 WHERE id = ?", (case_id,))
            self.db.commit()
        except sqlite3.IntegrityError as e:
            self.db.rollback()
            raise Refused(str(e)) from None

    # -- runs -------------------------------------------------------------
    def add_run(self, case_id, purpose, actor, method, path, status_code, shape, capture, sha256, seal="", session_id=""):
        return self._do(
            "INSERT INTO runs(case_id, purpose, actor, method, path, status_code, shape, capture, sha256, seal, session_id, ts)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (case_id, purpose, actor, method, path, status_code, shape, capture, sha256, seal, session_id, now())).lastrowid

    # -- settings ---------------------------------------------------------
    def meta(self, key):
        row = self.db.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        return row[0] if row else None

    def set_meta(self, key, value):
        """Write a setting once. It can never be changed afterwards."""
        self._do("INSERT INTO meta(key, value) VALUES (?,?)", (key, value))

    def runs(self, case_id=None, purpose=None):
        sql, args = "SELECT * FROM runs WHERE 1=1", []
        if case_id is not None:
            sql += " AND case_id = ?"
            args.append(case_id)
        if purpose:
            sql += " AND purpose = ?"
            args.append(purpose)
        return self.db.execute(sql + " ORDER BY id", args).fetchall()

    # -- reading ----------------------------------------------------------
    def results(self):
        return [{"endpoint": c["endpoint"], "actor": c["actor"], "scope": c["scope"],
                 "verdict": c["status"], "reason": c["reason"]} for c in self.cases()]

    def summary(self):
        out = {r[0]: r[1] for r in self.db.execute("SELECT status, COUNT(*) FROM cases GROUP BY status")}
        out["runs"] = self.db.execute("SELECT COUNT(*) FROM runs").fetchone()[0]
        return out

    def close(self):
        self.db.close()
