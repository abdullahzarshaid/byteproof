"""Load an engagement folder, run the checks and build the verdict record."""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

from . import __version__, checks, document, evidence
from .rules import BLOCK, GROUPS, INFO, WARN

CONFIG_NAME = "byteproof.json"
MAX_PER_RULE = 100
REPORT_NAMES = ("report.md", "report.docx", "report.pdf", "report.txt")

NOTE = ("PASS means the checks that ran compared something and found no blocker. It does not say that a "
        "finding is true, that the evidence is authentic or that the test covered more than the surface map lists.")


class Context:
    def __init__(self, base):
        self.base = Path(base).resolve()
        self.name = self.base.name
        self.config = {}
        self.index = None
        self.ledger_path = self.base / evidence.LEDGER_NAME
        self.ledger_name = evidence.LEDGER_NAME
        self.ledger_exists = False
        self.ledger_entries, self.ledger_raw, self.ledger_problems = [], [], []
        self.tracked = {}
        self.findings = None
        self.findings_path = None
        self.document = None
        self.report_path = None
        self.report_name = "report"
        self.surface = None
        self.coverage = None
        self.scope_hosts = []
        self.window = {}
        self.external = False
        self.ignore = []
        self.expect_head = ""
        self.problems = []
        self.stats = {}

    def coverage_exists(self, cfg):
        return (self.base / str(cfg.get("coverage", "coverage.json"))).is_file()


def _read_json(path):
    with open(path, "r", encoding="utf-8-sig") as f:
        return json.load(f)


def _plain(value):
    return isinstance(value, (str, int, float)) and not isinstance(value, bool)


def clean_finding(f, label, problems):
    """Return a finding with every field in the shape the checks expect.

    Anything in another shape is dropped and named in problems, so a damaged
    or hostile register cannot stop the run or slip through unread.
    """
    f = dict(f)
    for key in ("id", "title", "status", "asset", "cwe", "cvss", "severity", "accepted_by"):
        if key in f and f[key] is not None and not _plain(f[key]):
            problems.append("%s: %s must be text" % (label, key))
            f.pop(key)

    def refs(value, where):
        items = value if isinstance(value, list) else ([] if value is None else [value])
        good = [x for x in items if isinstance(x, str)]
        if len(good) != len(items):
            problems.append("%s: %s must be a list of file paths" % (label, where))
        return good

    def objects(value, where):
        items = value if isinstance(value, list) else ([] if value is None else [value])
        good = [x for x in items if isinstance(x, dict)]
        if len(good) != len(items):
            problems.append("%s: every entry of %s must be an object" % (label, where))
        return good

    f["evidence"] = refs(f.get("evidence"), "evidence")
    f["expect"] = objects(f.get("expect"), "expect")
    f["counts"] = objects(f.get("counts"), "counts")
    retest = f.get("retest")
    if retest is None:
        f.pop("retest", None)
    elif not isinstance(retest, dict):
        problems.append("%s: retest must be an object" % label)
        f.pop("retest")
    else:
        retest = dict(retest)
        retest["evidence"] = refs(retest.get("evidence"), "retest.evidence")
        retest["expect"] = objects(retest.get("expect"), "retest.expect")
        f["retest"] = retest
    return f


def _first(base, names):
    for name in names:
        if (base / name).is_file():
            return base / name
    return None


def _surface_from(data):
    """Endpoints from a surface map: our own list, or an OpenAPI document."""
    if isinstance(data, dict) and isinstance(data.get("paths"), dict) and "endpoints" not in data:
        verbs = ("get", "post", "put", "patch", "delete", "head", "options", "trace")
        return ["%s %s" % (verb.upper(), path) for path, item in data["paths"].items() if isinstance(item, dict)
                for verb in verbs if verb in item]
    items = data.get("endpoints") if isinstance(data, dict) else data
    if not isinstance(items, list):
        raise ValueError('it must hold a list of endpoints under the key "endpoints", or be an OpenAPI document')
    return items


def _day(value):
    from datetime import datetime as _dt
    try:
        _dt.fromisoformat(str(value).replace("Z", "+00:00"))
        return isinstance(value, str)
    except ValueError:
        return False


def load(base, report=None, evidence_dir=None):
    """Read everything the engagement folder holds. Missing parts are simply not checked."""
    ctx = Context(base)
    cfg_path = ctx.base / CONFIG_NAME
    if cfg_path.is_file():
        try:
            ctx.config = _read_json(cfg_path)
            if not isinstance(ctx.config, dict):
                ctx.config = {}
                raise ValueError("it must be a JSON object")
        except (ValueError, OSError) as exc:
            ctx.problems.append("%s could not be read: %s" % (CONFIG_NAME, exc))
    cfg = ctx.config
    ctx.name = str(cfg.get("name") or ctx.base.name)

    ev_dir = Path(evidence_dir) if evidence_dir else ctx.base / str(cfg.get("evidence", "evidence"))
    ctx.index = evidence.build_index(ctx.base, ev_dir)
    if not ev_dir.is_dir():
        ctx.problems.append("the evidence folder %s does not exist" % ev_dir)

    ctx.ledger_path = ctx.base / str(cfg.get("ledger", evidence.LEDGER_NAME))
    ctx.ledger_name = ctx.ledger_path.name
    ctx.ledger_exists = ctx.ledger_path.is_file()
    ctx.ledger_entries, ctx.ledger_raw, ctx.ledger_problems = evidence.read_ledger(ctx.ledger_path)
    # Text that was typed in through the agent server is kept as a note. It is never
    # read as a capture, so it cannot support a finding, a line of the report or coverage.
    ctx.index.set_notes(k for k, e in evidence.latest_entries(ctx.ledger_entries).items() if e.get("origin") == "asserted")

    def optional(key, default_names):
        if cfg.get(key):
            path = ctx.base / str(cfg[key])
            if not path.is_file():
                ctx.problems.append("%s is set to %s, which does not exist" % (key, cfg[key]))
                return None
            return path
        return _first(ctx.base, default_names)

    path = optional("findings", ("findings.json",))
    if path:
        try:
            data = _read_json(path)
            ctx.findings_path = path
            items = data.get("findings") if isinstance(data, dict) else data
            if not isinstance(items, list):
                ctx.problems.append('%s must hold a list of findings under the key "findings"' % path.name)
            else:
                ctx.findings = []
                for n, f in enumerate(items, 1):
                    if not isinstance(f, dict):
                        ctx.problems.append("%s: entry %d is not an object and was not checked" % (path.name, n))
                        continue
                    label = "%s, finding %s" % (path.name, f.get("id") if _plain(f.get("id")) else n)
                    ctx.findings.append(clean_finding(f, label, ctx.problems))
        except (ValueError, OSError) as exc:
            ctx.problems.append("%s could not be read: %s" % (path.name, exc))

    path = Path(report) if report else optional("report", REPORT_NAMES)
    if path:
        try:
            ctx.document = document.read_document(path)
            ctx.report_path, ctx.report_name = path, path.name
        except (RuntimeError, ValueError, OSError, KeyError) as exc:
            ctx.problems.append("%s could not be read: %s" % (path.name, exc))

    path = optional("surface", ("surface.json", "surface.txt"))
    if path:
        try:
            if path.suffix.lower() == ".json":
                items = _surface_from(_read_json(path))
                ctx.surface = [x for x in items if isinstance(x, (str, dict))]
                if len(ctx.surface) != len(items):
                    ctx.problems.append("%s: some entries are neither text nor an object and were dropped" % path.name)
            else:
                ctx.surface = [l.strip() for l in path.read_text(encoding="utf-8").splitlines()
                               if l.strip() and not l.lstrip().startswith("#")]
            raw = path.read_bytes()
            ctx.tracked[evidence.rel(ctx.base, path)] = {"sha256": hashlib.sha256(raw).hexdigest(), "size": len(raw)}
            if not ctx.surface and (ctx.index.exchanges or ctx.coverage_exists(cfg)):
                ctx.problems.append("%s lists no endpoint, so coverage cannot be judged" % path.name)
        except (ValueError, OSError) as exc:
            ctx.problems.append("%s could not be read: %s" % (path.name, exc))

    path = optional("coverage", ("coverage.json",))
    if path:
        try:
            data = _read_json(path)
            items = data.get("rows") if isinstance(data, dict) else data
            if not isinstance(items, list):
                raise ValueError('it must hold a list of rows under the key "rows"')
            ctx.coverage = []
            for r in items:
                if not isinstance(r, dict) or not _plain(r.get("endpoint", "")):
                    ctx.problems.append("%s: a row is not an object with an endpoint and was dropped" % path.name)
                    continue
                r = dict(r)
                ev = r.get("evidence")
                ev = ev if isinstance(ev, list) else ([] if ev is None else [ev])
                r["evidence"] = [str(x) for x in ev if _plain(x)]
                ctx.coverage.append(r)
        except (ValueError, OSError) as exc:
            ctx.problems.append("%s could not be read: %s" % (path.name, exc))

    if ev_dir.is_dir() and not ctx.index.files and (ctx.document is not None or ctx.findings):
        ctx.problems.append("the evidence folder %s holds no files, so nothing could be compared" % ev_dir)
    scope = cfg.get("scope")
    if scope is not None and not isinstance(scope, dict):
        ctx.problems.append("%s: scope must be an object with hosts and window" % CONFIG_NAME)
    scope = scope if isinstance(scope, dict) else {}
    hosts = scope.get("hosts", [])
    if not isinstance(hosts, list) or not all(isinstance(h, str) for h in hosts):
        ctx.problems.append("%s: scope.hosts must be a list of host names" % CONFIG_NAME)
        hosts = []
    ctx.scope_hosts = [h for h in hosts if h.strip()]
    window = scope.get("window")
    if window is not None and not isinstance(window, dict):
        ctx.problems.append("%s: scope.window must be an object with start and end" % CONFIG_NAME)
    ctx.window = {}
    for key in ("start", "end"):
        value = (window if isinstance(window, dict) else {}).get(key)
        if value in (None, ""):
            continue
        if _day(value):
            ctx.window[key] = value
        else:
            ctx.problems.append("%s: scope.window.%s is not a date such as 2026-01-05" % (CONFIG_NAME, key))
    head = cfg.get("ledger_head")
    ctx.expect_head = head.strip().lower() if isinstance(head, str) else ""
    ctx.external = bool(cfg.get("external", False))
    ignore = cfg.get("ignore", [])
    ctx.ignore = [i for i in (ignore if isinstance(ignore, list) else []) if isinstance(i, dict)]
    return ctx


def seal(ctx, accept_changes=False):
    files = dict(ctx.index.files)
    files.update(ctx.tracked)
    summary = evidence.seal(ctx.base, files, ctx.ledger_path, accept_changes=accept_changes)
    ctx.ledger_exists = True
    ctx.ledger_entries, ctx.ledger_raw, ctx.ledger_problems = evidence.read_ledger(ctx.ledger_path)
    return summary


def _ignored(result, rules):
    for rule in rules:
        if rule.get("rule") != result.rule or not checks._says_something(rule.get("reason")):
            continue
        if result.level == BLOCK and not (rule.get("subject") or rule.get("where")):
            continue     # a blocker is silenced one case at a time, never a whole rule
        if rule.get("subject") and str(rule["subject"]) not in result.subject:
            continue
        if rule.get("where") and str(rule["where"]) not in result.where:
            continue
        return str(rule["reason"])
    return None


def run(ctx, only=None, strict=False):
    """Run the checks and return the verdict as a plain dictionary."""
    plan = [
        ("integrity", True, "", checks.check_integrity),
        ("findings", ctx.findings is not None, "no findings register was found", checks.check_findings),
        ("report", ctx.document is not None, "no report was found", checks.check_report),
        ("coverage", ctx.surface is not None, "no surface map was found", checks.check_coverage),
        ("scoring", ctx.findings is not None, "no findings register was found", checks.check_scoring),
        ("scope", bool(ctx.scope_hosts or ctx.window), "no scope is declared in %s" % CONFIG_NAME, checks.check_scope),
        ("secrets", True, "", checks.check_secrets),
    ]
    results, ran, skipped = [], [], []
    for group, possible, reason, func in plan:
        if only and group not in only:
            continue
        if not possible:
            skipped.append({"group": group, "reason": reason})
            continue
        ran.append(group)
        results += func(ctx)

    kept, ignored, seen = [], [], set()
    for r in results:
        key = (r.rule, r.subject, r.message, r.where)
        if key in seen:
            continue
        seen.add(key)
        why = _ignored(r, ctx.ignore)
        if why:
            d = r.to_dict()
            d["ignored_because"] = why
            ignored.append(d)
            continue
        if strict and r.level == WARN:
            r.level = BLOCK
        kept.append(r)
    order = {BLOCK: 0, WARN: 1, INFO: 2}
    kept.sort(key=lambda r: (order[r.level], GROUPS.index(r.group), r.rule, r.subject))
    blockers = sum(1 for r in kept if r.level == BLOCK)
    warnings = sum(1 for r in kept if r.level == WARN)
    ignored_blockers = sum(1 for d in ignored if d["level"] == BLOCK)
    if strict:
        blockers += ignored_blockers
    shown, per_rule, hidden = [], {}, {}
    for r in kept:
        per_rule[r.rule] = per_rule.get(r.rule, 0) + 1
        if per_rule[r.rule] <= MAX_PER_RULE:
            shown.append(r)
        else:
            hidden[r.rule] = hidden.get(r.rule, 0) + 1
    kept = shown
    # PASS has to mean that something was compared. An empty folder, a report with no
    # proof in it or a register with no finding is "not checked", not passed.
    rep = ctx.stats.get("report", {})
    compared = rep.get("requests", 0) + rep.get("responses_only", 0) + rep.get("loose_blocks", 0)
    compared += ctx.stats.get("findings", {}).get("with_evidence", 0)
    compared += ctx.stats.get("coverage", {}).get("endpoints", 0)
    if "integrity" in ran and ctx.ledger_exists:
        compared += len(evidence.latest_entries(ctx.ledger_entries))
    # FAIL says the evidence contradicts something. An input that could not be read is a
    # different answer: nothing can be said, so the verdict is NOT CHECKED (exit code 2).
    state = "FAIL" if blockers else ("NOT CHECKED" if (ctx.problems or not compared) else "PASS")

    def digest(path):
        return hashlib.sha256(Path(path).read_bytes()).hexdigest() if path and Path(path).is_file() else None

    return {
        "tool": "byteproof", "version": __version__,
        "engagement": ctx.name,
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "verdict": state,
        "blockers": blockers, "warnings": warnings, "ignored_blockers": ignored_blockers,
        "checks_run": ran, "not_checked": skipped,
        "input_problems": list(ctx.problems),
        "evidence": {
            "files": len(ctx.index.files), "exchanges": len(ctx.index.exchanges),
            "ledger_entries": len(ctx.ledger_entries),
            "ledger_head": evidence.ledger_head(ctx.ledger_raw) if ctx.ledger_raw else None,
            "ledger_head_expected": ctx.expect_head or None,
            "not_read": sorted(k for k, i in ctx.index.files.items()
                               if not i.get("exchanges") and not i.get("paired_with") and not i.get("note"))[:50],
            "notes": sorted(ctx.index.notes),
            "left_out": ["%s (%s)" % pair for pair in ctx.index.skipped][:50],
        },
        "inputs": {
            "findings_sha256": digest(ctx.findings_path),
            "report": ctx.report_name if ctx.document is not None else None,
            "report_sha256": digest(ctx.report_path),
            "report_notes": ctx.document.notes if ctx.document is not None else [],
        },
        "stats": ctx.stats,
        "results": [r.to_dict() for r in kept],
        "not_listed": hidden,
        "ignored": ignored,
        "note": NOTE,
    }
