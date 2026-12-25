"""Load an engagement folder, run the checks and build the verdict record."""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

from . import __version__, checks, document, evidence
from .rules import BLOCK, GROUPS, INFO, WARN, Result

CONFIG_NAME = "byteproof.json"
REPORT_NAMES = ("report.md", "report.docx", "report.pdf", "report.txt")

NOTE = ("PASS means the checks that ran found no blocker. It does not say that a finding is "
        "true, that the evidence is authentic or that the test covered more than the surface map lists.")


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
        self.problems = []
        self.stats = {}


def _read_json(path):
    with open(path, "r", encoding="utf-8-sig") as f:
        return json.load(f)


def _first(base, names):
    for name in names:
        if (base / name).is_file():
            return base / name
    return None


def load(base, report=None, evidence_dir=None):
    """Read everything the engagement folder holds. Missing parts are simply not checked."""
    ctx = Context(base)
    cfg_path = ctx.base / CONFIG_NAME
    if cfg_path.is_file():
        try:
            ctx.config = _read_json(cfg_path)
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
            ctx.findings = data.get("findings", []) if isinstance(data, dict) else list(data)
            ctx.findings = [f for f in ctx.findings if isinstance(f, dict)]
            ctx.findings_path = path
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
                data = _read_json(path)
                ctx.surface = data.get("endpoints", []) if isinstance(data, dict) else list(data)
            else:
                ctx.surface = [l.strip() for l in path.read_text(encoding="utf-8").splitlines()
                               if l.strip() and not l.lstrip().startswith("#")]
            raw = path.read_bytes()
            ctx.tracked[evidence.rel(ctx.base, path)] = {"sha256": hashlib.sha256(raw).hexdigest(), "size": len(raw)}
        except (ValueError, OSError) as exc:
            ctx.problems.append("%s could not be read: %s" % (path.name, exc))

    path = optional("coverage", ("coverage.json",))
    if path:
        try:
            data = _read_json(path)
            ctx.coverage = data.get("rows", []) if isinstance(data, dict) else list(data)
            ctx.coverage = [r for r in ctx.coverage if isinstance(r, dict)]
        except (ValueError, OSError) as exc:
            ctx.problems.append("%s could not be read: %s" % (path.name, exc))

    scope = cfg.get("scope") or {}
    ctx.scope_hosts = [str(h) for h in scope.get("hosts", [])]
    ctx.window = scope.get("window") or {}
    ctx.external = bool(cfg.get("external", False))
    ctx.ignore = [i for i in cfg.get("ignore", []) if isinstance(i, dict)]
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
        if rule.get("rule") != result.rule or not str(rule.get("reason", "")).strip():
            continue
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
    failed = bool(blockers or ctx.problems)

    def digest(path):
        return hashlib.sha256(Path(path).read_bytes()).hexdigest() if path and Path(path).is_file() else None

    return {
        "tool": "byteproof", "version": __version__,
        "engagement": ctx.name,
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "verdict": "FAIL" if failed else "PASS",
        "blockers": blockers, "warnings": warnings,
        "checks_run": ran, "not_checked": skipped,
        "input_problems": list(ctx.problems),
        "evidence": {
            "files": len(ctx.index.files), "exchanges": len(ctx.index.exchanges),
            "ledger_entries": len(ctx.ledger_entries),
            "ledger_head": evidence.ledger_head(ctx.ledger_raw) if ctx.ledger_raw else None,
        },
        "inputs": {
            "findings_sha256": digest(ctx.findings_path),
            "report": ctx.report_name if ctx.document is not None else None,
            "report_sha256": digest(ctx.report_path),
            "report_notes": ctx.document.notes if ctx.document is not None else [],
        },
        "stats": ctx.stats,
        "results": [r.to_dict() for r in kept],
        "ignored": ignored,
        "note": NOTE,
    }
