"""Command line for ByteProof."""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import __version__, checks, cvss, document, engine, evidence, match, render
from .rules import EXPLAIN, GROUPS, RULES

EPILOG = """\
examples:
  byteproof demo                         see it catch a report that states things the evidence does not
  byteproof report report.md -e evidence check one report against one evidence folder
  byteproof init myjob                   start an engagement folder
  byteproof seal myjob                   record a hash for every evidence file
  byteproof check myjob                  run every check and print the verdict
  byteproof quote myjob evidence/a.txt   print a capture exactly as recorded, ready to paste
  byteproof explain BP302                what a rule means and what to do about it

exit codes: 0 PASS, 1 FAIL (at least one blocker), 2 the input could not be read or nothing could be compared
"""


def _emit(verdict, args):
    body = render.FORMATS[args.format](verdict)
    if args.out:
        Path(args.out).write_text(body, encoding="utf-8", newline="\n")
        print("%s   %d blocker(s), %d warning(s)   written to %s" % (
            verdict["verdict"], verdict["blockers"], verdict["warnings"], args.out))
    else:
        sys.stdout.write(body)
    return {"PASS": 0, "FAIL": 1}.get(verdict["verdict"], 2)


def cmd_check(args):
    ctx = engine.load(args.dir)
    only = [g.strip() for g in args.only.split(",")] if args.only else None
    if only and set(only) - set(GROUPS):
        print("unknown check group: %s (choose from %s)" % (", ".join(sorted(set(only) - set(GROUPS))), ", ".join(GROUPS)),
              file=sys.stderr)
        return 2
    if args.expect_head:
        ctx.expect_head = args.expect_head.strip().lower()
    verdict = engine.run(ctx, only=only, strict=args.strict)
    if args.record:
        Path(args.record).write_text(render.as_json(verdict), encoding="utf-8", newline="\n")
    return _emit(verdict, args)


def cmd_report(args):
    report, ev = Path(args.report), Path(args.evidence)
    if not report.is_file():
        print("report not found: %s" % report, file=sys.stderr)
        return 2
    if not ev.is_dir():
        print("evidence folder not found: %s" % ev, file=sys.stderr)
        return 2
    ctx = engine.Context(ev.resolve().parent)
    ctx.index = evidence.build_index(ctx.base, ev)
    try:
        ctx.document = document.read_document(report)
    except (RuntimeError, ValueError, OSError, KeyError) as exc:
        print("the report could not be read: %s" % exc, file=sys.stderr)
        return 2
    ctx.report_path, ctx.report_name = report, report.name
    verdict = engine.run(ctx, only=["report", "secrets"], strict=args.strict)
    return _emit(verdict, args)


def cmd_init(args):
    base = Path(args.dir)
    (base / "evidence").mkdir(parents=True, exist_ok=True)
    path = base / engine.CONFIG_NAME
    made = []
    if not path.exists():
        config = {"name": base.resolve().name, "evidence": "evidence",
                  "scope": {"hosts": [], "window": {"start": "", "end": ""}},
                  "ledger_head": "", "external": False, "ignore": []}
        path.write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8", newline="\n")
        made.append(engine.CONFIG_NAME)
    print("engagement folder ready: %s" % base)
    print("created: %s" % (", ".join(made + ["evidence/"]) if made else "nothing new (the folder was already set up)"))
    print("next:")
    print("  1. put the captures in %s" % (base / "evidence"))
    print("  2. byteproof seal %s            record a hash for every capture" % base)
    print("  3. add findings.json, surface.json, coverage.json and the report as you have them (docs/FORMATS.md)")
    print("  4. byteproof check %s           every part that is present is checked; the rest is named as not checked" % base)
    print("The scope in %s is empty, so scope is not checked until you fill in the hosts and the dates." % engine.CONFIG_NAME)
    return 0


def cmd_seal(args):
    ctx = engine.load(args.dir)
    if not ctx.index.evidence_dir.is_dir():
        print("no evidence folder at %s; nothing was sealed and no ledger was written" % ctx.index.evidence_dir, file=sys.stderr)
        return 2
    if ctx.ledger_problems:
        print("the ledger is damaged and was not touched:", file=sys.stderr)
        for p in ctx.ledger_problems:
            print("  " + p, file=sys.stderr)
        return 1
    summary = engine.seal(ctx, accept_changes=args.accept_changes)
    print("sealed %d new file(s); ledger now holds %d line(s)" % (len(summary["added"]), summary["entries"]))
    for key in summary["replaced"]:
        print("  replacement recorded: %s" % key)
    for key in summary["changed_not_sealed"]:
        print("  CHANGED since sealing, left as it is: %s" % key)
    for name, why in ctx.index.skipped:
        print("  left out: %s (%s)" % (name, why))
    print("ledger head: %s" % summary["head"])
    print("Keep this head where the author of the evidence cannot edit it, and give it back to the check:")
    print("  byteproof check %s --expect-head %s" % (args.dir, summary["head"][:16]))
    return 1 if summary["changed_not_sealed"] else 0


def cmd_quote(args):
    ctx = engine.load(args.dir)
    key = ctx.index.resolve(args.capture)
    if key is None:
        print("capture not found under the evidence folder: %s" % args.capture, file=sys.stderr)
        return 2
    if key in ctx.index.notes:
        print("%s is a note that was typed in, not a capture" % key, file=sys.stderr)
        return 2
    exchanges = ctx.index.effective(key)
    if not exchanges:
        print("no HTTP exchange could be read from %s" % key, file=sys.stderr)
        return 2
    if args.exchange:
        if not 1 <= args.exchange <= len(exchanges):
            print("%s holds %d exchange(s)" % (key, len(exchanges)), file=sys.stderr)
            return 2
        exchanges = [exchanges[args.exchange - 1]]
    sys.stdout.write("\n".join(e.as_text(redact=not args.raw) for e in exchanges))
    return 0


def cmd_list(args):
    ctx = engine.load(args.dir)
    rows = [e for e in ctx.index.exchanges
            if (not args.method or e.method == args.method.upper())
            and (not args.path or args.path in e.target)
            and (not args.status or e.status == args.status)]
    for e in rows:
        print("%-7s %-50s %s  %s" % (e.method or "-", e.target[:50] or "-", e.status if e.status is not None else "---", e.label()))
    print("%d exchange(s)" % len(rows))
    unread = sorted(k for k, i in ctx.index.files.items()
                    if not i.get("exchanges") and not i.get("paired_with") and not i.get("note"))
    for key in unread:
        print("not read as HTTP: %s (%s)" % (key, ctx.index.files[key].get("kind", "?")), file=sys.stderr)
    for name, why in ctx.index.skipped:
        print("left out: %s (%s)" % (name, why), file=sys.stderr)
    return 0


def cmd_surface(args):
    ctx = engine.load(args.dir)
    in_scope = (lambda h: match.host_in_scope(h, ctx.scope_hosts)) if ctx.scope_hosts else None
    seen = checks.observed_endpoints(ctx.index, in_scope)
    left_out = len(checks.observed_endpoints(ctx.index)) - len(seen)
    doc = {"endpoints": [{"method": m, "path": p.replace("{}", "{id}")} for (m, p) in sorted(seen)]}
    sys.stdout.write(json.dumps(doc, indent=2) + "\n")
    print("%d endpoint(s) seen in the evidence. This is a draft: the surface map should come from "
          "reconnaissance at the start of the test, not from what happened to be tested." % len(seen), file=sys.stderr)
    if left_out:
        print("%d more endpoint(s) were left out because their host is not in the scope in %s." % (
            left_out, engine.CONFIG_NAME), file=sys.stderr)
    return 0


def cmd_cvss(args):
    kind, calc = cvss.scores(args.vector)
    if kind is None or (kind != "4" and not calc):
        print("not a valid CVSS 2.0, 3.0 or 3.1 vector", file=sys.stderr)
        return 2
    if kind == "4":
        print("CVSS 4.0 vector recognised; scoring 4.0 is not built in")
        return 0
    for label, score in calc.items():
        print("%-13s %4.1f  %s" % (label, score, match.band(kind, score)))
    return 0


def cmd_rules(_args):
    for rid, (level, group, title) in RULES.items():
        print("%s  %-8s %-9s %s" % (rid, level, group, title))
    return 0


def cmd_explain(args):
    rid = args.rule.upper()
    if rid not in RULES:
        print("unknown rule %s; run 'byteproof rules' for the list" % rid, file=sys.stderr)
        return 2
    level, group, title = RULES[rid]
    print("%s  (%s, %s)\n%s\n\n%s" % (rid, level, group, title, EXPLAIN[rid]))
    return 0


def cmd_demo(args):
    from . import demo
    return demo.run(args.dir, keep=True)


def cmd_bench(args):
    from . import bench
    summary = bench.run(keep=args.keep, quiet=bool(args.json))
    if args.json:
        import json
        print(json.dumps(summary, indent=2))
    return 0 if summary["baseline"] == "PASS" else 1


def cmd_mcp(args):
    from . import mcp
    return mcp.serve(args.dir)


def cmd_lab(args):
    from .lab import export, serve
    if args.action == "export":
        for name in export.write(args.dir or "byteproof-lab", truth=args.truth, hardened=args.hardened):
            print("wrote %s" % name)
        return 0
    import time
    server, base = serve(port=args.port, hardened=args.hardened, log_path=args.log)
    print("lab (%s build) at %s   Ctrl+C to stop" % ("hardened" if args.hardened else "faulty", base))
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        server.shutdown()
    return 0


def cmd_harness(args):
    from . import harness
    from .harness import score
    if args.action == "mcp":
        from .harness import agent
        return agent.serve(args.dir or ".", args.base, sample=args.sample)
    if args.action == "daemon":
        from .harness import agent
        return agent.daemon(args.dir or ".", args.base, port=args.door_port, sample=args.sample)
    if args.action == "call":
        from .harness import agent
        return agent.call(args.dir, args.truth or "{}", port=args.door_port)
    if args.action == "cheat":
        from .harness import cheats
        rows = cheats.play()
        print(json.dumps(rows, indent=2) if args.json else cheats.text(rows))
        return 0 if all(r["stopped"] for r in rows) else 1
    if args.action == "writeup":
        from .harness import Door, Store, writeup
        folder = Path(args.dir or ".")
        surface = json.loads((folder / "surface.json").read_text(encoding="utf-8"))
        policy = json.loads((folder / "policy.json").read_text(encoding="utf-8"))
        from .harness.door import KeyMissing
        store = Store(folder / "record.sqlite3")
        try:
            # Write up only against the surface and policy this record was built with. The connector
            # records that handout's hash when the record is first opened; if it is present and does
            # not match the files handed here, these are the wrong files and the page is refused. (A
            # record built straight through the door records no hash; its per-run seals and the
            # per-case handout check in build() still apply.)
            import hashlib
            mark = hashlib.sha256((folder / "surface.json").read_bytes() + b"\n" + (folder / "policy.json").read_bytes()).hexdigest()
            if store.meta("handout") not in (None, mark):
                raise writeup.NotSound("the surface or policy handed to the write-up is not the one this record was built with")
            door = Door(store, args.base, folder / "evidence", surface, policy)
            out = writeup.write(store, door, folder / "report.md")
        except (writeup.NotSound, KeyMissing) as exc:
            print("refused: %s" % exc, file=sys.stderr)
            return 1
        finally:
            store.close()
        print("wrote %s" % out)
        return 0
    if args.action == "audit":
        from .harness import audit
        ledger = json.loads(Path(args.dir).read_text(encoding="utf-8"))
        truth = json.loads(Path(args.truth).read_text(encoding="utf-8"))
        log = [json.loads(x) for x in Path(args.log).read_text(encoding="utf-8").splitlines() if x.strip()] if args.log else None
        a = audit.audit(ledger, truth, log)
        print(json.dumps(a, indent=2) if args.json else audit.text(a))
        return 0
    if args.action == "score":
        results = json.loads(Path(args.dir).read_text(encoding="utf-8"))
        truth = json.loads(Path(args.truth).read_text(encoding="utf-8"))
        s = score.score(results, truth)
        print(json.dumps(s, indent=2) if args.json else score.table([("this tester", s)]))
        return 0
    out, full = {}, {}
    for hardened in (False, True):
        build = "hardened twin" if hardened else "faulty build"
        r = harness.run_lab(hardened=hardened, workdir=(Path(args.keep) / build.replace(" ", "-")) if args.keep else None)
        full[build] = r
        out[build] = {k: {"score": r[k]["score"], "requests": r[k]["requests"]} for k in ("harness", "status_only")}
        if not args.json:
            print("\nLab, %s" % build)
            print(score.table([("with the harness", r["harness"]["score"]), ("status line only", r["status_only"]["score"])]))
            print("requests sent".ljust(34) + str(r["harness"]["requests"]).rjust(18) + str(r["status_only"]["requests"]).rjust(18))
    if args.page:
        from .harness import cheats, page
        from .lab import model
        from .lab.export import surface as lab_surface
        live = json.loads(Path(args.live).read_text(encoding="utf-8")) if args.live else None
        text = page.build(full["faulty build"], full["hardened twin"], model.truth_table(), lab_surface(), cheats.play(), live)
        Path(args.page).write_text(text, encoding="utf-8", newline="\n")
    if args.json:
        print(json.dumps(out, indent=2))
    else:
        print("\nThe lab and both testers ship together, so this shows what the lab can tell apart.\n"
              "It is not a measurement of any other tool.")
        if args.page:
            print("\nwrote the page: %s" % args.page)
    return 0


def build_parser():
    p = argparse.ArgumentParser(
        prog="byteproof", formatter_class=argparse.RawDescriptionHelpFormatter, epilog=EPILOG,
        description="Check security findings and reports against the captured evidence.")
    p.add_argument("--version", action="version", version="byteproof " + __version__)
    sub = p.add_subparsers(dest="cmd", metavar="command")

    def out_opts(s):
        s.add_argument("-f", "--format", choices=sorted(render.FORMATS), default="text")
        s.add_argument("-o", "--out", help="write the result to a file")
        s.add_argument("--strict", action="store_true", help="treat warnings as blockers")

    s = sub.add_parser("check", help="run every check on an engagement folder")
    s.add_argument("dir", nargs="?", default=".")
    s.add_argument("--only", help="comma separated groups: " + ", ".join(GROUPS))
    s.add_argument("--record", help="also write the full verdict record as JSON to this file")
    s.add_argument("--expect-head", metavar="HASH",
                   help="the ledger head you recorded after sealing; a different ledger is a blocker")
    out_opts(s)
    s.set_defaults(func=cmd_check)

    s = sub.add_parser("report", help="check one report against one evidence folder")
    s.add_argument("report", help="report file: .md, .txt, .html, .docx or .pdf")
    s.add_argument("-e", "--evidence", required=True, help="folder that holds the captures")
    out_opts(s)
    s.set_defaults(func=cmd_report)

    s = sub.add_parser("init", help="create an engagement folder")
    s.add_argument("dir")
    s.set_defaults(func=cmd_init)

    s = sub.add_parser("seal", help="record a hash for every evidence file in the ledger")
    s.add_argument("dir", nargs="?", default=".")
    s.add_argument("--accept-changes", action="store_true",
                   help="record a changed file as a replacement instead of refusing it")
    s.set_defaults(func=cmd_seal)

    s = sub.add_parser("quote", help="print a capture exactly as recorded, secrets masked")
    s.add_argument("dir")
    s.add_argument("capture")
    s.add_argument("-n", "--exchange", type=int, help="which exchange in the file, counted from 1")
    s.add_argument("--raw", action="store_true", help="do not mask credentials")
    s.set_defaults(func=cmd_quote)

    s = sub.add_parser("list", help="list the requests found in the evidence")
    s.add_argument("dir", nargs="?", default=".")
    s.add_argument("--method")
    s.add_argument("--path", help="text the target must contain")
    s.add_argument("--status", type=int)
    s.set_defaults(func=cmd_list)

    s = sub.add_parser("surface", help="print the endpoints seen in the evidence as a draft surface map")
    s.add_argument("dir", nargs="?", default=".")
    s.set_defaults(func=cmd_surface)

    s = sub.add_parser("cvss", help="score a CVSS 2.0, 3.0 or 3.1 vector")
    s.add_argument("vector")
    s.set_defaults(func=cmd_cvss)

    s = sub.add_parser("rules", help="list every rule")
    s.set_defaults(func=cmd_rules)

    s = sub.add_parser("explain", help="explain one rule")
    s.add_argument("rule")
    s.set_defaults(func=cmd_explain)

    s = sub.add_parser("demo", help="write a small synthetic engagement and check it")
    s.add_argument("dir", nargs="?", default="byteproof-demo")
    s.set_defaults(func=cmd_demo)

    s = sub.add_parser("bench", help="plant known false statements one at a time and count how many are caught")
    s.add_argument("--keep", metavar="DIR", help="keep every changed copy in this folder")
    s.add_argument("--json", action="store_true", help="print the result as JSON")
    s.set_defaults(func=cmd_bench)

    s = sub.add_parser("mcp", help="serve the checks to an AI agent over the Model Context Protocol")
    s.add_argument("dir", nargs="?", default=".")
    s.set_defaults(func=cmd_mcp)
    s = sub.add_parser("lab", help="a small API with a known answer sheet, to test access control testers on")
    s.add_argument("action", choices=["serve", "export"])
    s.add_argument("dir", nargs="?", help="export: the folder to write surface.json and policy.json to")
    s.add_argument("--port", type=int, default=8791)
    s.add_argument("--hardened", action="store_true", help="the build with no planted faults")
    s.add_argument("--truth", action="store_true", help="export: also write the answer sheet (never give it to the tester)")
    s.add_argument("--log", metavar="FILE", help="serve: write every request the lab receives to this file, for the audit")
    s.set_defaults(func=cmd_lab)

    s = sub.add_parser("harness", help="test access control through one door, with the verdict computed from captures")
    s.add_argument("action", choices=["demo", "score", "audit", "cheat", "writeup", "mcp", "daemon", "call"])
    s.add_argument("dir", nargs="?", help="score: the results file. mcp: the folder with surface.json and policy.json")
    s.add_argument("truth", nargs="?", help="score: the answer sheet")
    s.add_argument("--base", default="http://127.0.0.1:8791", help="mcp: where the lab is running")
    s.add_argument("--sample", type=int, default=0, metavar="N", help="mcp, daemon: plan a fixed sample of N cases, not all")
    s.add_argument("--log", metavar="FILE", help="audit: the request log the lab wrote")
    s.add_argument("--door-port", type=int, default=8792, help="daemon, call: the local port of the open door")
    s.add_argument("--keep", metavar="DIR", help="demo: keep the records and captures in this folder")
    s.add_argument("--page", metavar="FILE", help="demo: also write the result as one page to open in a browser")
    s.add_argument("--live", metavar="FILE", help="demo: rows about runs by a real agent, to show on the page")
    s.add_argument("--json", action="store_true")
    s.set_defaults(func=cmd_harness)
    return p


def main(argv=None):
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        except (ValueError, OSError):
            pass
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "func", None):
        parser.print_help()
        return 2
    try:
        return args.func(args)
    except (OSError, ValueError) as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2
    except Exception as exc:  # an input this tool did not foresee: say so plainly, exit as unreadable input
        if os.environ.get("BYTEPROOF_DEBUG"):
            raise
        print("error: the input could not be processed (%s: %s). Set BYTEPROOF_DEBUG=1 for the trace and "
              "please report it." % (type(exc).__name__, exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
