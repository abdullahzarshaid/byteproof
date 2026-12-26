"""Regenerate docs/RULES.md, docs/demo.svg and docs/referee.svg from the code. Run from the repository root."""
import html
import io
import sys
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from byteproof import cli  # noqa: E402
from byteproof.rules import EXPLAIN, GROUPS, RULES  # noqa: E402

TITLES = {
    "integrity": "Integrity of the evidence", "findings": "Findings against the evidence",
    "report": "The report against the evidence", "coverage": "Coverage against the surface map",
    "scoring": "Scoring", "scope": "Scope", "secrets": "Secrets",
}


def rules_md():
    out = ["# Rules", "",
           "Every result carries one of these identifiers. A blocker fails the verdict, a warning is a place",
           "where a person should look, and an info line states what was or was not checked.",
           "`byteproof explain BP302` prints the same text at the command line.", ""]
    for group in GROUPS:
        out += ["## %s" % TITLES[group], "", "| Rule | Level | What it means | What to do |", "|---|---|---|---|"]
        for rid, (level, grp, title) in RULES.items():
            if grp == group:
                out.append("| %s | %s | %s | %s |" % (rid, level, title, EXPLAIN[rid].replace("|", "\\|")))
        out.append("")
    return "\n".join(out)


def demo_svg():
    buf = io.StringIO()
    with redirect_stdout(buf):
        cli.main(["report", str(ROOT / "examples/quick/report.md"), "-e", str(ROOT / "examples/quick/evidence")])
    lines = ["$ byteproof report report.md -e evidence/", ""] + buf.getvalue().rstrip("\n").split("\n")
    lines = lines[:lines.index("Checked      report, secrets") + 1] if "Checked      report, secrets" in lines else lines
    width, line_h, pad = 940, 20, 22
    height = pad * 2 + 30 + line_h * len(lines)
    colour = {"FAIL": "#ff6b6b", "PASS": "#69db7c", "BLOCKERS": "#ff6b6b", "$": "#8ab4f8"}
    out = ['<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" viewBox="0 0 %d %d" role="img" '
           'aria-label="Terminal output of byteproof report: FAIL with two blockers, BP302 and BP305">' % (width, height, width, height),
           '<rect width="100%" height="100%" rx="10" fill="#0d1117"/>',
           '<circle cx="24" cy="20" r="6" fill="#ff5f56"/><circle cx="44" cy="20" r="6" fill="#ffbd2e"/>'
           '<circle cx="64" cy="20" r="6" fill="#27c93f"/>',
           '<g font-family="ui-monospace,SFMono-Regular,Menlo,Consolas,monospace" font-size="14" fill="#c9d1d9" xml:space="preserve">']
    for i, line in enumerate(lines):
        fill = ""
        first = line.split(" ")[0] if line.strip() else ""
        if first in colour:
            fill = ' fill="%s" font-weight="bold"' % colour[first]
        elif line.strip().startswith("BP"):
            fill = ' fill="#ffa94d"'
        out.append('<text x="%d" y="%d"%s>%s</text>' % (pad, pad + 40 + i * line_h, fill, html.escape(line)))
    out += ["</g>", "</svg>"]
    return "\n".join(out) + "\n"


def benchmark_md():
    from byteproof import bench
    summary = bench.run(quiet=True)
    out = ["# Fabrication benchmark", "",
           "`byteproof bench` writes a clean synthetic engagement, changes it in one place at a time, and checks",
           "each changed copy. Every change is a false statement of a kind that turns up in real reports: a status",
           "code, a digit in a response, a count, a retest, a coverage row, a byte of a capture.", "",
           "Result for this version: **%d cases, %d blocked, %d flagged with a warning, %d missed.**" % (
               summary["cases"], summary["blocked"], summary["flagged"], summary["missed"]), "",
           "Read this number for what it is. The cases are made from this project's own demonstration, so it",
           "measures what the checks cover and guards against regressions. It is not an independent evaluation,",
           "and it says nothing about reports whose layout the reader cannot parse. The missed cases are kept in",
           "the list on purpose: they are the limits stated in the README.", "",
           "| # | Class | False statement planted | Outcome | Rules |", "|---|---|---|---|---|"]
    for r in summary["rows"]:
        out.append("| %d | %s | %s | %s | %s |" % (r["n"], r["class"], r["case"], r["outcome"], " ".join(r["rules"])))
    out += ["", "Run it yourself: `byteproof bench`. Keep the changed copies with `byteproof bench --keep DIR`.", ""]
    return "\n".join(out), summary


if __name__ == "__main__":
    (ROOT / "docs").mkdir(exist_ok=True)
    (ROOT / "docs/RULES.md").write_text(rules_md(), encoding="utf-8", newline="\n")
    (ROOT / "docs/demo.svg").write_text(demo_svg(), encoding="utf-8", newline="\n")
    from byteproof import harness
    from byteproof.harness import page
    from byteproof.lab import model
    from byteproof.lab.export import surface
    (ROOT / "docs/referee.svg").write_text(page.picture(harness.run_lab(), model.truth_table(), surface()),
                                           encoding="utf-8", newline="\n")
    text, summary = benchmark_md()
    (ROOT / "docs/BENCHMARK.md").write_text(text, encoding="utf-8", newline="\n")
    print("wrote docs/RULES.md, docs/demo.svg and docs/BENCHMARK.md (%d cases, %d blocked, %d flagged, %d missed; %d rules)" % (
        summary["cases"], summary["blocked"], summary["flagged"], summary["missed"], len(RULES)))
