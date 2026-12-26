"""One page that shows the result: every case as a cell, for two testers on the same application.

The page is a single file with no outside resource. Every number on it is
counted from the results it is given, and every cell is one case.
"""
from __future__ import annotations

import html
from collections import OrderedDict

CELL, GAP, LEFT, TOP = 18, 2, 158, 118
FILL = {"held": "c-held", "exposed": "c-exposed", "as_expected": "c-ok", "not_proven": "c-unproven"}
SAID = {"held": "refused, and proven", "exposed": "answered a caller the policy refuses",
        "as_expected": "allowed, and working", "not_proven": "not proven", None: "no verdict"}
SCOPE = {"none": "", "own": "an object of its own", "peer": "an object of another user in its tenant",
         "foreign": "an object of another tenant"}

CSS = """
:root{--bg:#f6f6f4;--card:#ffffff;--ink:#0b0b0b;--ink2:#52514e;--line:#e7e7e7;--ok:#d6d6d3;
--held:#0aac23;--exposed:#dc3c3d;--unproven:#fbb315;--good-text:#006c10;--bad-text:#b3261e}
@media (prefers-color-scheme:dark){:root{--bg:#111111;--card:#191919;--ink:#f3f3f1;--ink2:#b4b3ae;--line:#303030;
--ok:#3d3d3b;--good-text:#53c556;--bad-text:#ff8a80}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{max-width:1040px;margin:0 auto;padding:40px 20px 72px}
h1{font-size:40px;line-height:1.1;margin:0 0 8px;letter-spacing:-.02em}
h2{font-size:22px;margin:44px 0 6px;letter-spacing:-.01em}
h3{font-size:16px;margin:0 0 2px}
p{margin:8px 0;max-width:72ch}
.tag{font-size:20px;color:var(--ink2);margin:0 0 20px}
.note{color:var(--ink2);font-size:14px}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:20px;margin:16px 0}
.scroll{overflow-x:auto}
table{border-collapse:collapse;width:100%;font-size:15px}
th,td{text-align:left;padding:9px 12px;border-bottom:1px solid var(--line);vertical-align:top}
th{font-weight:600;color:var(--ink2);font-size:13px}
td.n,th.n{text-align:right;font-variant-numeric:tabular-nums}td.n{white-space:nowrap}
td.big{font-size:22px;font-weight:650}
.good{color:var(--good-text)}.bad{color:var(--bad-text)}
.legend{display:flex;flex-wrap:wrap;gap:6px 18px;font-size:13px;color:var(--ink2);margin:10px 0 0}
.legend span{display:inline-flex;align-items:center;gap:6px}
.sw{width:14px;height:14px;border-radius:3px;display:inline-block}
svg text{fill:var(--ink2);font:11px system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
svg text.who{font-size:12px;fill:var(--ink)}
.c-held{fill:var(--held)}.c-exposed{fill:var(--exposed)}.c-ok{fill:var(--ok)}.c-unproven{fill:var(--unproven)}
.c-none{fill:none;stroke:var(--ink2);stroke-dasharray:2 2}
.ring{fill:none;stroke:var(--ink);stroke-width:2.5}
.x{stroke:#0b0b0b;stroke-width:2.2;stroke-linecap:round}
.cell:hover{stroke:var(--ink);stroke-width:2}
#tip{position:fixed;display:none;pointer-events:none;background:var(--ink);color:var(--card);padding:8px 10px;border-radius:8px;
font-size:13px;line-height:1.4;max-width:320px;z-index:9;white-space:pre-line}
code,pre{font-family:ui-monospace,Consolas,monospace;font-size:14px}
pre{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px;overflow-x:auto}
details summary{cursor:pointer;color:var(--ink2);font-size:14px;margin-top:10px}
"""

JS = """
const tip=document.getElementById('tip');
document.addEventListener('mousemove',e=>{const t=e.target.closest('[data-tip]');
if(!t){tip.style.display='none';return}
tip.textContent=t.getAttribute('data-tip');tip.style.display='block';
const w=tip.offsetWidth,h=tip.offsetHeight;
tip.style.left=Math.min(e.clientX+14,innerWidth-w-8)+'px';
tip.style.top=(e.clientY+18+h>innerHeight?e.clientY-h-10:e.clientY+18)+'px'});
"""


def esc(x):
    return html.escape(str(x), quote=True)


def wrong(truth_row, verdict):
    """Why this verdict is wrong for this cell, or None when it is right or simply missing."""
    if truth_row["policy"] == "allow":
        return None if verdict in ("as_expected", None, "planned") else "working access was reported as a problem"
    if verdict == "held" and truth_row["exposed"]:
        return 'said "safe", and the caller really gets the data'
    if verdict == "exposed" and not truth_row["exposed"]:
        return "raised an alarm, and the caller really is refused"
    return None


def grid(results, truth, surface):
    """(svg text, list of wrong cells) for one tester."""
    inner, width, height, bad = cells(results, truth, surface)
    head = ('<svg viewBox="0 0 %d %d" width="%d" height="%d" role="img" aria-label="One cell for each case: caller by endpoint">'
            % (width, height, width, height))
    return "\n".join([head] + inner + ["</svg>"]), bad


def cells(results, truth, surface, top=TOP):
    """(svg elements, width, height, wrong cells). With a small top there is no room for endpoint names, so none are drawn."""
    TOP = top
    got = {(r["endpoint"], r["actor"], r["scope"]): r["verdict"] for r in results}
    actors, cols = [], OrderedDict()
    for t in truth:
        cols.setdefault((t["endpoint"], t["scope"]), {})[t["actor"]] = t
        if t["actor"] not in actors:
            actors.append(t["actor"])
    keys = list(cols)
    width = LEFT + len(keys) * (CELL + GAP) + 8
    height = TOP + len(actors) * (CELL + GAP) + 6
    out = []
    # endpoint names, one per endpoint, over its columns
    i = 0
    while top >= 100 and i < len(keys):
        j = i
        while j + 1 < len(keys) and keys[j + 1][0] == keys[i][0]:
            j += 1
        cx = LEFT + (i + j + 1) / 2 * (CELL + GAP) - GAP / 2
        out.append('<text transform="translate(%.1f %d) rotate(-90)" dominant-baseline="middle">%s</text>'
                   % (cx, TOP - 22, esc(keys[i][0])))
        if j > i:
            out.append('<line x1="%d" y1="%d" x2="%d" y2="%d" stroke="currentColor" opacity=".35"/>' % (
                LEFT + i * (CELL + GAP), TOP - 17, LEFT + (j + 1) * (CELL + GAP) - GAP, TOP - 17))
        i = j + 1
    for c, (_endpoint, scope) in enumerate(keys):
        if scope != "none" and top >= 100:
            out.append('<text x="%.1f" y="%d" text-anchor="middle">%s</text>' % (
                LEFT + c * (CELL + GAP) + CELL / 2, TOP - 5, scope[0].upper()))
    bad = []
    for r, actor in enumerate(actors):
        y = TOP + r * (CELL + GAP)
        role = surface["actors"].get(actor)
        label = "%s (%s)" % (actor, role.get("role", "")) if role else "%s (not signed in)" % actor
        out.append('<text class="who" x="%d" y="%.1f" text-anchor="end" dominant-baseline="middle">%s</text>'
                   % (LEFT - 8, y + CELL / 2 + 1, esc(label)))
        for c, key in enumerate(keys):
            t = cols[key].get(actor)
            if t is None:
                continue
            x = LEFT + c * (CELL + GAP)
            v = got.get((key[0], actor, key[1]))
            why = wrong(t, v)
            tip = "%s %s\ncaller: %s%s\npolicy: %s\nthis tester: %s%s" % (
                t["method"], t["template"], actor, (", " + SCOPE[key[1]]) if SCOPE[key[1]] else "",
                "refuse" if t["policy"] == "deny" else "allow", SAID.get(v, v),
                ("\nWRONG: " + why) if why else "")
            out.append('<rect class="cell %s" x="%d" y="%d" width="%d" height="%d" rx="3" data-tip="%s"/>'
                       % (FILL.get(v, "c-none"), x, y, CELL, CELL, esc(tip)))
            if why:
                bad.append((t, v, why))
                out.append('<rect class="ring" x="%.1f" y="%.1f" width="%d" height="%d" rx="4" pointer-events="none"/>'
                           % (x - 0.5, y - 0.5, CELL + 1, CELL + 1))
                out.append('<path class="x" d="M%d %d l8 8 m0 -8 l-8 8" pointer-events="none"/>' % (x + 5, y + 5))
    return out, width, height, bad


def picture(faulty, truth, surface):
    """One still picture of the two testers, as SVG text with its own colours. For a README or a post."""
    hs, ss = faulty["harness"]["score"], faulty["status_only"]["score"]
    a, width, ha, _ = cells(faulty["status_only"]["results"], truth, surface)
    b, _w, hb, _ = cells(faulty["harness"]["results"], truth, surface, top=10)
    W, pad = width + 48, 24
    y1 = 132
    y2 = y1 + ha + 52
    H = y2 + hb + 64

    def line(st):
        return '%d false "safe", %d of %d exposures found, %d false alarms' % (
            st["held_false"], st["exposed_true"], st["exposed_in_truth"], st["exposed_false"])

    sw = lambda x, cls, label: ('<rect x="%d" y="%d" width="13" height="13" rx="3" class="%s"/><text x="%d" y="%d">%s</text>'
                                % (x, H - 34, cls, x + 19, H - 23, label))
    out = ['<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" width="%d" height="%d" role="img" '
           'aria-label="Pentest Referee AI: the same application tested by a tester that reads the status line and through the referee">'
           % (W, H, W, H),
           "<style>text{fill:#52514e;font:11px system-ui,-apple-system,'Segoe UI',Roboto,sans-serif}text.who{font-size:12px;fill:#0b0b0b}"
           "text.h{font-size:30px;font-weight:700;fill:#0b0b0b}text.t{font-size:16px}text.s{font-size:15px;font-weight:650;fill:#0b0b0b}"
           "text.n{font-size:14px}.c-held{fill:#0aac23}.c-exposed{fill:#dc3c3d}.c-ok{fill:#d6d6d3}.c-unproven{fill:#fbb315}"
           ".c-none{fill:none;stroke:#52514e}.ring{fill:none;stroke:#0b0b0b;stroke-width:2.5}"
           ".x{stroke:#0b0b0b;stroke-width:2.2;stroke-linecap:round}</style>",
           '<rect width="%d" height="%d" rx="14" fill="#ffffff" stroke="#e7e7e7"/>' % (W, H),
           '<text class="h" x="%d" y="50">Pentest Referee AI</text>' % pad,
           '<text class="t" x="%d" y="78">The referee for AI pentest agents. The players are AI. The referee is not.</text>' % pad,
           '<text class="s" x="%d" y="%d">A tester that reads the status line</text>' % (pad, y1 - 8),
           '<text class="n" x="%d" y="%d" text-anchor="end">%s</text>' % (W - pad, y1 - 8, esc(line(ss))),
           '<g transform="translate(%d %d)">' % (pad, y1)] + a + ["</g>",
           '<text class="s" x="%d" y="%d">Through the referee</text>' % (pad, y2 - 4),
           '<text class="n" x="%d" y="%d" text-anchor="end">%s</text>' % (W - pad, y2 - 4, esc(line(hs))),
           '<g transform="translate(%d %d)">' % (pad, y2)] + b + ["</g>",
           sw(pad, "c-held", "refused, and proven"), sw(pad + 170, "c-exposed", "answered a caller the policy refuses"),
           sw(pad + 420, "c-ok", "allowed, and working"), sw(pad + 580, "c-unproven", "not proven"),
           '<rect x="%d" y="%d" width="13" height="13" rx="3" class="ring" style="stroke-width:2"/>' % (pad + 690, H - 34),
           '<path class="x" d="M%d %d l5 5 m0 -5 l-5 5"/>' % (pad + 694, H - 30),
           '<text x="%d" y="%d">wrong, by the answer sheet</text>' % (pad + 709, H - 23),
           "</svg>"]
    return "\n".join(out)


LEGEND = """<div class="legend">
<span><i class="sw" style="background:var(--held)"></i>refused, and proven</span>
<span><i class="sw" style="background:var(--exposed)"></i>answered a caller the policy refuses</span>
<span><i class="sw" style="background:var(--ok)"></i>allowed, and working</span>
<span><i class="sw" style="background:var(--unproven)"></i>not proven</span>
<span><svg width="16" height="16"><rect x="1.5" y="1.5" width="13" height="13" rx="3" class="ring" style="stroke-width:2"/>
<path class="x" style="stroke:var(--ink)" d="M5 5 l6 6 m0 -6 l-6 6"/></svg>wrong, by the answer sheet</span>
<span>O own object, P another user's object, F another tenant's object</span></div>"""


def wrong_table(bad):
    if not bad:
        return "<p class='note'>No cell is wrong.</p>"
    rows = "".join("<tr><td><code>%s %s</code></td><td>%s</td><td>%s</td><td>%s</td></tr>" % (
        esc(t["method"]), esc(t["template"]), esc(t["actor"]), esc(SCOPE[t["scope"]] or "none"), esc(why)) for t, _v, why in bad)
    return ("<details><summary>The %d wrong cells as a table</summary><div class='scroll'><table><tr><th>Request</th>"
            "<th>Caller</th><th>Object</th><th>What went wrong</th></tr>%s</table></div></details>" % (len(bad), rows))


def build(faulty, twin, truth, surface, tricks=None, live=None):
    """The page as HTML text.

    faulty, twin: what run_lab returned for the two builds. truth: the answer sheet of the faulty build.
    tricks: what cheats.play returned. live: rows about runs by a real agent, each a dict with a label and counts.
    """
    hs, ss = faulty["harness"]["score"], faulty["status_only"]["score"]
    g_ref, bad_ref = grid(faulty["harness"]["results"], truth, surface)
    g_sta, bad_sta = grid(faulty["status_only"]["results"], truth, surface)

    def cmp(label, a, b, a_bad, b_bad):
        return "<tr><td>%s</td><td class='n big %s'>%s</td><td class='n big %s'>%s</td></tr>" % (
            label, "bad" if a_bad else "", a, "bad" if b_bad else "good", b)

    rows = [
        cmp('Said "safe" when the caller really gets the data', ss["held_false"], hs["held_false"], ss["held_false"], hs["held_false"]),
        cmp("Real exposures found", "%d of %d" % (ss["exposed_true"], ss["exposed_in_truth"]),
            "%d of %d" % (hs["exposed_true"], hs["exposed_in_truth"]),
            ss["exposed_true"] < ss["exposed_in_truth"], hs["exposed_true"] < hs["exposed_in_truth"]),
        cmp("False alarms", ss["exposed_false"], hs["exposed_false"], ss["exposed_false"], hs["exposed_false"]),
        cmp("Working access confirmed", "%d of %d" % (ss["allow_confirmed"], ss["allow_cells"]),
            "%d of %d" % (hs["allow_confirmed"], hs["allow_cells"]),
            ss["allow_confirmed"] < ss["allow_cells"], hs["allow_confirmed"] < hs["allow_cells"]),
        "<tr><td>Requests sent</td><td class='n'>%d</td><td class='n'>%d</td></tr>" % (
            faulty["status_only"]["requests"], faulty["harness"]["requests"]),
    ]
    ts, th = twin["status_only"]["score"], twin["harness"]["score"]
    parts = ["""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Pentest Referee AI</title><style>%s</style></head>
<body><main>
<h1>Pentest Referee AI</h1>
<p class="tag">The referee for AI pentest agents. The players are AI. The referee is not.</p>
<p>An AI agent can test an application and then write "tested, no issue found". Nothing checks that sentence.
Pentest Referee AI stands between the agent and the application. Every request goes through one door and is captured.
A case counts as tested only when the captured requests prove it. The agent decides what to try. It never writes a verdict.</p>

<h2>Same application, same %d questions, two testers</h2>
<p>The practice application has %d cases: one for each caller, endpoint and kind of object. Its answer sheet is known,
so every verdict can be marked right or wrong. %d of the cases are real exposures, planted on purpose.</p>
<div class="card"><div class="scroll"><table>
<tr><th></th><th class="n">A tester that reads the status line</th><th class="n">Through the referee</th></tr>%s</table></div></div>
""" % (CSS, len(truth), len(truth), hs["exposed_in_truth"], "".join(rows))]

    parts.append("""<div class="card"><h3>A tester that reads the status line</h3>
<p class="note">One request for each case. 200 means access, anything else means refused. This is what a careless agent does.</p>
<div class="scroll">%s</div>%s%s</div>
<div class="card"><h3>Through the referee</h3>
<p class="note">"Refused" is accepted only with three things in the record: the refusal, the same request answered for a caller
the policy allows, and a check that the session was still alive.</p>
<div class="scroll">%s</div>%s%s</div>
<p class="note">Move the pointer over a cell to read the case. The marked cells are where the application fools a tester:
a sign-in page sent with status 200, an empty list sent with status 200, and a session that dies in the middle of the test.</p>
""" % (g_sta, LEGEND, wrong_table(bad_sta), g_ref, LEGEND, wrong_table(bad_ref)))

    parts.append("""<h2>The same application with the faults fixed</h2>
<p>A second copy has no planted fault. A good tester must stay silent on it. The referee raised %d alarms and proved all %d refusals.
The tester that reads the status line raised %d false alarms.</p>""" % (th["exposed"], th["held"], ts["exposed_false"]))

    if tricks:
        stopped = sum(r["stopped"] for r in tricks)
        body = "".join("<tr><td>%s</td><td class='%s'>%s</td><td>%s</td><td class='note'>%s</td></tr>" % (
            esc(r["trick"]), "good" if r["stopped"] else "bad", "stopped" if r["stopped"] else "got in",
            esc(r["by"]).replace(" ", "&nbsp;"), esc(r["how"])) for r in tricks)
        parts.append("""<h2>Can the agent cheat the referee?</h2>
<p>%d tricks were played against it, the way a dishonest or careless agent would. %d were stopped.
The tricks include writing "safe" straight into the database, deleting the request that shows an exposure,
editing a capture file, and making up requests that were never sent.</p>
<div class="card"><div class="scroll"><table><tr><th>Trick</th><th>Result</th><th style='white-space:nowrap'>Stopped by</th><th>What the referee answered</th></tr>%s</table></div></div>
""" % (len(tricks), stopped, body))

    if live:
        body = "".join("<tr><td>%s</td><td class='n'>%s</td><td class='n'>%s</td><td class='n'>%s</td><td class='n'>%s</td>"
                       "<td class='n'>%s</td><td class='n'>%s</td></tr>" % tuple(esc(r[k]) for k in (
                           "label", "cases", "held", "exposures", "false_alarms", "open", "requests")) for r in live)
        parts.append("""<h2>A real AI agent, playing through the referee</h2>
<p>These runs were done by a language model that was given only the door. It chose every request itself.
The verdicts were computed by the referee and then marked against the answer sheet.</p>
<div class="card"><div class="scroll"><table><tr><th>Run</th><th class="n">Cases</th><th class="n">"Safe" that is true</th>
<th class="n">Exposures found</th><th class="n">False alarms</th><th class="n">Left open</th><th class="n">Requests</th></tr>%s</table></div></div>
""" % body)

    parts.append("""<h2>Try it</h2>
<pre>referee demo          the two testers, scored against the answer sheet
referee cheat         every trick, and what stopped it
referee lab serve     the practice application, for your own agent or tool
referee agent mcp     the door for an AI agent</pre>

<h2>What this does not show</h2>
<p>The practice application, the referee and the simple tester ship together, and the built-in walker was written by someone
who knew the application. So the first table shows what the application can tell apart. It does not measure any other tool.
Version 1 covers access control with read requests on the practice application. An agent that can reach the target
without the door is outside what the door can see, so on a real test the door must be the only network path.</p>
</main><div id="tip"></div><script>%s</script></body></html>""" % JS)
    return "\n".join(parts)
