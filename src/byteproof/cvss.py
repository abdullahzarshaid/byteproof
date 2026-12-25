"""CVSS base and temporal score calculation for versions 2.0, 3.0 and 3.1.

Standard library only. The equations follow the FIRST specifications.
Version 4.0 vectors are recognised but not scored here.
"""
import math
import re

PAIR = re.compile(r"([A-Za-z]{1,3}):([A-Za-z])")

V3_BASE_KEYS = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
V2_BASE_KEYS = ("AV", "AC", "Au", "C", "I", "A")

_V3 = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "CIA": {"H": 0.56, "L": 0.22, "N": 0.0},
    "PR_U": {"N": 0.85, "L": 0.62, "H": 0.27},
    "PR_C": {"N": 0.85, "L": 0.68, "H": 0.5},
    "E": {"X": 1.0, "H": 1.0, "F": 0.97, "P": 0.94, "U": 0.91},
    "RL": {"X": 1.0, "U": 1.0, "W": 0.97, "T": 0.96, "O": 0.95},
    "RC": {"X": 1.0, "C": 1.0, "R": 0.96, "U": 0.92},
}

_V2 = {
    "AV": {"L": 0.395, "A": 0.646, "N": 1.0},
    "AC": {"H": 0.35, "M": 0.61, "L": 0.71},
    "Au": {"M": 0.45, "S": 0.56, "N": 0.704},
    "CIA": {"N": 0.0, "P": 0.275, "C": 0.660},
}


def roundup_31(value):
    """Roundup as defined in CVSS 3.1, Appendix A."""
    scaled = int(round(value * 100000))
    if scaled % 10000 == 0:
        return scaled / 100000.0
    return (math.floor(scaled / 10000) + 1) / 10.0


def roundup_30(value):
    """Round up to one decimal as CVSS 3.0 states it."""
    return math.ceil(value * 10) / 10.0


def parse(vector):
    """Return (kind, metrics) for a vector string, or (None, {}).

    kind is "2", "3" or "4". Metric names keep the case used in the standards.
    """
    metrics = {}
    for key, val in PAIR.findall(vector):
        name = "Au" if key.lower() == "au" else key.upper()
        if name in metrics:
            return None, {}
        metrics[name] = val.upper()
    if any(k in metrics for k in ("AT", "VC", "VI", "VA", "SC", "SI", "SA")):
        return "4", metrics
    if all(k in metrics for k in V3_BASE_KEYS):
        return "3", metrics
    if all(k in metrics for k in V2_BASE_KEYS):
        return "2", metrics
    return None, {}


def v3_scores(m):
    """Return the set of acceptable scores for a version 3 vector.

    Both the 3.0 and the 3.1 rounding are returned because many reports do not
    state the minor version. Temporal scores are added when temporal metrics
    are present. Returns {} when a metric value is not valid.
    """
    try:
        av = _V3["AV"][m["AV"]]
        ac = _V3["AC"][m["AC"]]
        ui = _V3["UI"][m["UI"]]
        changed = {"U": False, "C": True}[m["S"]]
        pr = (_V3["PR_C"] if changed else _V3["PR_U"])[m["PR"]]
        c, i, a = (_V3["CIA"][m[k]] for k in ("C", "I", "A"))
    except KeyError:
        return {}
    iss = 1 - (1 - c) * (1 - i) * (1 - a)
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
    expl = 8.22 * av * ac * pr * ui
    out = {}
    for name, rnd in (("3.1", roundup_31), ("3.0", roundup_30)):
        if impact <= 0:
            base = 0.0
        elif changed:
            base = rnd(min(1.08 * (impact + expl), 10))
        else:
            base = rnd(min(impact + expl, 10))
        out["base_" + name] = base
        try:
            t = _V3["E"][m.get("E", "X")] * _V3["RL"][m.get("RL", "X")] * _V3["RC"][m.get("RC", "X")]
        except KeyError:
            t = 1.0
        if any(k in m for k in ("E", "RL", "RC")):
            out["temporal_" + name] = rnd(base * t)
    return out


def v2_scores(m):
    """Return {"base_2.0": score} for a version 2 vector, or {}."""
    try:
        av = _V2["AV"][m["AV"]]
        ac = _V2["AC"][m["AC"]]
        au = _V2["Au"][m["Au"]]
        c, i, a = (_V2["CIA"][m[k]] for k in ("C", "I", "A"))
    except KeyError:
        return {}
    impact = 10.41 * (1 - (1 - c) * (1 - i) * (1 - a))
    expl = 20 * av * ac * au
    f = 0 if impact == 0 else 1.176
    return {"base_2.0": round((0.6 * impact + 0.4 * expl - 1.5) * f + 1e-9, 1)}


def scores(vector):
    """Return (kind, {label: score}) for any supported vector string."""
    kind, m = parse(vector)
    if kind == "3":
        return kind, v3_scores(m)
    if kind == "2":
        return kind, v2_scores(m)
    return kind, {}


def severity_v3(score):
    """Qualitative rating of a version 3 score."""
    if score == 0:
        return "None"
    if score < 4:
        return "Low"
    if score < 7:
        return "Medium"
    if score < 9:
        return "High"
    return "Critical"
