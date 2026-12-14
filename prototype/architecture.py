#!/usr/bin/env python3
"""Pipeline architecture figure for the proposal."""
import os
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "out", "architecture.png")
W, H = 3.45, 1.7
X = [0.05, 3.78, 7.5]
Y = [4.95, 2.6, 0.25]
NAVY = "#1F3864"
BOXES = {
    "sample":   (X[0], Y[0], "1. Sample", "strata by package reach\nseeded draw, 7+7+6\npinned release, cutoff", "#E8EEF7", NAVY, "-"),
    "resolve":  (X[1], Y[0], "2. Resolve", "npm / uv / cargo lockfile\npinned environment\nSyft -> CycloneDX 1.6", "#E8EEF7", NAVY, "-"),
    "validate": (X[2], Y[0], "3. Validate the graph", "entry-order check\nSyft vs native depth\ndeps.dev drift check", "#FCEFD6", "#B7791F", "-"),
    "guac":     (X[2], Y[1], "4. GUAC", "IsDependency (SBOM)\nHasSourceAt, CertifyVuln\nCertifyScorecard", "#E4F2E7", "#2F7D44", "-"),
    "query":    (X[1], Y[1], "5. Query", "GraphQL: one row per\nroot x package (purl)\ndepth, state, reason", "#E4F2E7", "#2F7D44", "-"),
    "analyze":  (X[0], Y[1], "6. Analyze", "Q1 gaps, Q2 risk + depth\nQ3 shared weak points\nranges, threshold grid", "#E8EEF7", NAVY, "-"),
    "gate":     (X[0], Y[2], "Disclosure gate", "public OSV advisories only\nanything new goes\nprivately to maintainers", "#FDE4E2", "#C0392B", "-"),
    "publish":  (X[1], Y[2], "7. Publish", "dataset (CDLA-Permissive)\nreport + help cards\nrerun guide", "#E8EEF7", NAVY, "-"),
    "shadow":   (X[2], Y[2], "Shadow path", "same joins, done directly\ndeps.dev, Scorecard, OSV\nsame pinned SBOMs", "#F2E9F7", "#7D3C98", "--"),
}
ARROWS = [  # from, to, label, dashed
    ("sample", "resolve", "", False), ("resolve", "validate", "", False),
    ("validate", "guac", "checked SBOMs", False), ("guac", "query", "", False),
    ("query", "analyze", "", False), ("analyze", "gate", "", False),
    ("gate", "publish", "", False), ("shadow", "guac", "compare every row", True),
]

def box(k):
    x, y = BOXES[k][:2]
    return x, y, W, H

def port(k, side):
    x, y, w, h = box(k)
    return {"r": (x + w, y + h / 2), "l": (x, y + h / 2), "t": (x + w / 2, y + h), "b": (x + w / 2, y)}[side]

def sides(a, b):
    ax_, ay = BOXES[a][:2]; bx, by = BOXES[b][:2]
    if abs(ay - by) < 0.01:
        return ("r", "l") if bx > ax_ else ("l", "r")
    return ("b", "t") if by < ay else ("t", "b")

fig, ax = plt.subplots(figsize=(11, 6.75), dpi=200)
ax.set_xlim(0, 11.0); ax.set_ylim(0, 6.75); ax.axis("off")
for k, (x, y, title, body, fc, ec, ls) in BOXES.items():
    ax.add_patch(FancyBboxPatch((x, y), W, H, boxstyle="round,pad=0.02,rounding_size=0.12",
                                fc=fc, ec=ec, lw=2.0 if ls == "--" or k in ("gate", "validate") else 1.4, linestyle=ls))
    ax.text(x + W / 2, y + H - 0.32, title, ha="center", va="center", fontsize=18.5, weight="bold", color=ec)
    ax.text(x + W / 2, y + H / 2 - 0.2, body, ha="center", va="center", fontsize=16, linespacing=1.3, color="#222")
for a, b, label, dashed in ARROWS:
    sa, sb = sides(a, b)
    p1, p2 = port(a, sa), port(b, sb)
    ax.add_patch(FancyArrowPatch(p1, p2, arrowstyle="-|>", mutation_scale=20, lw=1.8,
                                 color="#7D3C98" if dashed else "#333", linestyle="--" if dashed else "-",
                                 shrinkA=2, shrinkB=2))
    if label:
        mx, my = (p1[0] + p2[0]) / 2, (p1[1] + p2[1]) / 2
        if abs(p1[0] - p2[0]) < 0.01:
            ax.text(mx + 0.1, my, label, ha="left", va="center", fontsize=14, style="italic",
                    color="#7D3C98" if dashed else "#444")
        else:
            ax.text(mx, my + 0.18, label, ha="center", va="bottom", fontsize=14, style="italic", color="#444")
fig.tight_layout(pad=0.2)
fig.savefig(OUT)
print(OUT)
