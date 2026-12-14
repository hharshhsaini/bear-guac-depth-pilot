#!/usr/bin/env python3
"""Draw the pipeline architecture used in the proposal."""

import os

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "out", "architecture.png")

BOXES = {
    # key: (x, y, w, h, title, body, color)
    "sample": (0.2, 6.2, 3.0, 1.6, "1. Sample", "Criticality Score + dependents\nstrata per ecosystem\npinned release + cutoff date", "#e8eef7"),
    "resolve": (3.8, 6.2, 3.0, 1.6, "2. Resolve", "native resolver lockfile\n(npm, pip, cargo)\nSyft -> CycloneDX 1.6", "#e8eef7"),
    "validate": (7.4, 6.2, 3.2, 1.6, "3. Validate the graph", "entry-order check\nnative vs Syft depth diff\ndeps.dev cross-check", "#fdf0d9"),
    "guac": (7.4, 3.4, 3.2, 2.0, "4. GUAC", "IsDependency (SBOM)\nHasSourceAt (deps.dev)\nCertifyScorecard\nCertifyVuln (OSV)", "#e6f4ea"),
    "query": (3.8, 3.4, 3.0, 2.0, "5. Query", "GraphQL -> one row per\nroot x package version\n+ depth + reason codes", "#e6f4ea"),
    "shadow": (7.4, 0.6, 3.2, 1.9, "Shadow path", "same joins straight from\ndeps.dev / Scorecard / OSV\n(the prototype), compared\nwith GUAC on sampled rows", "#f3e8f5"),
    "analyze": (0.2, 3.4, 3.0, 2.0, "6. Analyze", "Q1 check gaps\nQ2 direct vs full graph\nQ3 shared weak points\n+ sensitivity runs", "#e8eef7"),
    "outputs": (0.2, 0.6, 3.0, 1.9, "7. Publish", "dataset (CDLA-Permissive)\nreport + help cards\nrerun guide", "#e8eef7"),
    "gate": (3.8, 0.6, 3.0, 1.9, "Disclosure gate", "public OSV advisories only\nanything new goes privately\nto the maintainers", "#fde2e1"),
}

ARROWS = [("sample", "resolve"), ("resolve", "validate"), ("validate", "guac"), ("guac", "query"),
          ("query", "analyze"), ("analyze", "outputs"), ("shadow", "guac"), ("gate", "outputs")]


def center(k):
    x, y, w, h = BOXES[k][:4]
    return x + w / 2, y + h / 2


def edge_point(k, toward):
    x, y, w, h = BOXES[k][:4]
    cx, cy = center(k)
    tx, ty = toward
    dx, dy = tx - cx, ty - cy
    if abs(dx) * h > abs(dy) * w:
        return (x + w if dx > 0 else x, cy)
    return (cx, y + h if dy > 0 else y)


fig, ax = plt.subplots(figsize=(11, 8.4), dpi=170)
ax.set_xlim(0, 10.8)
ax.set_ylim(0, 8.3)
ax.axis("off")
for k, (x, y, w, h, title, body, color) in BOXES.items():
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.04,rounding_size=0.12",
                                fc=color, ec="#444", lw=1.1))
    ax.text(x + w / 2, y + h - 0.28, title, ha="center", va="center", fontsize=11, weight="bold")
    ax.text(x + w / 2, y + h / 2 - 0.2, body, ha="center", va="center", fontsize=8.6, linespacing=1.4)
for a, b in ARROWS:
    p1 = edge_point(a, center(b))
    p2 = edge_point(b, center(a))
    style = "--" if a in ("shadow", "gate") else "-"
    ax.add_patch(FancyArrowPatch(p1, p2, arrowstyle="-|>", mutation_scale=14, lw=1.3,
                                 color="#333", linestyle=style))
ax.text(5.3, 0.25, "dashed arrows are checks: the shadow path cross-checks GUAC, and the gate decides what can be published",
        ha="center", fontsize=8, style="italic", color="#555")
fig.tight_layout()
fig.savefig(OUT)
print(OUT)
