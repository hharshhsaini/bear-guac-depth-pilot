"""Render the Slack chart from the saved pilot output."""

import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import Patch


def load_samples(directory, variant):
    report = json.loads((directory / f"guac-{variant}.json").read_text())
    return {sample["root"]: sample for sample in report["samples"]}


def main():
    directory = Path(__file__).resolve().parent
    before = load_samples(directory, "main")
    after = load_samples(directory, "pr")
    categories = [
        ("direct", "Direct", "#28538F", "#FFFFFF"),
        ("transitive", "Transitive", "#057B70", "#FFFFFF"),
        ("unknown", "Unknown", "#D9DEE7", "#17243A"),
    ]
    ink = "#17243A"
    muted = "#45536A"
    grid = "#E4E9F0"
    fig = plt.figure(figsize=(10, 6.65), dpi=160, facecolor="white")
    ax = fig.add_axes([0.29, 0.175, 0.65, 0.57])

    labels, positions, totals = [], [], []
    for index, (root, sample) in enumerate(after.items()):
        y = 8.5 - index * 3.65
        ax.text(0, y + 0.56, root, transform=ax.get_yaxis_transform(),
                ha="right", va="center", fontsize=12, weight="bold", color=ink)
        wrapper = f"bear-depth-{root.split('@', 1)[0]}@1.0.0"
        sources = [
            ("npm reference", sample["npm"]),
            ("GUAC before", before[root]["guac_root_last"]),
            ("GUAC with patch", sample["guac_root_last"]),
        ]
        for offset, (label, data) in enumerate(sources):
            row = y - offset * 0.77
            labels.append(label)
            positions.append(row)
            left = 0
            for key, _, color, label_color in categories:
                width = sum(pkg != wrapper for pkg in data[key])
                if width:
                    ax.barh(row, width, left=left, height=0.56, color=color, zorder=3)
                    ax.text(left + width / 2, row, str(width), ha="center", va="center",
                            fontsize=10, weight="bold", color=label_color, zorder=4)
                left += width
            totals.append(left)

    ax.set_xlim(0, max(totals) + 5)
    ax.set_ylim(min(positions) - 0.6, max(positions) + 0.88)
    ax.set_yticks(positions, labels)
    ax.set_xticks([0, 10, 20, 30, 40, 50, 60, 70])
    ax.tick_params(axis="both", length=0, labelsize=10, colors=muted, pad=8)
    ax.set_xlabel("Unique npm package versions", loc="left", fontsize=11, color=muted, labelpad=7)
    ax.set_axisbelow(True)
    ax.grid(axis="x", color=grid, linewidth=1)
    for spine in ax.spines.values():
        spine.set_visible(False)

    fig.text(0.057, 0.921, "Dependency depth across three npm packages",
             fontsize=20, color=ink, weight="bold")
    fig.text(0.057, 0.869, "npm reference compared with GUAC after reversing the same SBOM entries",
             fontsize=11, color=muted)
    fig.legend([Patch(facecolor=c[2]) for c in categories], [c[1] for c in categories],
               loc="upper left", bbox_to_anchor=(0.053, 0.842), ncol=3, frameon=False, fontsize=10)
    fig.text(0.057, 0.058, "GUAC #3361 restores transitive labels. Express and Fastify each still differ from npm by one package version.",
             fontsize=9.2, color=muted)
    fig.savefig(directory / "dependency-depth.png", facecolor="white")


if __name__ == "__main__":
    main()
