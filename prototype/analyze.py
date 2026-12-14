#!/usr/bin/env python3
"""Turn prototype/out/dataset.json into the tables and charts for the three
study questions and the five design questions. Runs offline."""

import json
import os
import sys
from collections import Counter, defaultdict
from datetime import date

from inherited_risk import NEEDS_PEOPLE, QUICK_FIXES

TODAY = date(2026, 12, 14)  # fixed so reruns of the saved dataset match


def pct(a, b):
    return "n/a" if not b else "%d%%" % round(100.0 * a / b)


def table(headers, rows):
    out = ["| " + " | ".join(headers) + " |", "|" + "|".join("---" for _ in headers) + "|"]
    out += ["| " + " | ".join(str(c) for c in r) + " |" for r in rows]
    return "\n".join(out)


def analyze(dataset_path, out_dir):
    with open(dataset_path) as f:
        ds = json.load(f)
    rows = ds["rows"]
    th = ds["thresholds"]
    ROOT_GOOD, DEP_LOW, CHECK_FAIL = th["root_good"], th["dep_low"], th["check_fail"]

    by_root = defaultdict(list)
    for r in rows:
        by_root[r["root"]].append(r)
    root_row = {rid: next(r for r in rs if r["depth"] == 0) for rid, rs in by_root.items()}
    deps = {rid: [r for r in rs if r["depth"] >= 1] for rid, rs in by_root.items()}
    eco_of = {rid: rid.split(":")[0] for rid in by_root}
    md = []
    res = {}

    # ---------------- overview ----------------
    ov = []
    for rid in by_root:
        d = deps[rid]
        rr = root_row[rid]
        ov.append([rid, rr["scorecard"] if rr["scorecard"] is not None else "none",
                   sum(1 for r in d if r["depth"] == 1), sum(1 for r in d if r["depth"] > 1),
                   max([r["depth"] for r in d] or [0]),
                   pct(sum(1 for r in d if r["scorecard"] is not None), len(d))])
    att = ds.get("attrition", [])
    md.append("## Roots\n\n" + table(["Root", "Root Scorecard", "Direct", "Transitive", "Max depth", "Deps with a Scorecard"], ov))

    if att:
        md.append("\nRoots dropped before analysis (attrition): " + "; ".join("%s (%s)" % (a["root"], a["reason"]) for a in att))
    res["attrition"] = att

    # ---------------- graph validation ----------------
    gv = ds.get("graph_validation", [])
    if gv:
        md.append("## Graph validation (npm roots)\n\n" + table(
            ["Root", "Syft versions", "npm versions", "Same versions", "Same direct/transitive label", "deps.dev versions", "deps.dev matching npm"],
            [[g["root"], g["syft_versions"], g["npm_versions"], g["same_versions"], g["same_depth_label"],
              g.get("depsdev_versions", "-"), g.get("depsdev_same_versions_as_npm", "-")] for g in gv]))
        for g in gv:
            if g["depth_disagreements"]:
                md.append("- %s: %s" % (g["root"], "; ".join(g["depth_disagreements"])))
            if g.get("depsdev_only"):
                md.append("- %s, versions deps.dev resolves today that the pinned lockfile did not: %s" % (g["root"], ", ".join(g["depsdev_only"][:6])))
    res["graph_validation"] = gv

    # ---------------- Q1 common gaps (dedupe by repo per ecosystem) ----------------
    repo_checks = defaultdict(dict)  # eco -> repo -> checks
    for r in rows:
        if r["checks"]:
            repo_checks[r["ecosystem"]][r["repo"]] = r["checks"]
    all_checks = sorted({c for e in repo_checks.values() for ch in e.values() for c in ch})
    q1 = {}
    q1_rows = []
    for check in all_checks:
        line = [check]
        for eco in ("npm", "pypi", "cargo"):
            repos = repo_checks.get(eco, {})
            usable = [ch[check] for ch in repos.values() if ch.get(check, -1) >= 0]
            fail = sum(1 for s in usable if s < CHECK_FAIL)
            q1.setdefault(check, {})[eco] = {"fail": fail, "usable": len(usable), "repos": len(repos)}
            line.append("%s (%d/%d)" % (pct(fail, len(usable)), fail, len(usable)))
        q1_rows.append(line)
    q1_rows.sort(key=lambda l: -sum(q1[l[0]][e]["fail"] for e in q1[l[0]]))
    md.append("## Q1. Which checks fail most often (score < %d), per ecosystem, one count per repo\n\n" % CHECK_FAIL
              + table(["Check", "npm", "PyPI", "Cargo"], q1_rows))
    res["q1"] = q1

    # ---------------- Q2 hidden dependency risk ----------------
    def weak(r, dep_low=DEP_LOW):
        return r["scorecard"] is not None and r["scorecard"] < dep_low

    def vuln(r):
        return bool(r["osv"])

    good = [rid for rid in by_root if (root_row[rid]["scorecard"] or 0) >= ROOT_GOOD]
    q2_rows = []
    q2 = {}
    for rid in by_root:
        d = deps[rid]
        direct = [r for r in d if r["depth"] == 1]
        flagged = [r for r in d if weak(r) or vuln(r)]
        first = min([r["depth"] for r in flagged] or [None]) if flagged else None
        unknown = sum(1 for r in d if r["scorecard"] is None)
        q2[rid] = {
            "root_score": root_row[rid]["scorecard"],
            "good_root": rid in good,
            "weak_direct": sum(1 for r in direct if weak(r)), "weak_all": sum(1 for r in d if weak(r)),
            "osv_direct": sum(1 for r in direct if vuln(r)), "osv_all": sum(1 for r in d if vuln(r)),
            "unknown": unknown, "first_signal_depth": first,
        }
        q = q2[rid]
        q2_rows.append([rid, q["root_score"], "yes" if q["good_root"] else "no",
                        "%d / %d" % (q["weak_direct"], q["weak_all"]),
                        "%d / %d" % (q["osv_direct"], q["osv_all"]),
                        q["unknown"], first if first is not None else "-"])
    md.append("## Q2. Hidden dependency risk (root good if >= %.0f, dependency low if < %.0f)\n\n" % (ROOT_GOOD, DEP_LOW)
              + table(["Root", "Root score", "Good root", "Low-score deps direct / all", "OSV-matched versions direct / all",
                       "Deps with no Scorecard", "First signal depth"], q2_rows))
    g_direct = sum(1 for rid in good if q2[rid]["weak_direct"] or q2[rid]["osv_direct"])
    g_full = sum(1 for rid in good if q2[rid]["weak_all"] or q2[rid]["osv_all"])
    g_upper = sum(1 for rid in good if q2[rid]["weak_all"] or q2[rid]["osv_all"] or q2[rid]["unknown"])
    md.append("\nOf %d good roots: %d show a signal looking only at direct deps, %d on the full graph, "
              "and up to %d if every dependency with no Scorecard turned out to be low." % (len(good), g_direct, g_full, g_upper))
    res["q2"] = {"per_root": q2, "good_roots": len(good), "direct": g_direct, "full": g_full, "upper": g_upper}

    # ---------------- thresholds: sensitivity grid ----------------
    grid = {}
    grid_rows = []
    for rg in (6.0, 7.0, 8.0):
        line = [">= %.0f" % rg]
        gr = [rid for rid in by_root if (root_row[rid]["scorecard"] or 0) >= rg]
        for dl in (3.0, 4.0, 5.0, 6.0):
            hit = sum(1 for rid in gr if any(weak(r, dl) for r in deps[rid]))
            grid["%s|%s" % (rg, dl)] = [hit, len(gr)]
            line.append("%d/%d" % (hit, len(gr)))
        grid_rows.append(line)
    md.append("## Thresholds. Good roots with at least one low-score dependency, as both cutoffs move\n\n"
              + table(["Root cutoff", "dep < 3", "dep < 4", "dep < 5", "dep < 6"], grid_rows))
    check_variants = {}
    for name, test in [("overall < 4", lambda r: weak(r)),
                       ("Maintained < 5", lambda r: r["checks"] and 0 <= r["checks"].get("Maintained", -1) < 5),
                       ("Code-Review < 5", lambda r: r["checks"] and 0 <= r["checks"].get("Code-Review", -1) < 5),
                       ("Vulnerabilities < 10", lambda r: r["checks"] and 0 <= r["checks"].get("Vulnerabilities", -1) < 10)]:
        hit = sum(1 for rid in good if any(test(r) for r in deps[rid]))
        if name.startswith("overall"):
            have = sum(1 for r in rows if r["depth"] >= 1 and r["scorecard"] is not None)
        else:
            have = sum(1 for r in rows if r["depth"] >= 1 and r["checks"] and r["checks"].get(name.split()[0], -1) >= 0)
        check_variants[name] = {"good_roots_hit": hit, "dep_rows_with_check": have}
    md.append("\n" + table(["Definition of weak", "Good roots hit", "Dependency rows where the check is available"],
                           [[k, "%d/%d" % (v["good_roots_hit"], len(good)), v["dep_rows_with_check"]] for k, v in check_variants.items()]))
    res["thresholds"] = {"grid": grid, "check_variants": check_variants}

    # ---------------- depth curve ----------------
    max_d = max(r["depth"] for r in rows)
    curve = []
    for dmax in range(1, max_d + 1):
        seen = [r for rid in by_root for r in deps[rid] if r["depth"] <= dmax]
        curve.append({
            "depth": dmax,
            "roots_weak": sum(1 for rid in by_root if any(weak(r) for r in deps[rid] if r["depth"] <= dmax)),
            "roots_osv": sum(1 for rid in by_root if any(vuln(r) for r in deps[rid] if r["depth"] <= dmax)),
            "dep_versions": len(seen),
            "unknown_share": round(sum(1 for r in seen if r["scorecard"] is None) / max(1, len(seen)), 3),
        })
    md.append("## Depth. What each extra level adds (%d roots)\n\n" % len(by_root) + table(
        ["Max depth", "Roots with a low-score dep", "Roots with an OSV match", "Dependency versions seen", "Share with no Scorecard"],
        [[c["depth"], c["roots_weak"], c["roots_osv"], c["dep_versions"], "%d%%" % round(100 * c["unknown_share"])] for c in curve]))
    notices = sorted({n for r in rows for n in r.get("osv_notices", [])})
    if notices:
        md.append("\nOSV also returned %d informational notices that are not vulnerabilities, kept out of the OSV counts above: %s"
                  % (len(notices), ", ".join(notices)))
    res["osv_notices"] = notices
    res["depth_curve"] = curve
    res["n_roots"] = len(by_root)

    # ---------------- missing data ----------------
    reasons = defaultdict(Counter)
    link = defaultdict(Counter)
    ages = []
    for r in rows:
        if r["depth"] == 0:
            continue
        reasons[r["ecosystem"]][r["missing"] or "complete"] += 1
        link[r["ecosystem"]][r["repo_link"] or "none"] += 1
        if r["scorecard_date"]:
            ages.append((TODAY - date.fromisoformat(r["scorecard_date"][:10])).days)
    codes = sorted({c for e in reasons.values() for c in e})
    md.append("## Missing data. Why a dependency row has no usable result\n\n" + table(
        ["Reason"] + ["npm", "PyPI", "Cargo"], [[c] + [reasons[e][c] for e in ("npm", "pypi", "cargo")] for c in codes]))
    md.append("\n" + table(["How the repo link is known", "npm", "PyPI", "Cargo"],
                           [[k] + [link[e][k] for e in ("npm", "pypi", "cargo")] for k in ("attested", "registry metadata", "none")]))
    ages.sort()
    if ages:
        md.append("\nScorecard result age for dependency rows: median %d days, 90th percentile %d days, oldest %d days."
                  % (ages[len(ages) // 2], ages[int(len(ages) * 0.9)], ages[-1]))
    res["missing"] = {"reasons": {e: dict(c) for e, c in reasons.items()}, "repo_link": {e: dict(c) for e, c in link.items()},
                      "scorecard_age_days": {"median": ages[len(ages) // 2] if ages else None,
                                             "p90": ages[int(len(ages) * 0.9)] if ages else None}}

    # ---------------- Q3 shared weak points ----------------
    reach = defaultdict(set)
    info = {}
    for r in rows:
        if r["depth"] >= 1 and (weak(r) or vuln(r)):
            k = (r["ecosystem"], r["package"])
            reach[k].add(r["root"])
            info[k] = r
    roots_with_any = set().union(*reach.values()) if reach else set()
    ranked = sorted(reach, key=lambda k: (-len(reach[k]), k))
    # Greedy: which few packages together reach the most affected roots.
    covered, picks = set(), []
    pool = dict(reach)
    # Tie rule: most new roots, then most roots in total, then alphabetical by ecosystem:name.
    while pool and len(picks) < 5:
        gain = {k: len(pool[k] - covered) for k in pool}
        top = max(gain.values())
        if top == 0:
            break
        tied = sorted((k for k in pool if gain[k] == top), key=lambda k: (-len(pool[k]), "%s:%s" % k))
        best = tied[0]
        covered |= pool.pop(best)
        picks.append({"package": "%s:%s" % best, "new_roots": top, "cumulative": len(covered),
                      "tied_with": len(tied) - 1})
    md.append("## Q3. Shared weak points\n\n" + table(
        ["Package", "Roots that pull it in", "Why flagged", "Repo Scorecard"],
        [["%s:%s" % k, len(reach[k]),
          ("low score" if weak(info[k]) else "") + (" + " if weak(info[k]) and vuln(info[k]) else "") + ("OSV match" if vuln(info[k]) else ""),
          info[k]["scorecard"] if info[k]["scorecard"] is not None else "none"] for k in ranked[:10]]))
    owners = Counter()
    for k in reach:
        repo = info[k]["repo"]
        if repo and repo.startswith("github.com/"):
            owners[(k[0], repo.split("/")[1])] += 1
    shared_owner = [(e, n) for (e, o), n in owners.items() if n >= 3]
    if shared_owner:
        md.append("\nFlagged packages that share one source-repo owner (owner not named here): "
                  + ", ".join("%d %s packages" % (n, e) for e, n in shared_owner))
    res["q3_owner_clusters"] = [n for _, n in shared_owner]
    md.append("\nGreedy cover of the %d roots that have any flagged dependency: " % len(roots_with_any)
              + ", ".join("%s -> %d%s" % (p["package"], p["cumulative"],
                                          " (tied with %d others)" % p["tied_with"] if p["tied_with"] else "") for p in picks))
    res["q3"] = {"roots_with_any_flag": len(roots_with_any), "top": [["%s:%s" % k, len(reach[k])] for k in ranked[:10]], "greedy": picks}

    # ---------------- fair reporting: help cards ----------------
    cards = []
    for k in ranked[:5]:
        r = info[k]
        chk = r["checks"] or {}
        quick = [QUICK_FIXES[c] for c, s in sorted(chk.items()) if c in QUICK_FIXES and 0 <= s < CHECK_FAIL]
        people = [c for c, s in sorted(chk.items()) if c in NEEDS_PEOPLE and 0 <= s < CHECK_FAIL]
        cards.append({"package": "%s:%s" % k, "roots": len(reach[k]), "quick_wins": quick, "needs_people": people,
                      "public_advisories": r["osv"] or []})
    md.append("## Fair reporting. Help cards for the most shared flagged packages\n")
    for c in cards:
        md.append("- **%s** (in %d sampled trees). Small PRs that would help: %s. Needs more hands: %s.%s" % (
            c["package"], c["roots"], "; ".join(c["quick_wins"]) or "none",
            ", ".join(c["needs_people"]) or "none",
            (" Public advisories on the resolved version: %s." % ", ".join(c["public_advisories"][:3])) if c["public_advisories"] else ""))
    res["help_cards"] = cards

    with open(os.path.join(out_dir, "results.md"), "w") as f:
        f.write("# Prototype results\n\nGenerated by analyze.py from dataset.json. %d roots, %d rows.\n\n" % (len(by_root), len(rows)))
        f.write("\n\n".join(md) + "\n")
    with open(os.path.join(out_dir, "results.json"), "w") as f:
        json.dump(res, f, indent=1, sort_keys=True, default=str)
    charts(res, out_dir)


def charts(res, out_dir):
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        return
    c = res["depth_curve"]
    fig, ax = plt.subplots(figsize=(7, 4), dpi=160)
    xs = [p["depth"] for p in c]
    ax.plot(xs, [p["roots_weak"] for p in c], marker="o", label="roots with a low-score dependency")
    ax.plot(xs, [p["roots_osv"] for p in c], marker="s", label="roots with a public OSV match")
    ax2 = ax.twinx()
    ax2.bar(xs, [100 * p["unknown_share"] for p in c], alpha=0.18, color="gray", label="% of deps with no Scorecard")
    ax2.set_ylabel("% of dependency versions with no Scorecard")
    ax2.set_ylim(0, 100)
    ax.set_xlabel("maximum depth looked at")
    ax.set_ylabel("roots")
    ax.set_xticks(xs)
    ax.set_ylim(0, res["n_roots"] + 0.5)
    ax.set_yticks(range(0, res["n_roots"] + 1))
    ax.set_title("What each extra level of the tree adds (%d roots)" % res["n_roots"])
    h1, l1 = ax.get_legend_handles_labels()
    h2, l2 = ax2.get_legend_handles_labels()
    ax.legend(h1 + h2, l1 + l2, fontsize=8, loc="center right")
    ax.set_zorder(ax2.get_zorder() + 1)
    ax.patch.set_visible(False)
    fig.tight_layout()
    fig.savefig(os.path.join(out_dir, "depth-curve.png"))
    plt.close(fig)

    g = res["thresholds"]["grid"]
    rgs, dls = (6.0, 7.0, 8.0), (3.0, 4.0, 5.0, 6.0)
    vals = [[g["%s|%s" % (rg, dl)][0] / max(1, g["%s|%s" % (rg, dl)][1]) for dl in dls] for rg in rgs]
    fig, ax = plt.subplots(figsize=(5.5, 3.2), dpi=160)
    im = ax.imshow(vals, cmap="Oranges", vmin=0, vmax=1)
    for i, rg in enumerate(rgs):
        for j, dl in enumerate(dls):
            h, n = g["%s|%s" % (rg, dl)]
            ax.text(j, i, "%d/%d" % (h, n), ha="center", va="center", fontsize=9)
    ax.set_xticks(range(len(dls)), ["< %.0f" % d for d in dls])
    ax.set_yticks(range(len(rgs)), [">= %.0f" % r for r in rgs])
    ax.set_xlabel("dependency counts as low when its score is")
    ax.set_ylabel("root counts as good when")
    ax.set_title("Good roots with a low-score dependency")
    fig.colorbar(im, ax=ax, fraction=0.04)
    fig.tight_layout()
    fig.savefig(os.path.join(out_dir, "threshold-grid.png"))
    plt.close(fig)


if __name__ == "__main__":
    here = os.path.dirname(os.path.abspath(__file__))
    analyze(os.path.join(here, "out", "dataset.json"), os.path.join(here, "out"))
    print(open(os.path.join(here, "out", "results.md")).read())
