#!/usr/bin/env python3
"""Turn out/raw/ into the comparison table (out/results.json and out/results.md).
Offline: reads only what run.sh and collect.py saved."""
import glob
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
RAW = os.path.join(HERE, "out", "raw")
LOW = 4.0
ARMS = ("numpy", "mohu", "ndarray", "pypi-mohu")


def syft_view(consumer):
    doc = json.load(open(os.path.join(RAW, consumer + ".syft.cdx.json")))
    pkgs = {(c["name"].lower(), c.get("version")) for c in doc.get("components", [])
            if c.get("type") != "file" and c.get("purl")}
    native = sorted(c["name"].rsplit("/", 1)[-1] for c in doc.get("components", [])
                    if c.get("type") == "file" and ".libs/" in c["name"] and ".so" in c["name"])
    edges = sum(len(d.get("dependsOn", [])) for d in doc.get("dependencies", []))
    return pkgs, native, edges


def arm(consumer, ev, guac):
    rows = ev["rows"]
    deps = [r for r in rows if r["depth"] >= 1]
    direct = [r for r in deps if r["depth"] == 1]
    repos = {}
    for r in deps:
        if r["repo"]:
            repos[r["repo"]] = r["scorecard"]
    scored = {k: v for k, v in repos.items() if v["score"] is not None}
    public = sum(v.get("from") == "public API" for v in scored.values())
    unknown = {k: v.get("reason") for k, v in repos.items() if v["score"] is None}
    low = sorted(k for k, v in scored.items() if v["score"] < LOW)
    vulns = sorted({v for r in deps for v in r["osv"]})
    syft_pkgs, native, edges = syft_view(consumer)
    pm = {(r["name"].lower(), r["version"]) for r in deps}
    intended = ev["intended_scorecard"]
    root_rows = [r for r in deps if r["depth"] == 1]
    resolved_repo = root_rows[0]["repo"] if consumer == "pypi-mohu" and root_rows else None
    g = guac.get(consumer, {})
    return {
        "consumer": consumer,
        "direct": len(direct), "transitive": len(deps) - len(direct), "max_depth": max((r["depth"] for r in deps), default=0),
        "by_source": {s: sum(r["source"] == s for r in deps) for s in ("registry", "git")},
        "syft_packages": len(syft_pkgs), "syft_matches_lock": len(pm & syft_pkgs), "syft_edges": edges,
        "native_libs_not_in_metadata": native,
        "dep_repos": len(repos),
        "links": {h: sum(r["how"] == h for r in deps) for h in ("attested", "registry metadata", "git dependency (exact commit)", "none")},
        "scorecard_scored": len(scored), "scorecard_public_api": public, "scorecard_unknown": len(unknown), "unknown_reasons": sorted(set(unknown.values())),
        "low_repos": low,
        "osv_ids": vulns,
        "intended_repo": ev["intended_repo"], "intended_score": intended.get("score"), "intended_from": intended.get("from"),
        "intended_date": intended.get("date"),
        "resolved_repo": resolved_repo,
        "guac": g,
    }


def guac_by_consumer():
    """What GUAC alone would tell you, per arm, next to the direct (shadow) path."""
    path = os.path.join(RAW, "guac.json")
    if not os.path.exists(path) or not os.path.getsize(path):
        return {}
    g = json.load(open(path))
    ev = json.load(open(os.path.join(RAW, "evidence.json")))
    links = {}
    for s in g["has_source_at"]:
        links[s["package"]["name"]] = s["source"].rstrip("/")   # GUAC keeps deps.dev's trailing slash
    cards = {s["source"].rstrip("/") for s in g["scorecards"]}
    out = {}
    def is_root_of(p, c):   # GUAC names an SBOM root after the scanned directory or the crate
        rid = p["namespace"] + "/" + p["name"]
        return p["type"] == "guac" and (rid in ("cdx/consumers/" + c, "cdx/consumers/%s/site" % c)
                                        or p["name"] == "consumer-" + c)
    for c in ARMS:
        rows = ev[c]["rows"]
        repos = {r["repo"] for r in rows if r["repo"]}
        root_edges = [d for d in g["is_dependency"] if is_root_of(d["from"], c)]
        names = {r["name"].lower() for r in rows}
        out[c] = {
            "rows_with_repo_link": sum(r["name"].lower() in links for r in rows),
            "links_agree_with_shadow": sum(1 for r in rows if r["repo"] and links.get(r["name"].lower(), "").endswith(r["repo"][len("github.com/"):])),
            "repos_with_scorecard": sum(r in cards for r in repos),
            "repos": len(repos),
            "root_edges": len(root_edges),
            "root_edges_unknown": sum(d["type"] == "UNKNOWN" for d in root_edges),
            "vuln_ids": sorted({i for v in g["vulns"] if v["package"]["name"] in names and v["type"] != "novuln" for i in v["ids"]}),
        }
    return out


def main():
    ev = json.load(open(os.path.join(RAW, "evidence.json")))
    guac = guac_by_consumer()
    res = [arm(c, ev[c], guac) for c in ARMS]
    checks = {}
    for c in ("mohu", "ndarray"):
        p = os.path.join(RAW, c + ".depth-check.json")
        checks[c] = json.load(open(p)) if os.path.exists(p) else None
    json.dump({"arms": res, "depth_checks": checks},
              open(os.path.join(HERE, "out", "results.json"), "w"), indent=1, sort_keys=True)
    for r in res:
        print(json.dumps(r, sort_keys=True))


if __name__ == "__main__":
    main()
