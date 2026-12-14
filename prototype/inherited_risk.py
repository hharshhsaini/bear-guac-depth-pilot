#!/usr/bin/env python3
"""Small end-to-end prototype for the BEAR inherited-risk study.

For each root release it builds a dependency graph (from a Syft CycloneDX
SBOM or from deps.dev), works out the shortest depth of every package
version, maps each package to its source repo, looks up the repo's
Scorecard result and the version's public OSV advisories, and then answers
the three study questions on that small set of roots.

Everything is cached under prototype/cache so a rerun gives the same
answer without touching the network. Standard library only.

    python3 prototype/inherited_risk.py            # use cache, fetch what's missing
    python3 prototype/inherited_risk.py --offline  # cache only
"""

import argparse
import hashlib
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter, defaultdict, deque
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
PILOT = os.path.dirname(HERE)
CACHE = os.path.join(HERE, "cache")
OUT = os.path.join(HERE, "out")

# Roots used for the prototype. This is not the study sample, just enough
# to exercise every step on three ecosystems.
ROOTS = [
    # npm roots use the Syft SBOMs already saved in the pilot.
    {"system": "npm", "name": "axios", "version": "1.13.2", "graph": "syft", "sbom": "inputs/axios/syft.cdx.json"},
    {"system": "npm", "name": "express", "version": "5.1.0", "graph": "syft", "sbom": "inputs/express/syft.cdx.json"},
    {"system": "npm", "name": "fastify", "version": "5.3.2", "graph": "syft", "sbom": "inputs/fastify/syft.cdx.json"},
    {"system": "pypi", "name": "requests", "version": "2.32.3", "graph": "depsdev"},
    {"system": "pypi", "name": "flask", "version": "3.1.0", "graph": "depsdev"},
    {"system": "pypi", "name": "fastapi", "version": "0.115.6", "graph": "depsdev"},
    {"system": "pypi", "name": "django", "version": "5.1.4", "graph": "depsdev"},
    {"system": "cargo", "name": "tokio", "version": "1.42.0", "graph": "depsdev"},
    {"system": "cargo", "name": "hyper", "version": "1.5.1", "graph": "depsdev"},
    {"system": "cargo", "name": "serde_json", "version": "1.0.133", "graph": "depsdev"},
    {"system": "cargo", "name": "rand", "version": "0.8.5", "graph": "depsdev"},
    # These three fail to resolve on deps.dev; kept to show attrition.
    {"system": "cargo", "name": "reqwest", "version": "0.12.9", "graph": "depsdev"},
    {"system": "cargo", "name": "actix-web", "version": "4.9.0", "graph": "depsdev"},
    {"system": "cargo", "name": "clap", "version": "4.5.23", "graph": "depsdev"},
]

OSV_ECOSYSTEM = {"npm": "npm", "pypi": "PyPI", "cargo": "crates.io"}

# Starting thresholds, to be agreed with the mentors. The sensitivity grid
# below reruns question 2 at nearby values.
ROOT_GOOD = 7.0
DEP_LOW = 4.0
CHECK_FAIL = 5  # an individual check "fails" when its score is below this

# Checks a maintainer can usually fix with one small PR or a setting, vs
# ones that need more people or time. Used for the "help card", not to rank.
QUICK_FIXES = {
    "Security-Policy": "add a SECURITY.md",
    "Token-Permissions": "set read-only token permissions in workflows",
    "Pinned-Dependencies": "pin actions and install steps to hashes",
    "Dependency-Update-Tool": "add a Dependabot or Renovate config",
    "Dangerous-Workflow": "fix the flagged workflow trigger",
    "SAST": "turn on a static analysis workflow",
    "License": "add a license file",
    "Branch-Protection": "turn on branch protection (admin setting)",
    "Binary-Artifacts": "remove checked-in binaries",
}
NEEDS_PEOPLE = {"Maintained", "Code-Review", "Contributors", "Fuzzing",
                "CII-Best-Practices", "Signed-Releases", "Packaging", "CI-Tests"}

STATS = Counter()


# --------------------------------------------------------------------------
# HTTP with a file cache
# --------------------------------------------------------------------------

def fetch_json(url, body=None, offline=False):
    """Return (status, json_or_None). Results, including 404s, are cached."""
    key = hashlib.sha1((url + (json.dumps(body, sort_keys=True) if body else "")).encode()).hexdigest()
    path = os.path.join(CACHE, key[:2], key + ".json")
    if os.path.exists(path):
        STATS["cache_hit"] += 1
        with open(path) as f:
            saved = json.load(f)
        return saved["status"], saved["data"]
    if offline:
        STATS["offline_miss"] += 1
        return None, None
    data = json.dumps(body).encode() if body else None
    req = urllib.request.Request(url, data=data, headers={"User-Agent": "inherited-risk-prototype"})
    if data:
        req.add_header("Content-Type", "application/json")
    status, payload = None, None
    for attempt in range(4):
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                status, payload = resp.status, json.loads(resp.read())
            break
        except urllib.error.HTTPError as e:
            status = e.code
            if e.code in (404, 400):
                break
            time.sleep(1.5 * (attempt + 1))
        except (urllib.error.URLError, TimeoutError, ConnectionError):
            status = None
            time.sleep(1.5 * (attempt + 1))
    STATS["fetched"] += 1
    # Only cache definite answers, so a network blip is retried next run.
    if status in (200, 404, 400):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            json.dump({"url": url, "status": status, "data": payload}, f)
    return status, payload


def depsdev_url(system, name, version, suffix=""):
    return "https://api.deps.dev/v3/systems/%s/packages/%s/versions/%s%s" % (
        system, urllib.parse.quote(name, safe=""), urllib.parse.quote(version, safe=""), suffix)


# --------------------------------------------------------------------------
# Graphs: nodes are (system, name, version); depth is the shortest path
# --------------------------------------------------------------------------

def bfs_depths(root, adj):
    depth = {root: 0}
    q = deque([root])
    while q:
        cur = q.popleft()
        for nxt in adj.get(cur, ()):
            if nxt not in depth:
                depth[nxt] = depth[cur] + 1
                q.append(nxt)
    return depth


def purl_to_key(purl):
    # pkg:npm/%40scope/name@1.2.3?package-id=... -> ("npm", "@scope/name", "1.2.3")
    p = purl.split("?")[0][len("pkg:"):]
    system, rest = p.split("/", 1)
    name, _, version = rest.rpartition("@")
    return (system, urllib.parse.unquote(name), version)


def graph_from_syft(root, sbom_path):
    with open(os.path.join(PILOT, sbom_path)) as f:
        sbom = json.load(f)
    ref_to_key = {}
    for c in sbom.get("components", []):
        purl = c.get("purl")
        if purl and purl.startswith("pkg:") and c.get("version"):
            ref_to_key[c["bom-ref"]] = purl_to_key(purl)
    adj = defaultdict(set)
    for entry in sbom.get("dependencies", []):
        src = ref_to_key.get(entry["ref"])
        for dst_ref in entry.get("dependsOn", []):
            dst = ref_to_key.get(dst_ref)
            if src and dst:
                adj[src].add(dst)
    root_key = (root["system"], root["name"], root["version"])
    depths = bfs_depths(root_key, adj)
    # Components Syft listed but that the root can't reach (the temporary
    # wrapper, or a link the SBOM never recorded).
    unreachable = sorted(set(ref_to_key.values()) - set(depths) - {root_key})
    return depths, unreachable


def graph_from_depsdev(root, offline):
    status, d = fetch_json(depsdev_url(root["system"], root["name"], root["version"], ":dependencies"), offline=offline)
    if status != 200 or not d:
        return None, "GRAPH_LOOKUP_FAILED"
    if not d.get("nodes"):
        return None, "GRAPH_UNRESOLVED: " + (d.get("error") or "empty graph")
    keys = []
    errors = []
    for n in d["nodes"]:
        vk = n["versionKey"]
        keys.append((vk["system"].lower(), vk["name"], vk["version"]))
        if n.get("errors"):
            errors.append(vk["name"])
    adj = defaultdict(set)
    for e in d["edges"]:
        adj[keys[e["fromNode"]]].add(keys[e["toNode"]])
    depths = bfs_depths(keys[0], adj)
    return depths, errors


def npm_reference_depths(root, tree_path):
    with open(os.path.join(PILOT, tree_path)) as f:
        tree = json.load(f)
    depths = {}
    start = tree["dependencies"][root["name"]]
    q = deque([(root["name"], start, 0)])
    while q:
        name, node, dep = q.popleft()
        key = ("npm", name, node.get("version"))
        if key in depths and depths[key] <= dep:
            continue
        depths[key] = dep
        for child, cnode in (node.get("dependencies") or {}).items():
            q.append((child, cnode, dep + 1))
    return depths


# --------------------------------------------------------------------------
# Enrichment: repo mapping, Scorecard, OSV
# --------------------------------------------------------------------------

def map_repo(key, offline):
    """Return (repo_id or None, how_we_know, reason_if_missing)."""
    system, name, version = key
    status, d = fetch_json(depsdev_url(system, name, version), offline=offline)
    if status is None and d is None:
        return None, None, "LOOKUP_FAILED"
    if status != 200:
        return None, None, "VERSION_NOT_IN_DEPSDEV"
    links = [p for p in d.get("relatedProjects", []) if p.get("relationType") == "SOURCE_REPO"]
    if not links:
        return None, None, "NO_SOURCE_REPO_LINK"
    attested = [p for p in links if p.get("relationProvenance") == "SLSA_ATTESTATION"]
    best = attested[0] if attested else links[0]
    how = "attested" if attested else "registry metadata"
    return best["projectKey"]["id"], how, None


def scorecard(repo, offline):
    status, d = fetch_json("https://api.securityscorecards.dev/projects/" + repo, offline=offline)
    if status == 200 and d:
        checks = {c["name"]: c["score"] for c in d.get("checks", [])}
        return {"score": d.get("score"), "date": d.get("date"), "checks": checks}, None
    if status == 404:
        return None, "NO_SCORECARD_RESULT"
    return None, "SCORECARD_LOOKUP_FAILED"


def osv_batch(keys, offline):
    """Map key -> list of advisory ids, or None when the lookup failed."""
    out = {}
    keys = list(keys)
    for i in range(0, len(keys), 500):
        chunk = keys[i:i + 500]
        queries = [{"package": {"ecosystem": OSV_ECOSYSTEM[k[0]], "name": k[1]}, "version": k[2]} for k in chunk]
        status, d = fetch_json("https://api.osv.dev/v1/querybatch", body={"queries": queries}, offline=offline)
        if status != 200 or not d:
            for k in chunk:
                out[k] = None
            continue
        for k, r in zip(chunk, d["results"]):
            out[k] = sorted(v["id"] for v in r.get("vulns", []))
    return out


# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--offline", action="store_true")
    args = ap.parse_args()
    os.makedirs(OUT, exist_ok=True)

    graphs = {}
    validation = []
    attrition = []
    for r in ROOTS:
        rid = "%s:%s@%s" % (r["system"], r["name"], r["version"])
        if r["graph"] == "syft":
            depths, unreachable = graph_from_syft(r, r["sbom"])
            graphs[rid] = {"root": r, "depths": depths, "graph_notes": {"unreachable": len(unreachable)}}
            # Validation: same release through npm's own resolver and through deps.dev.
            ref = npm_reference_depths(r, r["sbom"].replace("syft.cdx.json", "npm-tree.json"))
            dd, _ = graph_from_depsdev(r, args.offline)
            validation.append(compare_graphs(rid, depths, ref, dd))
        else:
            depths, errors = graph_from_depsdev(r, args.offline)
            if depths is None:
                attrition.append({"root": rid, "reason": errors})
                continue
            graphs[rid] = {"root": r, "depths": depths, "graph_notes": {"resolver_errors": len(errors)}}

    all_keys = set()
    for g in graphs.values():
        all_keys.update(g["depths"])

    with ThreadPoolExecutor(8) as ex:
        repo_of = dict(zip(all_keys, ex.map(lambda k: map_repo(k, args.offline), all_keys)))
    repos = {v[0] for v in repo_of.values() if v[0]}
    with ThreadPoolExecutor(8) as ex:
        sc_of = dict(zip(repos, ex.map(lambda rp: scorecard(rp, args.offline), repos)))
    osv_of = osv_batch(sorted(all_keys), args.offline)
    # Some OSV records are notices, not vulnerabilities (RustSec marks
    # "unmaintained" crates this way). Keep them apart.
    ids = sorted({i for v in osv_of.values() if v for i in v})
    with ThreadPoolExecutor(8) as ex:
        details = dict(zip(ids, ex.map(lambda i: fetch_json("https://api.osv.dev/v1/vulns/" + i, offline=args.offline)[1], ids)))
    notice = {}
    for i, d in details.items():
        kinds = {(a.get("database_specific") or {}).get("informational") for a in (d or {}).get("affected", [])}
        kinds.discard(None)
        notice[i] = sorted(kinds)[0] if kinds else None

    # One row per (root, package version).
    rows = []
    for rid, g in graphs.items():
        for key, depth in g["depths"].items():
            repo, how, reason = repo_of[key]
            sc, sc_reason = (sc_of[repo] if repo else (None, None))
            vulns = osv_of.get(key)
            rows.append({
                "root": rid, "ecosystem": key[0], "package": key[1], "version": key[2],
                "depth": depth, "repo": repo, "repo_link": how,
                "scorecard": sc["score"] if sc else None,
                "scorecard_date": sc["date"] if sc else None,
                "checks": sc["checks"] if sc else None,
                "osv": [i for i in vulns if not notice.get(i)] if vulns is not None else None,
                "osv_notices": ["%s (%s)" % (i, notice[i]) for i in (vulns or []) if notice.get(i)],
                "missing": reason or sc_reason or ("OSV_LOOKUP_FAILED" if vulns is None else None),
            })

    rows.sort(key=lambda r: (r["root"], r["depth"], r["ecosystem"], r["package"], r["version"]))
    with open(os.path.join(OUT, "dataset.json"), "w") as f:
        json.dump({"roots": [g["root"] for g in graphs.values()], "rows": rows,
                   "graph_validation": validation, "attrition": attrition,
                   "thresholds": {"root_good": ROOT_GOOD, "dep_low": DEP_LOW, "check_fail": CHECK_FAIL}},
                  f, indent=1, sort_keys=True)

    from analyze import analyze  # noqa: E402  (kept separate so it can rerun on the saved dataset)
    analyze(os.path.join(OUT, "dataset.json"), OUT)
    print("rows:", len(rows), "| http:", dict(STATS), file=sys.stderr)


def compare_graphs(rid, syft, npm_ref, depsdev):
    def label(d):
        return {k: ("direct" if v == 1 else "transitive") for k, v in d.items() if v >= 1}
    s, n = label(syft), label(npm_ref)
    out = {"root": rid, "syft_versions": len(s), "npm_versions": len(n),
           "same_versions": len(set(s) & set(n)),
           "same_depth_label": sum(1 for k in set(s) & set(n) if s[k] == n[k]),
           "depth_disagreements": sorted("%s@%s syft=%s npm=%s" % (k[1], k[2], s[k], n[k])
                                         for k in set(s) & set(n) if s[k] != n[k])}
    if depsdev:
        dd = label(depsdev)
        out["depsdev_versions"] = len(dd)
        out["depsdev_same_versions_as_npm"] = len(set(dd) & set(n))
        out["depsdev_only"] = sorted("%s@%s" % (k[1], k[2]) for k in set(dd) - set(n))[:10]
    return out


if __name__ == "__main__":
    sys.path.insert(0, HERE)
    main()
