#!/usr/bin/env python3
"""Shortest depth of every package in each Rust consumer, three ways: cargo tree -e normal
(the reference), Syft's SBOM edges, and GUAC's IsDependency DIRECT edges. Keyed by name@version."""
import json
import os
from collections import defaultdict, deque

RAW = os.path.join(os.path.dirname(os.path.abspath(__file__)), "out", "raw")


def bfs(adj, roots):
    dist = {r: 1 for r in roots}
    q = deque(roots)
    while q:
        n = q.popleft()
        for m in adj[n]:
            if m not in dist:
                dist[m] = dist[n] + 1
                q.append(m)
    return dist


G = json.load(open(os.path.join(RAW, "guac.json")))
EV = json.load(open(os.path.join(RAW, "evidence.json")))

for arm in ("mohu", "ndarray"):
    ev = EV[arm]["rows"]
    ref = {"%s@%s" % (r["name"], r["version"]): r["depth"] for r in ev}
    roots = [k for k, v in ref.items() if v == 1]

    sb = json.load(open(os.path.join(RAW, arm + ".syft.cdx.json")))
    name = {c["bom-ref"]: "%s@%s" % (c["name"], c.get("version")) for c in sb["components"]}
    adj = defaultdict(set)
    for d in sb.get("dependencies", []):
        for t in d.get("dependsOn", []):
            adj[name.get(d["ref"])].add(name.get(t))
    syft = bfs(adj, roots)

    g = G
    adj = defaultdict(set)
    for d in g["is_dependency"]:
        if d["type"] == "DIRECT" and d["to"]["type"] == "cargo":
            adj["%s@%s" % (d["from"]["name"], d["from"]["version"])].add("%s@%s" % (d["to"]["name"], d["to"]["version"]))
    guac = bfs(adj, roots)

    extra = sorted(set(syft) - set(ref))
    out = {"packages": len(ref),
           "syft_same_depth": sum(syft.get(k) == v for k, v in ref.items()),
           "guac_same_depth": sum(guac.get(k) == v for k, v in ref.items()),
           "guac_equals_syft": sum(guac.get(k) == syft.get(k) for k in ref),
           "shallower_in_sbom": sum((syft.get(k) or 99) < v for k, v in ref.items()),
           "max_depth": {"cargo": max(ref.values()), "syft": max(syft[k] for k in ref if k in syft),
                         "guac": max(guac[k] for k in ref if k in guac)},
           "in_sbom_graph_not_runtime": extra,
           "examples": [(k, v, syft.get(k), guac.get(k)) for k, v in sorted(ref.items()) if syft.get(k) != v][:6]}
    json.dump(out, open(os.path.join(RAW, arm + ".depth-check.json"), "w"), indent=1)
    print(arm, json.dumps(out))
