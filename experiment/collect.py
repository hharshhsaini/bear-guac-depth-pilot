#!/usr/bin/env python3
"""Collect the evidence for every package in the three consumers.

For each package version: its depth (from the package manager's own tree), its source
repository and how that link is known, the repository's Scorecard result and where it
came from, and its OSV advisories. Every HTTP response and every local Scorecard run is
cached under out/raw/, so a second run makes no network calls.
"""
import json
import os
import re
import subprocess
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
RAW = os.path.join(HERE, "out", "raw")
CACHE = os.path.join(RAW, "http")
SC_DIR = os.path.join(RAW, "scorecard-local")
UA = {"User-Agent": "bear-research-pilot"}
INTENDED = {"numpy": "github.com/numpy/numpy", "mohu": "github.com/mohu-org/mohu",
            "pypi-mohu": "github.com/mohu-org/mohu",  # the repo the consumer meant to use
            "ndarray": "github.com/rust-ndarray/ndarray"}
RUST = ("mohu", "ndarray")   # Rust consumers; ndarray is the same-ecosystem control for Mohu


def get(url):
    os.makedirs(CACHE, exist_ok=True)
    key = re.sub(r"[^A-Za-z0-9._-]", "_", url)[-180:]
    path = os.path.join(CACHE, key + ".json")
    if os.path.exists(path):
        return json.load(open(path))
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=60) as r:
            body = {"status": r.status, "json": json.loads(r.read() or b"null")}
    except urllib.error.HTTPError as e:
        body = {"status": e.code, "json": None}
    json.dump(body, open(path, "w"), indent=1, sort_keys=True)
    return body


# ---------- package lists and depths, from each package manager ----------

def python_packages(consumer):
    """Depth from uv's lock annotations: '# via -r requirements.in' is direct."""
    # uv writes either "    # via mohu" or "    # via" followed by "    #   a" lines
    pkgs, cur = [], None
    for line in open(os.path.join(HERE, "consumers", consumer, "requirements.lock")):
        line = line.rstrip()
        m = re.match(r"^([A-Za-z0-9._-]+)==(\S+)", line)
        if m:
            cur = {"system": "pypi", "name": m.group(1).lower(), "version": m.group(2), "via": []}
            pkgs.append(cur)
            continue
        s = line.strip()
        if cur is None or not s.startswith("#"):
            continue
        v = s[len("# via"):].strip() if s.startswith("# via") else s.lstrip("#").strip()
        if v:
            cur["via"].append(v.lower())
    by = {p["name"]: p for p in pkgs}

    def depth(p, seen=()):
        if any("requirements.in" in v for v in p["via"]):
            return 1
        return 1 + min((depth(by[v], seen + (p["name"],)) for v in p["via"] if v in by and v not in seen),
                       default=98)
    for p in pkgs:
        p["depth"] = depth(p)
        p["source"] = "registry"
    return pkgs


def rust_packages(consumer):
    """Shortest depth from `cargo tree -e normal` (runtime dependencies only)."""
    meta = json.load(open(os.path.join(RAW, consumer + ".cargo-metadata.json")))
    src = {(p["name"], p["version"]): p.get("source") or "" for p in meta["packages"]}
    best = {}
    for line in open(os.path.join(RAW, consumer + ".cargo-tree.txt")):
        m = re.match(r"^(\d+)(\S+) v(\S+)", line.strip())
        if not m:
            continue
        d, name, ver = int(m.group(1)), m.group(2), m.group(3)
        if d == 0:
            continue
        best[(name, ver)] = min(d, best.get((name, ver), 99))
    pkgs = []
    for (name, ver), d in sorted(best.items()):
        s = src.get((name, ver), "")
        pkgs.append({"system": "cargo", "name": name, "version": ver, "depth": d,
                     "source": "git" if s.startswith("git+") else "registry", "source_url": s})
    return pkgs


# ---------- package -> repository ----------

def repo_link(p):
    if p["source"] == "git":
        url = p["source_url"].split("?")[0].replace("git+https://", "")
        return {"repo": url.removesuffix(".git"), "how": "git dependency (exact commit)", "slsa": False}
    sysname = "pypi" if p["system"] == "pypi" else "cargo"
    url = "https://api.deps.dev/v3/systems/%s/packages/%s/versions/%s" % (
        sysname, urllib.parse.quote(p["name"], safe=""), urllib.parse.quote(p["version"], safe=""))
    r = get(url)
    j = r["json"] or {}
    links = [l["url"] for l in j.get("links", []) if l.get("label") == "SOURCE_REPO"]
    repo = None
    for l in links:
        m = re.search(r"github\.com/([^/#?]+)/([^/#?]+)", l)
        if m:
            repo = "github.com/%s/%s" % (m.group(1), m.group(2).removesuffix(".git"))
            break
    slsa = bool(j.get("slsaProvenances"))
    return {"repo": repo, "how": ("attested" if slsa else "registry metadata") if repo else "none",
            "slsa": slsa, "depsdev_status": r["status"]}


# ---------- Scorecard: public API first, local run when the public data has nothing ----------

def scorecard(repo):
    if not repo:
        return {"score": None, "from": None, "reason": "NO_SOURCE_REPO_LINK"}
    r = get("https://api.securityscorecards.dev/projects/" + repo)
    if r["status"] == 200 and r["json"]:
        j = r["json"]
        return {"score": j["score"], "from": "public API", "date": j["date"],
                "checks": {c["name"]: c["score"] for c in j["checks"]}}
    os.makedirs(SC_DIR, exist_ok=True)
    path = os.path.join(SC_DIR, repo.replace("/", "__") + ".json")
    if not os.path.exists(path):
        if not os.environ.get("GITHUB_AUTH_TOKEN"):
            return {"score": None, "from": None, "reason": "NO_SCORECARD_RESULT"}
        out = subprocess.run(["scorecard", "--repo=" + repo, "--format=json"],
                             capture_output=True, text=True)
        if out.returncode != 0 or not out.stdout.strip():
            json.dump({"error": out.stderr[-2000:]}, open(path, "w"))
        else:
            open(path, "w").write(out.stdout)
    j = json.load(open(path))
    if "score" not in j:
        return {"score": None, "from": "local run failed", "reason": "NO_SCORECARD_RESULT"}
    return {"score": j["score"], "from": "local run", "date": j["date"],
            "checks": {c["name"]: c["score"] for c in j["checks"]}}


# ---------- OSV ----------

def osv_ids(consumer):
    path = os.path.join(RAW, consumer + ".osv.json")
    found = {}
    if not os.path.exists(path) or not os.path.getsize(path):
        return found
    for res in json.load(open(path)).get("results", []):
        for pk in res.get("packages", []):
            key = (pk["package"]["name"].lower(), pk["package"]["version"])
            found[key] = sorted({v["id"] for v in pk.get("vulnerabilities", [])})
    return found


def main():
    out = {}
    for consumer in ("numpy", "pypi-mohu") + RUST:
        pkgs = rust_packages(consumer) if consumer in RUST else python_packages(consumer)
        osv = osv_ids(consumer)
        rows = []
        for p in pkgs:
            link = repo_link(p)
            sc = scorecard(link["repo"])
            rows.append({**{k: p[k] for k in ("system", "name", "version", "depth", "source")},
                         **link, "scorecard": sc,
                         "osv": osv.get((p["name"].lower(), p["version"]), [])})
        root_repo = INTENDED[consumer]
        out[consumer] = {"intended_repo": root_repo, "intended_scorecard": scorecard(root_repo),
                         "rows": rows}
    json.dump(out, open(os.path.join(RAW, "evidence.json"), "w"), indent=1, sort_keys=True)
    for c, v in out.items():
        print(c, len(v["rows"]), "packages")


if __name__ == "__main__":
    main()
