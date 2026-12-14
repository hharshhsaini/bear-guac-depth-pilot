"""The agent's tools. Each one runs a real program or API, writes what it found into the
evidence store, and returns a short summary that names evidence IDs. None of them asks
the model for anything, and none of them guesses: a missing answer becomes an UNKNOWN
record with a reason code.
"""
import json
import os
import re
import subprocess
import urllib.error
import urllib.parse
import urllib.request

UA = {"User-Agent": "bear-research-pilot"}
LOCKFILES = ("Cargo.lock", "package-lock.json", "requirements.txt", "requirements.lock", "poetry.lock",
             "uv.lock", "go.sum", "pnpm-lock.yaml", "yarn.lock")
GQL = os.environ.get("GUAC_GQL", "http://localhost:8090/query")


def _run(cmd, cwd=None, timeout=900):
    p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout)
    return p.returncode, p.stdout, p.stderr


def _get(url):
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=60) as r:
            return r.status, json.loads(r.read() or b"null")
    except urllib.error.HTTPError as e:
        return e.code, None
    except (urllib.error.URLError, TimeoutError) as e:
        return 0, {"error": str(e)}


def clone_repo(store, repo_url, commit=None):
    """Pin the repository to one commit (HEAD of the default branch if none is given) and
    fetch exactly that commit."""
    m = re.search(r"github\.com[/:]([^/]+)/([^/#?]+?)(?:\.git)?/?$", repo_url.strip())
    if not m:
        store.stage("clone", "failed", "NOT_A_GITHUB_URL")
        return {"status": "failed", "reason": "NOT_A_GITHUB_URL"}
    owner, name = m.group(1), m.group(2)
    url = "https://github.com/%s/%s" % (owner, name)
    if not commit:
        code, out, err = _run(["git", "ls-remote", url, "HEAD"])
        if code != 0 or not out:
            store.stage("clone", "failed", "REPO_NOT_REACHABLE")
            return {"status": "failed", "reason": "REPO_NOT_REACHABLE", "detail": err[-300:]}
        commit = out.split()[0]
    path = os.path.join(store.run_dir, "src")
    if not os.path.exists(os.path.join(path, ".git")):
        _run(["git", "init", "-q", path])
        _run(["git", "remote", "add", "origin", url], cwd=path)
    code, _, err = _run(["git", "fetch", "-q", "--depth", "1", "origin", commit], cwd=path)
    if code == 0:
        code, _, err = _run(["git", "checkout", "-q", "FETCH_HEAD"], cwd=path)
    if code != 0:
        store.stage("clone", "failed", "FETCH_FAILED")
        return {"status": "failed", "reason": "FETCH_FAILED", "detail": err[-300:]}
    locks = sorted(os.path.relpath(os.path.join(d, f), path) for d, _, fs in os.walk(path)
                   if "/.git" not in d for f in fs if f in LOCKFILES)
    # packages built from this checkout itself (Cargo.lock entries with no source line)
    first_party = []
    for lk in locks:
        if lk.endswith("Cargo.lock"):
            for block in open(os.path.join(path, lk)).read().split("[[package]]")[1:]:
                if "\nsource = " not in block:
                    first_party.append(re.search(r'name = "([^"]+)"', block).group(1))
    eid = store.add("repo", "git", {"repo": "github.com/%s/%s" % (owner, name), "commit": commit,
                                     "lockfiles": locks, "lockfile_count": len(locks),
                                     "first_party": sorted(set(first_party)),
                                     "first_party_count": len(set(first_party))})
    store.stage("clone", "ok" if locks else "partial", None if locks else "NO_LOCKFILE")
    return {"status": "ok" if locks else "partial", "evidence": eid, "lockfiles": locks,
            "note": None if locks else "no lockfile: the dependency list will only be what manifests declare"}


def generate_sbom(store):
    """CycloneDX 1.6 SBOM of the pinned checkout with Syft."""
    store.need("clone")
    src = os.path.join(store.run_dir, "src")
    out = os.path.join(store.run_dir, "sbom.cdx.json")
    code, _, err = _run(["syft", "scan", "dir:" + src, "-q", "-o", "cyclonedx-json@1.6=" + out])
    if code != 0 or not os.path.exists(out):
        store.stage("sbom", "failed", "SYFT_FAILED")
        return {"status": "failed", "reason": "SYFT_FAILED", "detail": err[-300:]}
    doc = json.load(open(out))
    pkgs = [c for c in doc.get("components", []) if c.get("purl")]
    by_type = {}
    for c in pkgs:
        t = c["purl"].split(":", 1)[1].split("/", 1)[0]
        by_type[t] = by_type.get(t, 0) + 1
    edges = sum(len(d.get("dependsOn", [])) for d in doc.get("dependencies", []))
    _, ver, _ = _run(["syft", "version"])
    syft_ver = re.search(r"Version:\s+(\S+)", ver).group(1) if "Version:" in ver else "unknown"
    eid = store.add("sbom", "syft " + syft_ver, {"packages": len(pkgs), "by_type": by_type,
                                                 "dependency_edges": edges, "file": "sbom.cdx.json"})
    status = "ok" if pkgs else "partial"
    store.stage("sbom", status, None if pkgs else "SBOM_HAS_NO_PACKAGES")
    return {"status": status, "evidence": eid, "packages": len(pkgs), "by_type": by_type,
            "dependency_edges": edges}


def _sbom_packages(store):
    doc = json.load(open(os.path.join(store.run_dir, "sbom.cdx.json")))
    seen, out = set(), []
    for c in doc.get("components", []):
        p = (c.get("purl") or "").split("?")[0]  # Syft adds a package-id qualifier per occurrence
        if p and p not in seen and c.get("version"):
            seen.add(p)
            out.append({"purl": p, "name": c["name"], "version": c["version"],
                        "system": p.split(":", 1)[1].split("/", 1)[0]})
    return out


def scan_vulns(store):
    """osv-scanner on every lockfile in the checkout. RustSec 'informational' notices
    (unmaintained, unsound) are kept apart from vulnerabilities."""
    store.need("clone")
    src = os.path.join(store.run_dir, "src")
    # --no-ignore: the checkout sits under runs/, which this repo's .gitignore excludes
    code, out, err = _run(["osv-scanner", "scan", "source", "--no-ignore", "-r", src, "--format", "json"])
    if not out.strip():
        store.stage("vulns", "failed", "OSV_SCANNER_FAILED")
        return {"status": "failed", "reason": "OSV_SCANNER_FAILED", "detail": err[-300:]}
    vulns, notices = [], []
    for res in json.loads(out).get("results", []):
        for pk in res.get("packages", []):
            for v in pk.get("vulnerabilities", []):
                # RustSec marks notices (unmaintained, unsound) per affected range
                info = next((a["database_specific"]["informational"] for a in v.get("affected", [])
                             if (a.get("database_specific") or {}).get("informational")), None)
                rec = {"package": pk["package"]["name"], "version": pk["package"]["version"],
                       "ecosystem": pk["package"].get("ecosystem"), "id": v["id"],
                       "aliases": v.get("aliases", []), "summary": (v.get("summary") or "")[:160]}
                if info:
                    rec["kind"] = info
                    notices.append(store.add("advisory_notice", "osv-scanner", rec))
                else:
                    vulns.append(store.add("vulnerability", "osv-scanner", rec))
    total = store.add("vuln_summary", "osv-scanner", {"vulnerabilities": len(vulns), "notices": len(notices),
                                                      "vulnerability_ids": vulns, "notice_ids": notices})
    store.stage("vulns", "ok")
    return {"status": "ok", "evidence": total, "vulnerabilities": vulns, "notices": notices}


def link_repositories(store, limit=400):
    """Package version -> source repository, with how the link is known: a SLSA attestation
    (attested), registry metadata, or a git dependency's own URL. deps.dev is the source."""
    store.need("sbom")
    counts = {"attested": 0, "registry metadata": 0, "git dependency": 0, "ci action": 0, "none": 0}
    ids = []
    own = set()
    for e in store.of_kind("repo"):
        own |= set(e["data"].get("first_party", []))
    for p in _sbom_packages(store)[:limit]:
        if p["system"] == "cargo" and p["name"] in own:
            continue  # built from this checkout, not inherited
        if p["system"] == "github":  # a GitHub Action used in CI: the purl names its repository
            owner_repo = p["purl"].split("pkg:github/", 1)[1].split("@")[0]
            rec = {"purl": p["purl"], "repo": "github.com/" + "/".join(owner_repo.split("/")[:2]),
                   "how": "ci action", "scope": "ci"}
            counts["ci action"] += 1
            ids.append(store.add("repo_link", "purl", rec))
            continue
        sysname = {"pypi": "pypi", "cargo": "cargo", "npm": "npm", "golang": "go", "maven": "maven"}.get(p["system"])
        q = urllib.parse.urlparse(p["purl"]).query if "?" in p["purl"] else ""
        if "vcs_url=" in q:
            repo = re.search(r"github\.com[/%3A]+([^/&?]+)/([^/&?#@.]+)", urllib.parse.unquote(q))
            rec = {"purl": p["purl"], "repo": repo and "github.com/%s/%s" % repo.groups(), "how": "git dependency"}
        elif not sysname:
            rec = {"purl": p["purl"], "repo": None, "how": "none", "reason": "ECOSYSTEM_NOT_SUPPORTED"}
        else:
            st, j = _get("https://api.deps.dev/v3/systems/%s/packages/%s/versions/%s" % (
                sysname, urllib.parse.quote(p["name"], safe=""), urllib.parse.quote(p["version"], safe="")))
            if st != 200:
                rec = {"purl": p["purl"], "repo": None, "how": "none",
                       "reason": "NOT_IN_REGISTRY" if st == 404 else "DEPSDEV_UNAVAILABLE"}
            else:
                repo = None
                for l in j.get("links", []):
                    if l.get("label") == "SOURCE_REPO":
                        m = re.search(r"github\.com/([^/#?]+)/([^/#?]+)", l["url"])
                        if m:
                            repo = "github.com/%s/%s" % (m.group(1), m.group(2).removesuffix(".git"))
                            break
                how = ("attested" if j.get("slsaProvenances") else "registry metadata") if repo else "none"
                rec = {"purl": p["purl"], "repo": repo, "how": how}
                if not repo:
                    rec["reason"] = "NO_SOURCE_REPO_LINK"
        counts[rec["how"]] += 1
        ids.append(store.add("repo_link", "deps.dev", rec))
    summary = store.add("link_summary", "deps.dev", {**{k.replace(" ", "_"): v for k, v in counts.items()},
                                                    "packages": len(ids)})
    store.stage("links", "ok" if counts["none"] == 0 else "partial",
                None if counts["none"] == 0 else "SOME_PACKAGES_HAVE_NO_REPO")
    return {"status": "ok", "evidence": summary, "counts": counts}


def get_scorecards(store):
    """OpenSSF Scorecard for every linked repository, plus the analysed repository itself.
    Public API only: a repository it doesn't cover becomes UNKNOWN / NO_SCORECARD_RESULT."""
    store.need("clone", "links")
    repos = {e["data"]["repo"] for e in store.of_kind("repo_link") if e["data"].get("repo")}
    repos |= {e["data"]["repo"] for e in store.of_kind("repo")}
    found, unknown, low = 0, 0, 0
    for r in sorted(repos):
        st, j = _get("https://api.securityscorecards.dev/projects/" + r)
        if st == 200 and j and "score" in j:
            store.add("scorecard", "api.securityscorecards.dev " + j["scorecard"]["version"],
                      {"repo": r, "score": j["score"], "date": j["date"], "state": "LOW" if j["score"] < 4 else "OK"})
            found += 1
            low += j["score"] < 4
        else:
            store.add("scorecard", "api.securityscorecards.dev",
                      {"repo": r, "score": None, "state": "UNKNOWN",
                       "reason": "NO_SCORECARD_RESULT" if st == 404 else "SCORECARD_API_UNAVAILABLE"})
            unknown += 1
    s = store.add("scorecard_summary", "agent", {"repos": len(repos), "scored": found, "unknown": unknown,
                                                 "low": low, "threshold": 4})
    store.stage("scorecard", "ok" if unknown == 0 else "partial", None if unknown == 0 else "SOME_REPOS_UNSCORED")
    return {"status": "ok" if unknown == 0 else "partial", "evidence": s, "scored": found, "unknown": unknown,
            "low": low}


def query_guac(store):
    """Cross-check against a running GUAC (the BEAR pipeline's graph). If no GUAC is
    reachable the stage is skipped with a reason; the report must say so."""
    try:
        req = urllib.request.Request(GQL, data=json.dumps({"query": "{ scorecards(scorecardSpec: {}) { id } "
                                                                    "IsDependency(isDependencySpec: {}) { id } }"}).encode(),
                                     headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=20) as r:
            d = json.load(r)["data"]
    except Exception:
        eid = store.stage("guac", "skipped", "GUAC_NOT_RUNNING")
        return {"status": "skipped", "reason": "GUAC_NOT_RUNNING", "evidence": eid}
    eid = store.add("guac", "guac graphql", {"is_dependency": len(d["IsDependency"]), "scorecards": len(d["scorecards"])})
    store.stage("guac", "ok")
    return {"status": "ok", "evidence": eid}


BULK = ("repo_link", "scorecard")  # one record per package or repository: hundreds of them


def list_evidence(store, kind=None, limit=25):
    """What the store holds, so the model can pick IDs to cite. Without a kind it returns the
    summary records and only counts the bulk ones, which keeps the answer small enough for a
    free-tier model's per-request token limit."""
    every = list(store.items.values())
    rows = [e for e in every if (e["kind"] == kind if kind else e["kind"] not in BULK)]
    out = {"stages": store.state, "count": len(rows), "shown": min(len(rows), limit),
           "items": [{"id": e["id"], "kind": e["kind"], "data": e["data"]} for e in rows[:limit]]}
    if not kind:
        out["also_stored"] = {k: sum(e["kind"] == k for e in every) for k in BULK}
    return out
