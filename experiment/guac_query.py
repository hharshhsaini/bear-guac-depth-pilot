#!/usr/bin/env python3
"""Read back what GUAC holds after ingest and certifiers, in the same shape as collect.py.

Prints one JSON document: dependency edges (with type), package -> source links,
Scorecard results per source, and OSV findings per package version.
"""
import json
import os
import urllib.request

GQL = os.environ.get("GUAC_GQL", "http://localhost:8090/query")
PKG = "type namespaces { namespace names { name versions { version } } }"
SRC = "type namespaces { namespace names { name } }"


def q(query):
    req = urllib.request.Request(GQL, data=json.dumps({"query": query}).encode(),
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=120) as r:
        body = json.load(r)
    if body.get("errors"):
        raise SystemExit(json.dumps(body["errors"])[:2000])
    return body["data"]


def flat_pkg(p):
    ns = p["namespaces"][0]
    nm = ns["names"][0]
    ver = nm["versions"][0]["version"] if nm.get("versions") else ""
    return {"type": p["type"], "namespace": ns["namespace"], "name": nm["name"].lower(), "version": ver}


def flat_src(s):
    ns = s["namespaces"][0]
    return "%s/%s" % (ns["namespace"], ns["names"][0]["name"])


deps = q("{ IsDependency(isDependencySpec: {}) { dependencyType package { %s } dependencyPackage { %s } } }"
         % (PKG, PKG))["IsDependency"]
srcs = q("{ HasSourceAt(hasSourceAtSpec: {}) { package { %s } source { %s } } }" % (PKG, SRC))["HasSourceAt"]
cards = q("{ scorecards(scorecardSpec: {}) { source { %s } scorecard { aggregateScore timeScanned } } }"
          % SRC)["scorecards"]
vulns = q("{ CertifyVuln(certifyVulnSpec: {}) { package { %s } vulnerability { type vulnerabilityIDs { vulnerabilityID } } } }"
          % PKG)["CertifyVuln"]

print(json.dumps({
    "is_dependency": [{"from": flat_pkg(d["package"]), "to": flat_pkg(d["dependencyPackage"]),
                       "type": d["dependencyType"]} for d in deps],
    "has_source_at": [{"package": flat_pkg(s["package"]), "source": flat_src(s["source"])} for s in srcs],
    "scorecards": [{"source": flat_src(c["source"]), "score": c["scorecard"]["aggregateScore"],
                    "date": c["scorecard"]["timeScanned"]} for c in cards],
    "vulns": [{"package": flat_pkg(v["package"]), "type": v["vulnerability"]["type"],
               "ids": [i["vulnerabilityID"] for i in v["vulnerability"]["vulnerabilityIDs"]]}
              for v in vulns],
}, indent=1, sort_keys=True))
