"""Evidence store, run state, and the report gate.

The rule this file enforces: the model never writes a number or an advisory ID.
Tools put facts into the store and get back IDs (E1, E2, ...). The report the model
submits may only refer to those facts through placeholders like {{E7.score}}; the
renderer fills them in from the store. The validator rejects any report that has a
digit or an advisory ID outside a placeholder, or that cites an ID that doesn't exist.
"""
import json
import os
import re
import time

STAGES = ["clone", "sbom", "vulns", "links", "scorecard", "guac", "report"]
PLACEHOLDER = re.compile(r"\{\{(E\d+)(?:\.([A-Za-z_][A-Za-z0-9_]*))?\}\}")
ADVISORY = re.compile(r"\b(CVE-\d|GHSA-|RUSTSEC-\d|PYSEC-\d|OSV-\d)", re.I)


class Store:
    """Append-only evidence log, one JSON line per fact, kept on disk so a run can resume."""

    def __init__(self, run_dir):
        self.run_dir = run_dir
        os.makedirs(run_dir, exist_ok=True)
        self.path = os.path.join(run_dir, "evidence.jsonl")
        self.items = {}
        self.state = {s: "pending" for s in STAGES}
        if os.path.exists(self.path):
            for line in open(self.path):
                e = json.loads(line)
                if e["kind"] == "stage":
                    self.state[e["data"]["stage"]] = e["data"]["status"]
                self.items[e["id"]] = e

    def add(self, kind, source, data):
        eid = "E%d" % (len(self.items) + 1)
        e = {"id": eid, "kind": kind, "source": source, "time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
             "data": data}
        self.items[eid] = e
        with open(self.path, "a") as f:
            f.write(json.dumps(e, sort_keys=True) + "\n")
        return eid

    def stage(self, name, status, reason=None):
        """status is ok, partial, failed or skipped. A failed or skipped stage is not an
        error for the run: the report has to say what is missing and why."""
        self.state[name] = status
        return self.add("stage", "agent", {"stage": name, "status": status, "reason": reason})

    def need(self, *stages):
        missing = [s for s in stages if self.state.get(s) not in ("ok", "partial")]
        if missing:
            raise PreconditionError("run %s first" % ", ".join(missing))

    def of_kind(self, kind):
        return [e for e in self.items.values() if e["kind"] == kind]


class PreconditionError(Exception):
    pass


def validate(sections, store):
    """Return a list of problems. Empty list means the report can be rendered."""
    problems = []
    for i, sec in enumerate(sections):
        for field in ("heading", "text"):
            text = sec.get(field, "")
            for eid, attr in PLACEHOLDER.findall(text):
                if eid not in store.items:
                    problems.append("section %d cites %s, which is not in the evidence" % (i, eid))
                elif attr and attr not in store.items[eid]["data"]:
                    problems.append("section %d asks for %s.%s, which that evidence doesn't have" % (i, eid, attr))
            bare = PLACEHOLDER.sub("", text)
            if re.search(r"\d", bare):
                problems.append("section %d has a number written by the model: %r"
                                % (i, re.search(r"[^.]*\d[^.]*", bare).group(0).strip()[:80]))
            if ADVISORY.search(bare):
                problems.append("section %d names an advisory outside a placeholder" % i)
    return problems


def render(sections, store):
    def fill(m):
        e = store.items[m.group(1)]
        v = e["data"].get(m.group(2)) if m.group(2) else e["data"]
        if isinstance(v, float):
            v = ("%.1f" % v)
        if isinstance(v, list):
            v = ", ".join(map(str, v)) if v else "none"
        return "%s [%s]" % (v, m.group(1))
    out = []
    for sec in sections:
        out.append("## " + PLACEHOLDER.sub(fill, sec["heading"]))
        out.append(PLACEHOLDER.sub(fill, sec["text"]))
    return "\n\n".join(out)
