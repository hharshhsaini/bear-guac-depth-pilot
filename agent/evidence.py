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
# {{E12}}, {{E12.score}}, or a path into a nested record such as {{E3.by_type.cargo}}
PLACEHOLDER = re.compile(r"\{\{(E\d+)((?:\.[A-Za-z_][A-Za-z0-9_-]*)*)\}\}")
BRACES = re.compile(r"\{\{.*?\}\}")
# counts written as words are numbers too ("three advisories"); "one" is left out because
# "one of the repositories" is ordinary prose
NUMBER_WORD = re.compile(r"\b(two|three|four|five|six|seven|eight|nine|ten|eleven|twelve|thirteen|fourteen|"
                         r"fifteen|sixteen|seventeen|eighteen|nineteen|twenty|thirty|forty|fifty|sixty|"
                         r"seventy|eighty|ninety|hundreds?|thousands?|millions?|dozens?|half|twice|"
                         r"single-digit|double-digit)\b", re.I)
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


def lookup(data, path):
    """Follow a dotted path into a record. Returns (found, value)."""
    v = data
    for key in [k for k in path.split(".") if k]:
        if not isinstance(v, dict) or key not in v:
            return False, None
        v = v[key]
    return True, v


def validate(sections, store):
    """Return a list of problems. Empty list means the report can be rendered.
    Each problem says what to change, because the model has to fix it from the message alone."""
    problems = []
    for i, sec in enumerate(sections):
        for field in ("heading", "text"):
            text = sec.get(field, "")
            for eid, path in PLACEHOLDER.findall(text):
                if eid not in store.items:
                    problems.append("section %d cites %s, which is not in the evidence" % (i, eid))
                elif path and not lookup(store.items[eid]["data"], path)[0]:
                    data = store.items[eid]["data"]
                    problems.append("section %d asks for %s%s, which that evidence doesn't have; its fields are: %s"
                                    % (i, eid, path, ", ".join(sorted(data)) if isinstance(data, dict) else "none"))
            bare = PLACEHOLDER.sub("", text)
            for bad in BRACES.findall(bare):
                problems.append("section %d has a malformed placeholder %s; write {{E12}} or {{E12.field}}"
                                % (i, bad[:60]))
            bare = BRACES.sub("", bare)
            if re.search(r"\d", bare):
                problems.append("section %d has a number written by the model: %r; replace every number with a placeholder for the evidence it came from"
                                % (i, re.search(r"[^.]*\d[^.]*", bare).group(0).strip()[:80]))
            w = NUMBER_WORD.search(bare)
            if w and not re.search(r"\d", bare):
                problems.append("section %d writes a number in words (%r); use a placeholder for it" % (i, w.group(0)))
            if ADVISORY.search(bare):
                problems.append("section %d names an advisory outside a placeholder" % i)
    return problems


def render(sections, store):
    def fill(m):
        e = store.items[m.group(1)]
        v = lookup(e["data"], m.group(2))[1] if m.group(2) else e["data"]
        if isinstance(v, dict):
            v = ", ".join("%s %s" % (k, x) for k, x in sorted(v.items()))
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
