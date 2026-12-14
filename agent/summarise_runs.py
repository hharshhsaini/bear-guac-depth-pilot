"""One line per model-driven run: did it end with an accepted report, how many turns,
tool calls and gate rejections it took, and whether the evidence it collected matches
across runs. Usage: python3 summarise_runs.py runs/groq-gpt-oss-120b runs/repeat/run-*"""
import glob, json, os, sys

def summary(run_dir):
    d = glob.glob(os.path.join(run_dir, "*", "trace.jsonl"))
    if not d:
        return None
    d = os.path.dirname(d[0])
    turns = [json.loads(l) for l in open(os.path.join(d, "trace.jsonl"))]
    calls = [c for t in turns for c in t["calls"]]
    ev = [json.loads(l) for l in open(os.path.join(d, "evidence.jsonl"))]
    by_kind = lambda k: [e["data"] for e in ev if e["kind"] == k]
    sbom, vulns, cards = by_kind("sbom"), by_kind("vuln_summary"), by_kind("scorecard_summary")
    return {
        "run": run_dir,
        "accepted": os.path.exists(os.path.join(d, "report.md")),
        "turns": len(turns),
        "tool_calls": len(calls),
        "gate_rejections": sum(c.get("result") == "rejected by gate" for c in calls),
        "stages_run": sorted({c["tool"] for c in calls} - {"list_evidence", "submit_report"}),
        "seconds": sum(t["seconds"] for t in turns),
        "evidence": [sbom[-1]["packages"] if sbom else None,
                     vulns[-1]["vulnerabilities"] if vulns else None,
                     cards[-1]["low"] if cards else None],
    }

rows = [r for r in (summary(a) for a in sys.argv[1:]) if r]
for r in rows:
    print(json.dumps(r))
ok = [r for r in rows if r["accepted"]]
print("accepted %d of %d; turns %s; gate rejections %s; evidence (packages, vulnerabilities, LOW) identical across runs: %s"
      % (len(ok), len(rows), sorted(r["turns"] for r in rows), sorted(r["gate_rejections"] for r in rows),
         len({json.dumps(r["evidence"]) for r in rows}) == 1))
