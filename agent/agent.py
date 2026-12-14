#!/usr/bin/env python3
"""Inherited-risk report for one GitHub repository.

    python3 agent.py https://github.com/OWNER/REPO [--commit SHA] [--no-llm]

With an Anthropic credential the tool calls are chosen by Claude (claude-opus-5-5) in a
plain Messages API tool-use loop; with --no-llm (or no credential) a fixed plan runs the
same tools in the same order and the narrative is a template, clearly labelled as such.
Either way every number in the report comes from the evidence store, never from the model.
"""
import argparse
import json
import os
import sys
import time

import tools
from evidence import Store, PreconditionError, validate, render

MODEL = "claude-opus-5-5"
MAX_TURNS = 20

SYSTEM = """You produce an inherited supply-chain risk report for one GitHub repository.

You have tools that run Syft, osv-scanner, deps.dev and OpenSSF Scorecard (and query GUAC
if it is running). Each tool stores what it found as evidence with an ID like E12 and tells
you those IDs. Run the stages you need, in an order that respects their dependencies. If a
tool fails or comes back partial, do not retry more than once: carry on and say in the
report what is missing and why, using the reason code the tool gave.

Write the report with submit_report. Never type a number, score, count, version or advisory
ID yourself. Refer to stored facts with placeholders: {{E12}} for a whole record or
{{E12.score}} for one field. The report is rejected if it contains a digit or an advisory
ID outside a placeholder, and you will be told why; fix it and submit again.

Report what the evidence shows, including UNKNOWN results. Do not rank projects as safe or
unsafe and do not recommend replacing a dependency; this report describes, it doesn't judge."""


def tool_defs():
    def t(name, desc, props=None, req=None):
        return {"name": name, "description": desc, "strict": True,
                "input_schema": {"type": "object", "properties": props or {}, "required": req or [],
                                 "additionalProperties": False}}
    return [
        t("clone_repo", "Pin the repository to one commit and fetch it. Run first.",
          {"repo_url": {"type": "string"}}, ["repo_url"]),
        t("generate_sbom", "Make a CycloneDX SBOM of the pinned checkout with Syft. Needs clone_repo."),
        t("scan_vulns", "Run osv-scanner on every lockfile. Needs clone_repo."),
        t("link_repositories", "Find each package's source repository and how the link is known, from deps.dev. Needs generate_sbom."),
        t("get_scorecards", "Get OpenSSF Scorecard results for the linked repositories. Needs link_repositories."),
        t("query_guac", "Cross-check against a running GUAC graph. Skipped with a reason if none is running."),
        t("list_evidence", "List stored evidence (optionally one kind) to find IDs to cite.",
          {"kind": {"type": "string"}}, []),
        t("submit_report", "Submit the final report as sections. Numbers and advisory IDs only through placeholders.",
          {"sections": {"type": "array", "items": {"type": "object", "properties": {
              "heading": {"type": "string"}, "text": {"type": "string"}},
              "required": ["heading", "text"], "additionalProperties": False}}}, ["sections"]),
    ]


def call(store, name, args, commit=None):
    """Run one tool. Errors go back to the model as is_error results; they never crash the run."""
    fn = {"clone_repo": lambda: tools.clone_repo(store, args["repo_url"], commit),
          "generate_sbom": lambda: tools.generate_sbom(store),
          "scan_vulns": lambda: tools.scan_vulns(store),
          "link_repositories": lambda: tools.link_repositories(store),
          "get_scorecards": lambda: tools.get_scorecards(store),
          "query_guac": lambda: tools.query_guac(store),
          "list_evidence": lambda: tools.list_evidence(store, args.get("kind"))}[name]
    try:
        return fn(), False
    except PreconditionError as e:
        return {"status": "failed", "reason": "PRECONDITION", "detail": str(e)}, True
    except Exception as e:  # a crashed tool is a failed stage, not a crashed run
        return {"status": "failed", "reason": "TOOL_ERROR", "detail": "%s: %s" % (type(e).__name__, e)}, True


def run_llm(store, repo_url, commit):
    import anthropic
    client = anthropic.Anthropic()
    messages = [{"role": "user", "content": "Analyse %s and submit the report." % repo_url}]
    # trace.jsonl: one line per turn with what the model asked for and what came back, so a
    # reader can follow the run without the API. Model text is kept; thinking is not returned.
    trace = open(os.path.join(store.run_dir, "trace.jsonl"), "w")

    def log(**kw):
        trace.write(json.dumps(kw, sort_keys=True) + "\n")
        trace.flush()

    for turn in range(1, MAX_TURNS + 1):
        resp = client.beta.messages.create(
            model=MODEL, max_tokens=16000, system=SYSTEM, tools=tool_defs(), messages=messages,
            output_config={"effort": "medium"},
            betas=["server-side-fallback-2026-07-01"],
            extra_body={"fallbacks": "default"})  # refusal fallback; older SDKs have no keyword for it
        messages.append({"role": "assistant", "content": resp.content})
        step = {"turn": turn, "model": resp.model, "stop_reason": resp.stop_reason,
                "tokens": {"in": resp.usage.input_tokens, "out": resp.usage.output_tokens},
                "text": " ".join(b.text for b in resp.content if b.type == "text")[:600], "calls": []}
        if resp.stop_reason == "refusal":
            log(**step)
            store.stage("report", "failed", "MODEL_REFUSED")
            return None
        uses = [b for b in resp.content if b.type == "tool_use"]
        if not uses:
            log(**step)
            messages.append({"role": "user", "content": "Use submit_report to finish."})
            continue
        results = []
        for u in uses:
            if u.name == "submit_report":
                problems = validate(u.input["sections"], store)
                if not problems:
                    step["calls"].append({"tool": u.name, "result": "accepted",
                                          "headings": [x["heading"] for x in u.input["sections"]]})
                    log(**step)
                    store.stage("report", "ok")
                    open(os.path.join(store.run_dir, "sections.json"), "w").write(json.dumps(u.input["sections"], indent=1))
                    return u.input["sections"]
                out, err = {"status": "rejected", "problems": problems}, True
                step["calls"].append({"tool": u.name, "result": "rejected by gate", "problems": problems})
            else:
                out, err = call(store, u.name, u.input, commit)
                step["calls"].append({"tool": u.name, "input": u.input, "error": err,
                                      **{k: out[k] for k in ("status", "reason", "evidence") if k in out}})
            results.append({"type": "tool_result", "tool_use_id": u.id, "content": json.dumps(out), "is_error": err})
        log(**step)
        messages.append({"role": "user", "content": results})
    store.stage("report", "failed", "TURN_LIMIT")
    return None


FIXED_PLAN = [("clone_repo", "clone"), ("generate_sbom", "sbom"), ("scan_vulns", "vulns"),
              ("link_repositories", "links"), ("get_scorecards", "scorecard"), ("query_guac", "guac")]


def template_sections(store):
    """Narrative used when no model ran. Same placeholder rules, same validator."""
    def last(kind):
        xs = store.of_kind(kind)
        return xs[-1]["id"] if xs else None
    repo, sbom, vs, links, sc = (last(k) for k in ("repo", "sbom", "vuln_summary", "link_summary", "scorecard_summary"))
    secs = []
    if repo:
        secs.append({"heading": "Scope", "text": "Repository {{%s.repo}} at commit {{%s.commit}}; lockfiles: {{%s.lockfiles}}; the repository's own crates, left out of the inherited set: {{%s.first_party_count}}." % ((repo,) * 4)})
    if sbom:
        secs.append({"heading": "Dependencies (Syft)", "text": "{{%s.packages}} packages by type {{%s.by_type}}; dependency edges in the SBOM: {{%s.dependency_edges}}." % (sbom, sbom, sbom)})
    if vs:
        v = store.items[vs]["data"]
        listed = " ".join("Vulnerability {{%s.id}} in {{%s.package}} {{%s.version}}." % (i, i, i) for i in v["vulnerability_ids"])
        listed += " " + " ".join("Notice {{%s.id}} ({{%s.kind}}) in {{%s.package}} {{%s.version}}." % (i, i, i, i) for i in v["notice_ids"])
        secs.append({"heading": "Advisories (OSV)", "text": "Vulnerabilities: {{%s.vulnerabilities}}. Informational notices, reported apart: {{%s.notices}}. %s" % (vs, vs, listed)})
    if links:
        secs.append({"heading": "Where the code comes from (deps.dev)", "text": "Attested links: {{%s.attested}}; registry metadata: {{%s.registry_metadata}}; git dependencies: {{%s.git_dependency}}; GitHub Actions used in CI: {{%s.ci_action}}; no link: {{%s.none}}." % ((links,) * 5)})
    if sc:
        secs.append({"heading": "Repository health (Scorecard)", "text": "Repositories: {{%s.repos}}; scored: {{%s.scored}}; UNKNOWN: {{%s.unknown}}; LOW (below {{%s.threshold}}): {{%s.low}}." % ((sc,) * 5)})
    gaps = [e for e in store.of_kind("stage") if e["data"]["status"] in ("partial", "failed", "skipped")]
    if gaps:
        secs.append({"heading": "What is missing", "text": " ".join("Stage {{%s.stage}}: {{%s.status}}, reason {{%s.reason}}." % ((g["id"],) * 3) for g in gaps)})
    secs.append({"heading": "Narrative", "text": "LLM step not run: this section is the fixed template, not model output."})
    return secs


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("repo_url")
    ap.add_argument("--commit")
    ap.add_argument("--no-llm", action="store_true")
    ap.add_argument("--out", default="runs")
    a = ap.parse_args()
    slug = a.repo_url.rstrip("/").split("github.com/")[-1].replace("/", "__")
    store = Store(os.path.join(a.out, slug))
    t0 = time.time()
    use_llm = not a.no_llm and (os.environ.get("ANTHROPIC_API_KEY") or os.environ.get("ANTHROPIC_AUTH_TOKEN"))
    if not a.no_llm and not use_llm:
        print("no ANTHROPIC_API_KEY: running the fixed plan, and the report says so")
    if use_llm:
        sections = run_llm(store, a.repo_url, a.commit)
    else:
        for name, stage in FIXED_PLAN:
            if store.state.get(stage) in ("ok", "partial"):  # resumed run: keep what's done
                continue
            out, err = call(store, name, {"repo_url": a.repo_url}, a.commit)
            print("%-18s %s" % (name, json.dumps({k: v for k, v in out.items() if k in ("status", "reason", "evidence")})))
        sections = template_sections(store)
        problems = validate(sections, store)
        if problems:
            sys.exit("template failed validation: %s" % problems)
        store.stage("report", "ok", "TEMPLATE_NO_LLM")
    if not sections:
        sys.exit("no report: see %s" % store.path)
    md = "# Inherited risk report\n\n" + render(sections, store) + "\n\nEvidence log: evidence.jsonl (%d records), %.0fs.\n" % (len(store.items), time.time() - t0)
    open(os.path.join(store.run_dir, "report.md"), "w").write(md)
    print(md)


if __name__ == "__main__":
    main()
