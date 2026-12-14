#!/usr/bin/env python3
"""Inherited-risk report for one GitHub repository.

    python3 agent.py https://github.com/OWNER/REPO [--commit SHA] [--no-llm]

With an Anthropic credential the tool calls are chosen by Claude (claude-opus-5-5) in a
plain Messages API tool-use loop. With --backend groq, gemini or ollama the same loop runs
through an OpenAI-compatible API: free tiers, or a local model with no key at all. With --no-llm (or no model) a fixed plan
runs the same tools in the same order and the narrative is a template, labelled as such.
Either way every number in the report comes from the evidence store, never from the model.
"""
import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request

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
ID outside a placeholder, and you will be told why; fix it and submit again. Counts written
as words ("three") are numbers too. Cite one field rather than a whole record where you can:
{{E3.packages}} reads better than {{E3}}; list_evidence shows each record's fields.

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


def check_sections(x):
    """Small models sometimes send the array as a JSON string or with extra keys."""
    if isinstance(x, str):
        try:
            x = json.loads(x)
        except ValueError:
            return None
    if not isinstance(x, list) or not x:
        return None
    if not all(isinstance(e, dict) and isinstance(e.get("heading"), str) and isinstance(e.get("text"), str) for e in x):
        return None
    return [{"heading": e["heading"], "text": e["text"]} for e in x]


PROVIDERS = {  # OpenAI-compatible chat endpoints: (base URL, key variable, default model)
    "groq": ("https://api.groq.com/openai/v1", "GROQ_API_KEY", "openai/gpt-oss-120b"),
    "gemini": ("https://generativelanguage.googleapis.com/v1beta/openai", "GEMINI_API_KEY", "gemini-2.5-flash"),
    "ollama": ("http://localhost:11434/v1", None, "qwen3:8b"),
}


def load_env(path=os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env")):
    """KEY=value lines from agent/.env (git-ignored), so a key never goes on the command line."""
    if os.path.exists(path):
        for line in open(path):
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


def run_chat(store, repo_url, commit, provider, model):
    """Same loop as run_llm, on any OpenAI-compatible chat API (Groq, Gemini, Ollama)."""
    base, key_var, _ = PROVIDERS[provider]
    headers = {"Content-Type": "application/json", "User-Agent": "bear-agent"}
    if key_var:
        headers["Authorization"] = "Bearer " + os.environ[key_var]
    fns = [{"type": "function", "function": {"name": t["name"], "description": t["description"],
                                             "parameters": t["input_schema"]}} for t in tool_defs()]
    messages = [{"role": "system", "content": SYSTEM},
                {"role": "user", "content": "Analyse %s and submit the report." % repo_url}]
    trace = open(os.path.join(store.run_dir, "trace.jsonl"), "w")

    def log(**kw):
        trace.write(json.dumps(kw, sort_keys=True) + "\n")
        trace.flush()

    def post(body):
        for attempt in range(4):  # free tiers answer 429 when the per-minute budget is spent
            req = urllib.request.Request(base + "/chat/completions", data=json.dumps(body).encode(), headers=headers)
            try:
                with urllib.request.urlopen(req, timeout=600) as r:
                    return json.load(r)
            except urllib.error.HTTPError as e:
                if e.code != 429 or attempt == 3:
                    raise SystemExit("%s API error %d: %s" % (provider, e.code, e.read()[:500]))
                time.sleep(float(e.headers.get("retry-after") or 20))

    def compact():
        """Free tiers cap tokens per request (Groq: 8,000 a minute). When list_evidence is asked
        for the same kind twice, only the latest answer stays in full."""
        latest = {}
        for m in messages:
            if m.get("role") == "tool" and m.get("name") == "list_evidence":
                k = m.get("kind_asked")
                if k in latest:
                    latest[k]["content"] = json.dumps({"note": "same as the later list_evidence answer for this kind"})
                latest[k] = m

    for turn in range(1, MAX_TURNS + 1):
        t0 = time.time()
        compact()
        sent = [{k: v for k, v in m.items() if k != "kind_asked"} for m in messages]
        resp = post({"model": model, "messages": sent, "tools": fns, "temperature": 0})
        choice = resp["choices"][0]
        msg = choice["message"]
        keep = {"role": "assistant", "content": msg.get("content") or ""}
        if msg.get("tool_calls"):
            keep["tool_calls"] = msg["tool_calls"]
        messages.append(keep)
        usage = resp.get("usage") or {}
        step = {"turn": turn, "model": resp.get("model", model), "provider": provider,
                "stop_reason": choice.get("finish_reason"), "seconds": round(time.time() - t0),
                "tokens": {"in": usage.get("prompt_tokens"), "out": usage.get("completion_tokens")},
                "text": (msg.get("content") or "")[:600], "calls": []}
        uses = msg.get("tool_calls") or []
        if not uses:
            log(**step)
            messages.append({"role": "user", "content": "Use submit_report to finish."})
            continue
        for u in uses:
            name, args = u["function"]["name"], u["function"].get("arguments") or {}
            if isinstance(args, str):
                try:
                    args = json.loads(args) if args.strip() else {}
                except ValueError:
                    args = {}
            if name == "submit_report":
                sections = check_sections(args.get("sections"))
                if sections is None:
                    out, err = {"status": "rejected", "problems": ["sections must be a list of {heading, text} objects"]}, True
                    step["calls"].append({"tool": name, "result": "rejected: malformed input"})
                else:
                    problems = validate(sections, store)
                    if not problems:
                        step["calls"].append({"tool": name, "result": "accepted", "headings": [x["heading"] for x in sections]})
                        log(**step)
                        store.stage("report", "ok")
                        open(os.path.join(store.run_dir, "sections.json"), "w").write(json.dumps(sections, indent=1))
                        return sections
                    out, err = {"status": "rejected", "problems": problems}, True
                    step["calls"].append({"tool": name, "result": "rejected by gate", "problems": problems,
                                          "submitted": sections})
            elif name not in {t["name"] for t in tool_defs()}:
                out, err = {"status": "failed", "reason": "UNKNOWN_TOOL"}, True
                step["calls"].append({"tool": name, "error": True, "reason": "UNKNOWN_TOOL"})
            else:
                if name == "clone_repo" and "repo_url" not in args:
                    args["repo_url"] = repo_url
                out, err = call(store, name, args, commit)
                step["calls"].append({"tool": name, "input": args, "error": err,
                                      **{k: out[k] for k in ("status", "reason", "evidence") if k in out}})
            content = json.dumps(out)
            if len(content) > 4000:  # keep the request small; the full result is in the evidence log
                content = content[:4000] + ' ... (cut; ask list_evidence with a kind for the rest)"'
            messages.append({"role": "tool", "tool_call_id": u.get("id", name), "name": name,
                             "content": content, **({"kind_asked": args.get("kind")} if name == "list_evidence" else {})})
        log(**step)
    store.stage("report", "failed", "TURN_LIMIT")
    return None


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
    ap.add_argument("--backend", choices=["anthropic"] + sorted(PROVIDERS), default="anthropic")
    ap.add_argument("--model", help="model name for groq, gemini or ollama (each has a default)")
    ap.add_argument("--out", default="runs")
    a = ap.parse_args()
    slug = a.repo_url.rstrip("/").split("github.com/")[-1].replace("/", "__")
    store = Store(os.path.join(a.out, slug))
    t0 = time.time()
    load_env()
    if a.backend == "anthropic":
        key_var, model = "ANTHROPIC_API_KEY", MODEL
        have_key = bool(os.environ.get("ANTHROPIC_API_KEY") or os.environ.get("ANTHROPIC_AUTH_TOKEN"))
    else:
        _, key_var, default = PROVIDERS[a.backend]
        model = a.model or default
        have_key = key_var is None or bool(os.environ.get(key_var))
    use_llm = not a.no_llm and have_key
    if not a.no_llm and not use_llm:
        print("no %s: running the fixed plan, and the report says so" % key_var)
    who = "%s (%s)" % (model, a.backend)
    if use_llm and a.backend != "anthropic":
        sections = run_chat(store, a.repo_url, a.commit, a.backend, model)
    elif use_llm:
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
    by = ("Tool calls and wording chosen by %s; every value filled in from the evidence log." % who
          if use_llm else "Fixed tool order and template wording (no model).")
    md = "# Inherited risk report\n\n" + by + "\n\n" + render(sections, store) + "\n\nEvidence log: evidence.jsonl (%d records), %.0fs.\n" % (len(store.items), time.time() - t0)
    open(os.path.join(store.run_dir, "report.md"), "w").write(md)
    print(md)


if __name__ == "__main__":
    main()
