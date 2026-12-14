# Agent layer: a report for one repository, with every number traceable

Give it a GitHub repository; it pins a commit, runs Syft, osv-scanner, deps.dev and
OpenSSF Scorecard (and queries GUAC if one is running), and writes a short report in which
every value carries the ID of the evidence it came from.

```bash
# model-driven, on Groq's free tier (key in agent/.env as GROQ_API_KEY=..., git-ignored)
python3 agent.py https://github.com/mohu-org/mohu --commit 7bd6355d6f510102cbe1f2325b0e53fd29eb0f6f --backend groq --out runs/groq-gpt-oss-120b
# fixed tool order and template wording, no model
python3 agent.py https://github.com/mohu-org/mohu --commit 7bd6355d6f510102cbe1f2325b0e53fd29eb0f6f --no-llm
python3 test_gate.py
```

Backends: `anthropic` (Claude, `claude-opus-5-5`, `ANTHROPIC_API_KEY`), `groq`
(`openai/gpt-oss-120b` by default, `GROQ_API_KEY`), `gemini` (`GEMINI_API_KEY`) and
`ollama` (a local model, no key). All but the first share one loop over the
OpenAI-compatible chat API. The gate doesn't trust any of them.

`runs/<backend>/<owner>__<repo>/` keeps the SBOM, `evidence.jsonl` (one JSON line per fact,
append-only), `trace.jsonl` (one line per model turn), `sections.json` (what the model
submitted) and `report.md`. The pinned checkout is cloned there too but not committed.

## What the model is allowed to do

| The model does | The model never does |
|---|---|
| choose which tool to run next and react to a failed or partial stage | produce a score, count, version, date or advisory ID |
| decide what goes in the report and in what order | change or drop evidence (the store is append-only and lives outside the conversation) |
| write the connecting sentences | call a tool that isn't listed, or reach the network itself |

The report is submitted through `submit_report`. Facts appear only as placeholders such as
`{{E12.score}}`. `evidence.validate` rejects a report that has a digit or an advisory ID
outside a placeholder, or that cites evidence that doesn't exist; the rejection goes back to
the model as a tool error and it has to fix the report. `evidence.render` then fills the
placeholders from the store and tags each value with its ID, e.g. `3 [E12]`.

## Design choices

- **Model and API.** A loop written here (`agent.py`), not an agent framework: Claude through
  the Messages API, or any model behind an OpenAI-compatible API (Groq, Gemini, Ollama). The loop is where the
  gate sits, so it should be code that can be read in full; the tools need local binaries
  (Syft, osv-scanner, GUAC), so the loop runs next to them. `strict` tool schemas keep tool
  inputs valid; server-side refusal fallbacks are on.
- **State.** `Store` holds the evidence and a status per stage (`clone`, `sbom`, `vulns`,
  `links`, `scorecard`, `guac`, `report`). Every tool checks its preconditions and refuses
  with a reason (`run sbom first`) instead of running on missing input. A rerun resumes
  from what is already in `evidence.jsonl`.
- **Failures.** A tool that fails returns `failed` plus a reason code; a crash is caught and
  becomes `TOOL_ERROR`. Missing answers are stored as UNKNOWN with a reason
  (`NO_SCORECARD_RESULT`, `NO_SOURCE_REPO_LINK`, `NOT_IN_REGISTRY`, `GUAC_NOT_RUNNING`), and
  the report has a "What is missing" section built from them. Nothing is silently zero.
- **No-LLM mode.** `--no-llm` (or no credential) runs the same tools in a fixed order and
  uses a template narrative that is labelled as such and passes the same gate. This is the
  baseline the model-driven run is compared against.

## How it plugs into the BEAR pipeline

The tools are thin wrappers over the same steps as the study pipeline (`../prototype`,
`../experiment`): same tool versions, same reason codes, same LOW threshold. The study
itself never goes through the agent: its tables come from the pipeline directly. The agent
is for the question a maintainer asks after reading a help card: "what does this look
like for *my* repository?"

## How it is evaluated

1. **Faithfulness (hard rule):** every value in a report traces to an evidence record
   (checked by the gate; `test_gate.py` has 14 cases: invented numbers, numbers written as
   words, invented CVEs, a made-up scale, a digit in a heading, missing evidence IDs and
   fields, malformed and nested placeholders. Results: `test-results.txt`).
2. **Agreement with the pipeline:** on the experiment's consumers and the prototype's
   roots, the evidence the agent collects must equal what the pipeline collects for the
   same pinned inputs (counts, scored/UNKNOWN repos, OSV IDs).
3. **Completeness:** every failed, partial or skipped stage appears in "What is missing".
4. **Reliability:** repeated runs on a fixed set of repositories: share of runs that end
   with an accepted report, turns and tool calls used, gate rejections per run. Compared
   with the fixed-plan baseline, the model has to be at least as complete to be worth it.

## Model-driven runs

Two thin adapters, not one common interface: `run_llm` speaks Anthropic's Messages API and
`run_chat` speaks the OpenAI-compatible chat API (Groq, Gemini, Ollama). They only translate
requests and tool calls. The system prompt, tool definitions, tool code, evidence store and
gate are shared. The Claude adapter hasn't been run against the live API yet.

Five runs of `openai/gpt-oss-120b` on Groq's free tier, Mohu at `7bd6355`, 2026-12-15:
`runs/groq-gpt-oss-120b/` and `runs/repeat/run-1..4/`.
`python3 summarise_runs.py runs/groq-gpt-oss-120b runs/repeat/run-*` prints one line each.

| | |
|---|---|
| accepted report | 5 of 5 |
| turns | 10, 11, 11, 11, 14 (limit 20) |
| gate rejections | 1 each: four cited `E9.data.package` for `E9.package`, one wrote "Three" |
| stages | all six called in order; GUAC skipped each time (`GUAC_NOT_RUNNING`, no server running) |
| evidence (184 crates, 25 GitHub Actions, 3 vulnerabilities, 36 LOW repositories) | identical in all 5 |
| report calls LOW scores "low confidence" | 3 of 5 |

A sixth run hit Groq's free limit of 100 requests a day and was stopped. Five runs on one
repository show the loop works; they don't show it is reliable. The evaluation below needs
more repositories and more runs.

Getting there found four problems, each now fixed and tested:

- osv-scanner skips files matched by `.gitignore`, and the checkout lives under the
  ignored `runs/` folder, so the scan found nothing (`--no-ignore`).
- The gate only knew one-level fields, so a small local model (qwen3:8b) kept writing
  `{{E3.by_type.cargo}}` and being told only that it had "written a number". Nested
  fields are now allowed and every rejection says what to change.
- An earlier accepted report said "three advisories" in words. The gate now rejects
  counts written as words.
- Groq's free tier allows 8,000 tokens a minute, so `list_evidence` now returns summary
  records and only counts the hundreds of per-package ones.

What the gate can't catch, the accepted report shows: it calls LOW scores "low-confidence
scores" and says the notices have no details, when they are in the store. Every value is
right and traceable; two phrases around them are wrong. That is what the human read in the
evaluation is for.
