# Agent layer: a report for one repository, with every number traceable

Give it a GitHub repository; it pins a commit, runs Syft, osv-scanner, deps.dev and
OpenSSF Scorecard (and queries GUAC if one is running), and writes a short report in which
every value carries the ID of the evidence it came from.

```bash
python3 agent.py https://github.com/mohu-org/mohu --commit 7bd6355d6f510102cbe1f2325b0e53fd29eb0f6f --no-llm
python3 test_gate.py
```

`runs/<owner>__<repo>/` keeps the pinned checkout, the SBOM, `evidence.jsonl` (one JSON line
per fact, append-only) and `report.md`.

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

- **Model and API.** Claude (`claude-opus-5-5`) through the plain Messages API with a loop
  written here (`agent.py`, about 40 lines), not an agent framework. The loop is where the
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
   (checked by the gate; `test_gate.py` covers invented numbers, invented CVEs, a made-up
   scale, a digit in a heading, missing evidence IDs and fields).
2. **Agreement with the pipeline:** on the experiment's consumers and the prototype's
   roots, the evidence the agent collects must equal what the pipeline collects for the
   same pinned inputs (counts, scored/UNKNOWN repos, OSV IDs).
3. **Completeness:** every failed, partial or skipped stage appears in "What is missing".
4. **Reliability:** repeated runs on a fixed set of repositories: share of runs that end
   with an accepted report, turns and tool calls used, gate rejections per run. Compared
   with the fixed-plan baseline, the model has to be at least as complete to be worth it.

The model-driven run has not been run yet (no API key on the machine this was built on);
only the tool chain, the gate and the no-LLM mode have.
