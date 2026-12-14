# Inherited risk report

## Scope

Repository github.com/mohu-org/mohu [E1] at commit 7bd6355d6f510102cbe1f2325b0e53fd29eb0f6f [E1]; lockfiles: Cargo.lock [E1]; the repository's own crates, left out of the inherited set: 18 [E1].

## Dependencies (Syft)

209 [E3] packages by type {'github': 25, 'cargo': 184} [E3]; dependency edges in the SBOM: 505 [E3].

## Advisories (OSV)

Vulnerabilities: 3 [E12]. Informational notices, reported apart: 4 [E12]. Vulnerability RUSTSEC-2026-0649 [E9] in serde_json [E9] 1.0.150 [E9]. Vulnerability RUSTSEC-2026-0650 [E10] in serde_json [E10] 1.0.150 [E10]. Vulnerability RUSTSEC-2026-0659 [E11] in serde_json [E11] 1.0.150 [E11]. Notice RUSTSEC-2026-0190 [E5] (unsound [E5]) in anyhow [E5] 1.0.102 [E5]. Notice RUSTSEC-2026-0442 [E6] (unsound [E6]) in arrow-data [E6] 54.3.1 [E6]. Notice RUSTSEC-2026-0543 [E7] (unmaintained [E7]) in chrono [E7] 0.4.44 [E7]. Notice RUSTSEC-2026-0486 [E8] (unsound [E8]) in rustix [E8] 1.1.4 [E8].

## Where the code comes from (deps.dev)

Attested links: 0 [E217]; registry metadata: 182 [E217]; git dependencies: 0 [E217]; GitHub Actions used in CI: 19 [E217]; no link: 2 [E217].

## Repository health (Scorecard)

Repositories: 130 [E349]; scored: 108 [E349]; UNKNOWN: 22 [E349]; LOW (below 4 [E349]): 36 [E349].

## What is missing

Stage links [E218]: partial [E218], reason SOME_PACKAGES_HAVE_NO_REPO [E218]. Stage scorecard [E350]: partial [E350], reason SOME_REPOS_UNSCORED [E350]. Stage guac [E351]: skipped [E351], reason GUAC_NOT_RUNNING [E351].

## Narrative

LLM step not run: this section is the fixed template, not model output.

Evidence log: evidence.jsonl (352 records), 68s.
