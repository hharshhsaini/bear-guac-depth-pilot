# Inherited risk report

Tool calls and wording chosen by openai/gpt-oss-120b (groq); every value filled in from the evidence log.

## Repository Initialization

The target repository was successfully cloned (commit 7bd6355d6f510102cbe1f2325b0e53fd29eb0f6f, first_party ['mohu-array', 'mohu-buffer', 'mohu-core', 'mohu-demo', 'mohu-dtype', 'mohu-error', 'mohu-fft', 'mohu-index', 'mohu-io', 'mohu-masked', 'mohu-ops', 'mohu-random', 'mohu-simd', 'mohu-sparse', 'mohu-special', 'mohu-stats', 'mohu-testing', 'mohu-ufunc'], first_party_count 18, lockfile_count 1, lockfiles ['Cargo.lock'], repo github.com/mohu-org/mohu [E1]). A CycloneDX SBOM was produced from the checkout (by_type {'github': 25, 'cargo': 184}, dependency_edges 505, file sbom.cdx.json, packages 209 [E3]).

## Dependency Landscape

The SBOM reports 209 [E3] packages across the project. Package sources include 25 [E3] from GitHub and 184 [E3] from the Cargo registry. The dependency graph contains 505 [E3] edges.

## Vulnerability Findings

The vulnerability scan produced the following entries (notice_ids ['E5', 'E6', 'E7', 'E8'], notices 4, vulnerabilities 3, vulnerability_ids ['E9', 'E10', 'E11'] [E12]):

- RUSTSEC-2026-0649 [E9] affecting serde_json [E9] version 1.0.150 [E9] (crates.io [E9]): Deserializing RawValue from Map skips JSON validation [E9]
- RUSTSEC-2026-0650 [E10] affecting serde_json [E10] version 1.0.150 [E10] (crates.io [E10]): Parsing Value from untrusted input can overflow stack [E10]
- RUSTSEC-2026-0659 [E11] affecting serde_json [E11] version 1.0.150 [E11] (crates.io [E11]): Deserialization of `bool` in a map key can produce non-UTF-8 error message [E11]

No additional notices were reported by the scanner.

## Source Repository Linkage

Linkage of packages to their source repositories was performed (attested 0, ci_action 19, git_dependency 0, none 2, packages 203, registry_metadata 182 [E217]).

## OpenSSF Scorecard Results

Scorecard analysis was run for the linked repositories (low 36, repos 130, scored 108, threshold 4, unknown 22 [E349]). The tool was able to score 108 [E349] repositories, while 22 [E349] repositories returned an unknown result and 36 [E349] repositories received a low score. The overall status is partial.

## GUAC Integration

Cross‑checking against a GUAC graph was skipped (reason GUAC_NOT_RUNNING, stage guac, status skipped [E351]) because the GUAC service was not running.

Evidence log: evidence.jsonl (352 records), 91s.
