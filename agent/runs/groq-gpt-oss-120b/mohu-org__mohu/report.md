# Inherited risk report

Tool calls and wording chosen by openai/gpt-oss-120b (groq); every value filled in from the evidence log.

## Repository Overview

The repository was cloned and pinned to a specific commit (commit 7bd6355d6f510102cbe1f2325b0e53fd29eb0f6f, first_party ['mohu-array', 'mohu-buffer', 'mohu-core', 'mohu-demo', 'mohu-dtype', 'mohu-error', 'mohu-fft', 'mohu-index', 'mohu-io', 'mohu-masked', 'mohu-ops', 'mohu-random', 'mohu-simd', 'mohu-sparse', 'mohu-special', 'mohu-stats', 'mohu-testing', 'mohu-ufunc'], first_party_count 18, lockfile_count 1, lockfiles ['Cargo.lock'], repo github.com/mohu-org/mohu [E1]). The primary lockfile identified was Cargo.lock.

## SBOM Summary

A CycloneDX SBOM was generated (by_type {'github': 25, 'cargo': 184}, dependency_edges 505, file sbom.cdx.json, packages 209 [E3]). The SBOM lists 209 [E3] packages and records 505 [E3] dependency edges. Package sources were identified as a mix of GitHub repositories, Cargo registry entries, and a small number of CI actions.

## Vulnerability Findings

The vulnerability scan produced 3 [E12] advisories. The advisories affect the serde_json crate version 1.0.150 [E9] and are identified as RUSTSEC-2026-0649 [E9], RUSTSEC-2026-0650 [E10], and RUSTSEC-2026-0659 [E11]. Summaries are as follows:
- Deserializing RawValue from Map skips JSON validation [E9]
- Parsing Value from untrusted input can overflow stack [E10]
- Deserialization of `bool` in a map key can produce non-UTF-8 error message [E11]
Additional notices were reported (4 [E12]) but no further vulnerability details were provided.

## Source Repository Linkage

Repository linkage was performed (attested 0, ci_action 19, git_dependency 0, none 2, packages 203, registry_metadata 182 [E217]). The process identified registry metadata for the majority of packages, a number of CI actions, and a few packages without a known source.

## OpenSSF Scorecard Summary

Scorecard retrieval was partially successful (low 36, repos 130, scored 108, threshold 4, unknown 22 [E349]). The scan produced 108 [E349] scored results, 22 [E349] unknown results, and 36 [E349] low‑confidence scores. Sample scorecard entries include:
- Repository github.com/Alexhuszagh/rust-lexical [E219] with a score of 4.4 [E219]
- Repository github.com/BurntSushi/aho-corasick [E220] with a score of 5.3 [E220]
- Repository github.com/BurntSushi/memchr [E221] returned an unknown state (UNKNOWN [E221]) due to NO_SCORECARD_RESULT [E221]
- Repository github.com/BurntSushi/rust-csv [E222] received a low score of 3.2 [E222]
- Repository github.com/BurntSushi/walkdir [E224] achieved an OK score of 5.4 [E224]
- Repository github.com/VoidStarKat/half-rs [E231] returned an unknown state (UNKNOWN [E231]) due to NO_SCORECARD_RESULT [E231]
These entries illustrate the range of scorecard outcomes across the linked dependencies.

## GUAC Integration Status

Cross‑checking against a GUAC graph was skipped (reason GUAC_NOT_RUNNING, stage guac, status skipped [E351]) because the GUAC service was not running.

## Conclusion

The evidence collected provides a view of the dependency composition, known vulnerabilities, source linkage, and security scorecard results for the repository. Some scorecard data is missing or unknown, and GUAC verification could not be performed. All findings are presented as recorded without interpretation of risk level.

Evidence log: evidence.jsonl (352 records), 138s.
