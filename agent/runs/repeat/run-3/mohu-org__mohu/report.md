# Inherited risk report

Tool calls and wording chosen by openai/gpt-oss-120b (groq); every value filled in from the evidence log.

## Repository Overview

The analysis was performed on the repository pinned at the latest commit. The checkout contained a lockfile named Cargo.lock.

## Software Bill of Materials (SBOM)

Syft generated a CycloneDX SBOM describing 209 [E3] packages. The package sources were identified as 25 [E3] GitHub‑originated entries and 184 [E3] Cargo registry entries, with a total of 505 [E3] dependency relationships.

## Vulnerability Findings

OSV‑scanner identified vulnerabilities in the dependency set. Details are as follows:

- Vulnerability RUSTSEC-2026-0649 [E9] affects package serde_json [E9] version 1.0.150 [E9]; summary: Deserializing RawValue from Map skips JSON validation [E9].
- Vulnerability RUSTSEC-2026-0650 [E10] affects package serde_json [E10] version 1.0.150 [E10]; summary: Parsing Value from untrusted input can overflow stack [E10].
- Vulnerability RUSTSEC-2026-0659 [E11] affects package serde_json [E11] version 1.0.150 [E11]; summary: Deserialization of `bool` in a map key can produce non-UTF-8 error message [E11].

No additional notices were reported beyond those captured in the scan evidence.

## Source Repository Linkage

Deps.dev was used to associate each SBOM entry with its upstream source. The linkage evidence attested 0, ci_action 19, git_dependency 0, none 2, packages 203, registry_metadata 182 [E217] indicates that most packages were resolved via registry metadata, with a smaller number linked through continuous‑integration actions and a few without any known source.

## OpenSSF Scorecard Results

Scorecards were retrieved for the linked repositories. The partial result evidence low 36, repos 130, scored 108, threshold 4, unknown 22 [E349] shows that 108 [E349] repositories returned a score, 22 [E349] had an unknown state, and 36 [E349] were classified as low confidence. Individual scorecard records include, for example, repository github.com/Alexhuszagh/rust-lexical [E219] with a score of 4.4 [E219], repository github.com/BurntSushi/aho-corasick [E220] with a score of 5.3 [E220], and repository github.com/BurntSushi/memchr [E221] which returned an unknown state due to NO_SCORECARD_RESULT [E221]. Several other dependencies have similar entries, some lacking a scorecard result.

## GUAC Graph Integration

Cross‑checking against a GUAC provenance graph was skipped because the GUAC service was not running (reason code GUAC_NOT_RUNNING). This limitation is recorded in evidence reason GUAC_NOT_RUNNING, stage guac, status skipped [E351].

## Summary of Findings

The evidence collected provides a view of the dependency composition, identified vulnerabilities, source linkage, and available security scorecards. Some scorecards could not be obtained, and GUAC integration was unavailable, which may leave gaps in provenance verification.

Evidence log: evidence.jsonl (352 records), 265s.
