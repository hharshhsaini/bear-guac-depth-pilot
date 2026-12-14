# Inherited risk report

Tool calls and wording chosen by openai/gpt-oss-120b (groq); every value filled in from the evidence log.

## Overview

The repository was cloned and a CycloneDX SBOM was generated (by_type {'github': 25, 'cargo': 184}, dependency_edges 505, file sbom.cdx.json, packages 209 [E3]). Vulnerability scanning, repository linking, and OpenSSF Scorecard assessment were performed, with GUAC integration skipped because it was not running (reason GUAC_NOT_RUNNING, stage guac, status skipped [E351]).

## Supply‑Chain Components

The SBOM lists 209 [E3] packages across the project, with a mix of direct Cargo dependencies and Git‑based components. Repository linking information is captured in attested 0, ci_action 19, git_dependency 0, none 2, packages 203, registry_metadata 182 [E217]; some packages are linked via registry metadata, others via CI actions, and a few have no linkable source.

## Vulnerabilities

The vulnerability scan identified the following issues (notice_ids ['E5', 'E6', 'E7', 'E8'], notices 4, vulnerabilities 3, vulnerability_ids ['E9', 'E10', 'E11'] [E12]):
* RUSTSEC-2026-0649 [E9] – Deserializing RawValue from Map skips JSON validation [E9] (affects serde_json [E9] 1.0.150 [E9])
* RUSTSEC-2026-0650 [E10] – Parsing Value from untrusted input can overflow stack [E10] (affects serde_json [E10] 1.0.150 [E10])
* RUSTSEC-2026-0659 [E11] – Deserialization of `bool` in a map key can produce non-UTF-8 error message [E11] (affects serde_json [E11] 1.0.150 [E11])
No additional notices were returned beyond those recorded in the scan evidence.

## OpenSSF Scorecard Findings

Scorecard data was retrieved for many of the linked repositories, but the operation completed partially (low 36, repos 130, scored 108, threshold 4, unknown 22 [E349]). The summary of the results is:
* Scored repositories: 108 [E349]
* Repositories with unknown state: 22 [E349]
* Repositories with a low score: 36 [E349]
Individual scorecard records are available (e.g., date 2026-11-30, repo github.com/Alexhuszagh/rust-lexical, score 4.4, state OK [E219], date 2026-11-23, repo github.com/BurntSushi/aho-corasick, score 5.3, state OK [E220], reason NO_SCORECARD_RESULT, repo github.com/BurntSushi/memchr, score None, state UNKNOWN [E221], … date 2026-11-30, repo github.com/brendanzab/approx, score 2.9, state LOW [E243]), showing a range of scores and states, including some with no result (state = UNKNOWN).

## Limitations and Missing Data

Repository linking was only partially successful; some packages could not be attested to a source repository (see attested 0, ci_action 19, git_dependency 0, none 2, packages 203, registry_metadata 182 [E217]). Scorecard retrieval was partial, leaving some repositories without a score or with an UNKNOWN state (low 36, repos 130, scored 108, threshold 4, unknown 22 [E349]). GUAC integration was not performed because the GUAC service was not running (GUAC_NOT_RUNNING [E351]). All observations are based on the stored evidence identifiers and their associated fields.

Evidence log: evidence.jsonl (352 records), 116s.
