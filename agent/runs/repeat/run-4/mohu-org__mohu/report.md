# Inherited risk report

Tool calls and wording chosen by openai/gpt-oss-120b (groq); every value filled in from the evidence log.

## Overview

The analysis of the repository at https://github.com/mohu-org/mohu was performed using a series of supply‑chain tooling stages. The repository was cloned (commit 7bd6355d6f510102cbe1f2325b0e53fd29eb0f6f, first_party ['mohu-array', 'mohu-buffer', 'mohu-core', 'mohu-demo', 'mohu-dtype', 'mohu-error', 'mohu-fft', 'mohu-index', 'mohu-io', 'mohu-masked', 'mohu-ops', 'mohu-random', 'mohu-simd', 'mohu-sparse', 'mohu-special', 'mohu-stats', 'mohu-testing', 'mohu-ufunc'], first_party_count 18, lockfile_count 1, lockfiles ['Cargo.lock'], repo github.com/mohu-org/mohu [E1]) and a CycloneDX SBOM was generated (by_type {'github': 25, 'cargo': 184}, dependency_edges 505, file sbom.cdx.json, packages 209 [E3]). Vulnerability scanning was executed (notice_ids ['E5', 'E6', 'E7', 'E8'], notices 4, vulnerabilities 3, vulnerability_ids ['E9', 'E10', 'E11'] [E12]) and source repository linking was attempted (attested 0, ci_action 19, git_dependency 0, none 2, packages 203, registry_metadata 182 [E217]). OpenSSF Scorecard data were retrieved (low 36, repos 130, scored 108, threshold 4, unknown 22 [E349]) and GUAC integration was skipped (reason GUAC_NOT_RUNNING, stage guac, status skipped [E351]).

## Supply‑Chain Components

The SBOM reports 209 [E3] packages across 25 [E3] GitHub‑originating components and 184 [E3] Cargo‑originating components, with 505 [E3] dependency edges.

## Vulnerabilities

The scan identified the following vulnerabilities:

- Package serde_json [E9] version 1.0.150 [E9] (RUSTSEC-2026-0649 [E9]): Deserializing RawValue from Map skips JSON validation [E9]
- Package serde_json [E10] version 1.0.150 [E10] (RUSTSEC-2026-0650 [E10]): Parsing Value from untrusted input can overflow stack [E10]
- Package serde_json [E11] version 1.0.150 [E11] (RUSTSEC-2026-0659 [E11]): Deserialization of `bool` in a map key can produce non-UTF-8 error message [E11]

No additional notices were reported.

## Repository Links

Linking of packages to their source repositories yielded classification counts as recorded in attested 0, ci_action 19, git_dependency 0, none 2, packages 203, registry_metadata 182 [E217].

## OpenSSF Scorecard Findings

Scorecard results were partially available. Of the linked repositories, 108 [E349] received a score, 22 [E349] were unknown, and 36 [E349] were classified as low confidence.

## GUAC Integration

Cross‑checking against a GUAC graph was not performed because the GUAC service was not running (reason code GUAC_NOT_RUNNING [E351]).

## Summary

The evidence collected provides a view of the supply‑chain composition, identified vulnerabilities, repository linkage status, and available security scorecard data for the analyzed repository. No further quantitative judgments are made in this report.

Evidence log: evidence.jsonl (352 records), 72s.
