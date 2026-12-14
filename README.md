# Testing dependency depth in GUAC

> There's now also an [end-to-end prototype](prototype/) of the full study pipeline (Syft or deps.dev graphs, Scorecard, OSV) on 11 releases across npm, PyPI and Cargo.
>
> [`experiment/`](experiment/) runs the same tools on NumPy vs Mohu (a Rust take on NumPy) through pinned consumer projects, and [`agent/`](agent/) is a small report generator for a single repo where every number is traced to its evidence.

While looking at the [BEAR LFX project](https://mentorship.linuxfoundation.org/programs/fa3d8ae0-1ee1-4589-9d9e-00a9b3edd61a), I wanted to check something simple. If the dependency graph stays the same, does GUAC give the same answer when the SBOM entries appear in a different order?

I tried it with three npm releases. Reversing the dependency entries dropped the indirect count to zero in all three on the baseline. With the patch in [GUAC #3361](https://github.com/guacsec/guac/pull/3361), both orders produced the same classifications.

![Direct, transitive and unknown dependency counts for Axios, Express and Fastify](dependency-depth.png)

## What the three packages showed

Each cell shows **direct / transitive / unknown** package versions. The counts are relative to the named package, with the temporary wrapper used to build the lockfile excluded.

| Package | npm reference | GUAC before, root first | GUAC before, root last | GUAC with patch, both orders |
| --- | ---: | ---: | ---: | ---: |
| axios 1.13.2 | 3 / 19 / 0 | 3 / 7 / 12 | 3 / 0 / 19 | 3 / 19 / 0 |
| Express 5.1.0 | 27 / 38 / 0 | 28 / 26 / 11 | 28 / 0 / 37 | 28 / 37 / 0 |
| Fastify 5.3.2 | 15 / 33 / 0 | 16 / 30 / 2 | 16 / 0 / 32 | 16 / 32 / 0 |

There was one other difference worth noting. The patched GUAC results matched the Syft graph for all three packages, but Syft put two versions at depth 1 that npm reported as transitive. Those were `content-type@2.1.0` under Express and `fast-json-stringify@7.4.1` under Fastify. The raw Syft directory scans also gave GUAC a synthetic root with no dependency entry. GUAC classified the links from that root as `UNKNOWN` in all three scans.

That gives me two checks I'd bring to the BEAR study. Reversing the entries should leave the labels unchanged, and we can compare a few SBOMs with the package manager's resolved tree before using those labels to compare ecosystems. This run covers three npm releases and says how the tools behaved on those inputs.

## How I ran it

1. I resolved one pinned release per wrapper with npm 10.9.4, using a package-release cutoff of `2026-12-10T00:00:00Z`. I saved the lockfile and the tree from `npm ls --all --omit=dev --package-lock-only --json`. [npm ls documentation](https://docs.npmjs.com/cli/v10/commands/npm-ls)
2. I scanned each lockfile directory with `syft scan dir:. -o cyclonedx-json@1.6 -q` using Syft 1.57.2. [Syft release](https://github.com/anchore/syft/releases/tag/v1.57.2)
3. For the order comparison, I moved the existing component for the pinned package to `metadata.component` and removed its duplicate from `components`. Then I put its dependency entry first and compared that array with its exact reverse. The saved results also include the original directory-root case.
4. I compared parser output from GUAC baseline `b4de1c8` and PR commit `a0fd55f`. For npm and Syft, a package version's depth is its shortest path from the root. For GUAC, if a package version has multiple labels, the comparison uses `DIRECT` first, then `INDIRECT`, then `UNKNOWN`.

## Reproduce the results

The [inputs](inputs/) folder has the lockfiles, npm trees and raw Syft SBOMs. Replay uses those snapshots, so it does not need npm or Syft. Use an existing GUAC checkout and install Matplotlib if you want to regenerate the chart.

```bash
git -C /path/to/guac fetch origin main refs/pull/3361/head
python3 replay.py /path/to/guac
python3 chart.py
```

The saved package-level results include the observed wrapper links for inspection. [Baseline results](guac-main.json) · [Patched results](guac-pr.json)
