# Inherited-risk prototype

This is a small end-to-end version of the pipeline I'm proposing for the BEAR LFX project. It answers the project's three questions on 11 releases across npm, PyPI and Cargo, mostly so I could see where the hard parts are before writing the proposal.

It doesn't go through GUAC yet. It makes the same joins GUAC would (package to repo through deps.dev, repo to Scorecard, exact version to OSV) by calling the APIs directly. In the real study I'd keep it as a cross-check on GUAC's output, because of what happened in [#56](https://github.com/ossf/wg-bear/issues/56).

## What it does

1. Builds a dependency graph per root. The npm roots use the Syft SBOMs from the depth pilot in this repo, the PyPI and Cargo roots use deps.dev's resolved graph.
2. Works out each package version's shortest depth from the root.
3. Maps each package to its source repo and notes whether the link comes from SLSA provenance or just registry metadata.
4. Pulls the repo's Scorecard result and scan date, and queries OSV for the exact version. RustSec "unmaintained" and "unsound" notices are kept apart from vulnerabilities.
5. Writes one row per root and package version to `out/dataset.json`, each with a reason code when something is missing, then builds the tables in `out/results.md` and the charts.

The npm roots are also checked against npm's own resolved tree and against deps.dev, which is where the depth disagreements and the drift in `results.md` come from.

## Running it

```bash
python3 prototype/inherited_risk.py --offline   # uses the saved responses in cache/
python3 prototype/inherited_risk.py             # fetches anything not cached yet
python3 prototype/architecture.py               # redraws the pipeline diagram
```

The pipeline only needs the Python standard library. Matplotlib is used for the charts. Every API response is saved under `cache/`, so the offline run gives the same tables I used in the proposal.

## Things it showed

- On these roots, going from direct dependencies to depth 2 took the number of roots with a low-scoring dependency from 4 to 7. Going deeper added more packages but no new roots.
- About 20% of dependency rows had no usable Scorecard result, and FastAPI itself has none.
- deps.dev couldn't resolve 3 of the 7 Cargo releases I tried, and its Cargo graphs include dev dependencies (`anyhow` 1.0.94 comes back with 42 dependencies, though it has no required ones).
- Moving the "low score" cutoff from 4 to 6 changes how many well-scored roots are affected, so the proposal reports the whole grid instead of one number.

These 11 roots were picked to exercise every step, not as a sample, so none of the numbers are ecosystem rates.
