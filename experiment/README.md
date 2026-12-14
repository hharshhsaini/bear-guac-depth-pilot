# NumPy vs Mohu (and ndarray): one pipeline, four pinned consumers

[Mohu](https://github.com/mohu-org/mohu) is a NumPy-style array library written in Rust.
The question here is what a downstream project inherits when it picks Mohu instead of
NumPy, measured with the same tools the BEAR study uses: Syft, deps.dev, OpenSSF
Scorecard, OSV and GUAC.

This is a **pipeline validation**, not a security benchmark. It checks whether the
pipeline sees what each consumer inherits and where the tools disagree; four consumers
are far too few to say one library is safer than another. NumPy and Mohu are in
different ecosystems, so a Rust consumer of `ndarray` is added as the same-ecosystem
control for Mohu.

| Consumer | What it depends on | How it is pinned |
|---|---|---|
| `consumers/numpy` | `numpy` from PyPI | `uv pip compile --exclude-newer 2026-12-01`, Python 3.12, linux x86_64 → numpy 2.5.5 |
| `consumers/mohu` | `mohu-core` + `mohu-ops` from mohu-org/mohu | git dependency at commit `7bd6355` (Mohu isn't on crates.io); `Cargo.lock` made 2026-12-14 |
| `consumers/ndarray` | `ndarray` from crates.io | `=0.17.2`, the last release before 2026-12-01; `Cargo.lock` made 2026-12-15 |
| `consumers/pypi-mohu` | `pip install mohu` | same as NumPy → mohu 0.2.0 + pypinyin 0.55.0 |

The third consumer wasn't planned. The PyPI name `mohu` belongs to an unrelated fuzzy
matching library (github.com/youhengchan/mohu), so anyone who tries to install Mohu
the Python way gets a different project. It stays in as the identity check.

Tool versions: Syft 1.57.2, osv-scanner 2.7.1, Scorecard 5.7.0, uv, cargo 1.100.1, and
GUAC built from guacsec/guac with the fix from [#3361](https://github.com/guacsec/guac/pull/3361)
(in-memory keyvalue backend). First run 2026-12-14; rerun with the ndarray arm on 2026-12-15
(the three original arms gave the same direct-path results both times).

## Results

| | NumPy | Mohu | ndarray | PyPI "mohu" |
|---|---|---|---|---|
| Scorecard of the project itself | 8.8 (public data) | 4.4 (local run, not in public data) | 4.5 (public data) | 2.2 for youhengchan/mohu, the repo you actually get |
| Runtime packages in the consumer's tree | 1 (numpy, no declared dependencies) | 33: 2 direct, 31 transitive | 6: 1 direct, 5 transitive | 2 |
| Deepest level | 1 | 5 | 2 | 2 |
| Code not in the package metadata | bundled `libscipy_openblas64_` (OpenBLAS); Syft lists it only as a file, not a package | none found | none found | none found |
| Where the code comes from | registry metadata, no attestation | 27 crates via registry metadata, 6 Mohu crates as a git dependency at an exact commit, 0 attested | registry metadata, 0 attested | registry metadata, no attestation |
| Source repositories | 1 | 20 | 6 | 2 |
| Scorecard coverage: public data / with local runs | 1 / 1 | 16 / 20 | 6 / 6 | 1 / 2 |
| Repositories scoring below 4 | 0 | 4: half-rs 3.5, num-complex 3.2, num-traits 3.8, cfg-if 3.9 | 5: rawpointer 2.0, matrixmultiply 2.9, num-complex 3.2, num-integer 3.4, num-traits 3.8 | 1: youhengchan/mohu 2.2 |
| OSV advisories in the runtime tree | 0 | 0 | 0 | 0 |

The same-ecosystem control changes how the Mohu column reads. ndarray, the established
Rust array crate, inherits proportionally more low-scoring repositories than Mohu does,
and two of them (num-complex, num-traits) are the same ones Mohu inherits. Low scores in
these trees come mostly from small, shared numeric crates, not from Mohu's own choices.

OpenBLAS (OpenMathLib/OpenBLAS) scores 4.9 in a local run. It's part of what NumPy
users run, but no dependency metadata says so.

### Is GUAC telling the same story?

Same SBOMs into GUAC, then GUAC's own deps.dev, OSV and Scorecard enrichment, compared
row by row with the direct path (`depth_check.py`, `measure.py`):

- **Depth:** cargo, Syft and GUAC agree on the shallowest depth of all 33 Mohu packages
  and all 6 ndarray packages. Syft's graph also has build-only crates (autocfg, crunchy;
  for ndarray autocfg and portable-atomic) that never run in the consumer, so a tool
  reading Cargo.lock edges has to separate them.
- **Root edges:** Syft's directory scan has two roots per Rust consumer: the scanned
  directory, whose edges GUAC marks UNKNOWN (37 for Mohu, 11 for ndarray, and every one
  for the Python consumers), and the consumer crate, whose edges to its declared
  dependencies are DIRECT (2 for Mohu, 1 for ndarray). Which root a query starts from
  decides whether "direct" means anything.
- **Repository links:** GUAC agrees on all 27 crates.io links for Mohu, all 6 for ndarray
  and both PyPI links, once a trailing `/` that GUAC keeps on two repository names is
  removed. It has
  no link for the 6 Mohu crates. Syft writes them as `pkg:cargo/mohu-core@0.1.0`, which is
  the purl a crates.io package of that name would have, and keeps the git URL only in an
  external reference. crates.io and deps.dev both return 404 for that name, so the part
  of the tree a Mohu user inherits from Mohu itself has no repository in GUAC and no
  Scorecard. If someone ever published `mohu-core` 0.1.0 on crates.io, a purl lookup
  would find that package instead.
- **Scorecard:** GUAC's certifier, given the same GitHub token, scores every repository it
  has a link for (19 of 20 for Mohu: all but mohu-org/mohu itself, which it can't link;
  6 of 6 for ndarray; 2 of 2 for PyPI "mohu"), and the current scores match the direct
  path. But GUAC also keeps an older result for most repositories, dated 2026-08-24, that
  arrives with the deps.dev enrichment. For num-traits (4.3 then, 3.8 now) and
  num-integer (4.2, 3.4) the two sit on opposite sides of the cutoff of 4, so a query
  that doesn't pick the latest `timeScanned` reports 3 low-scoring repositories under
  ndarray instead of 5.
- **OSV:** no vulnerabilities in any arm, same as osv-scanner.

## What this does and doesn't show

- It is a check of the pipeline, and it compares **what a consumer inherits**, not
  which library is better. NumPy is a
  20-year-old project with a large team; Mohu is nine months old. A lower Scorecard is
  expected for a young project and doesn't say anything about its code.
- NumPy and Mohu are different ecosystems (ndarray is there for that). NumPy has no declared dependencies because its
  native code is bundled into the wheel; Mohu's comes in as 27 crates. "1 vs 33
  packages" is therefore partly a packaging difference. The OpenBLAS row is there so the
  bundled part isn't counted as zero.
- The Cargo.lock is pinned by being committed, not by a date cutoff; the Python locks are
  pinned by `--exclude-newer 2026-12-01`. Scorecard results were fetched on 2026-12-14 and 2026-12-15.
- One consumer per arm, default features only, one platform (linux x86_64 for Python, the host for Rust). Mohu's
  whole workspace (`../agent` run on mohu-org/mohu) pulls in 184 crates, including dev
  and optional ones; only the 33 that `mohu-core` + `mohu-ops` need at runtime are counted
  here.
- Local Scorecard runs use a GitHub token and the API's view of the repo at run time; the
  public data is from Scorecard's weekly scan. Both are marked in `out/raw/evidence.json`.

## Rerun

```bash
GUAC_BIN=/path/to/guac/bin GITHUB_AUTH_TOKEN=$(gh auth token) ./run.sh
```

`out/raw/` keeps every tool output and every HTTP response (`out/raw/http/`), so
`collect.py`, `depth_check.py` and `measure.py` rerun offline and give the same
`out/results.json`.
