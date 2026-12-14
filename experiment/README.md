# NumPy vs Mohu: one pipeline, three pinned consumers

[Mohu](https://github.com/mohu-org/mohu) is a NumPy-style array library written in Rust.
The question here is what a downstream project inherits when it picks Mohu instead of
NumPy, measured with the same tools the BEAR study uses: Syft, deps.dev, OpenSSF
Scorecard, OSV and GUAC.

| Consumer | What it depends on | How it is pinned |
|---|---|---|
| `consumers/numpy` | `numpy` from PyPI | `uv pip compile --exclude-newer 2026-12-01`, Python 3.12, linux x86_64 → numpy 2.5.5 |
| `consumers/mohu` | `mohu-core` + `mohu-ops` from mohu-org/mohu | git dependency at commit `7bd6355` (Mohu isn't on crates.io); `Cargo.lock` made 2026-12-14 |
| `consumers/pypi-mohu` | `pip install mohu` | same as NumPy → mohu 0.2.0 + pypinyin 0.55.0 |

The third consumer wasn't planned. The PyPI name `mohu` belongs to an unrelated fuzzy
matching library (github.com/youhengchan/mohu), so anyone who tries to install Mohu
the Python way gets a different project. It stays in as the identity check.

Tool versions: Syft 1.57.2, osv-scanner 2.7.1, Scorecard 5.7.0, uv, cargo 1.100.1, and
GUAC built from guacsec/guac with the fix from [#3361](https://github.com/guacsec/guac/pull/3361)
(in-memory keyvalue backend). Everything ran on 2026-12-14.

## Results

| | NumPy | Mohu | PyPI "mohu" |
|---|---|---|---|
| Scorecard of the project itself | 8.8 (public data) | 4.4 (local run, not in public data) | 2.2 for youhengchan/mohu, the repo you actually get |
| Runtime packages in the consumer's tree | 1 (numpy, no declared dependencies) | 33: 2 direct, 31 transitive | 2 |
| Deepest level | 1 | 5 | 2 |
| Code not in the package metadata | bundled `libscipy_openblas64_` (OpenBLAS); Syft lists it only as a file, not a package | none found | none found |
| Where the code comes from | registry metadata, no attestation | 27 crates via registry metadata, 6 Mohu crates as a git dependency at an exact commit, 0 attested | registry metadata, no attestation |
| Source repositories | 1 | 20 | 2 |
| Scorecard coverage: public data / with local runs | 1 / 1 | 16 / 20 | 1 / 2 |
| Repositories scoring below 4 | 0 | 4: half-rs 3.5, num-complex 3.2, num-traits 3.8, cfg-if 3.9 | 1: youhengchan/mohu 2.2 |
| OSV advisories in the runtime tree | 0 | 0 | 0 |

OpenBLAS (OpenMathLib/OpenBLAS) scores 4.9 in a local run. It's part of what NumPy
users run, but no dependency metadata says so.

### Is GUAC telling the same story?

Same SBOMs into GUAC, then GUAC's own deps.dev, OSV and Scorecard enrichment, compared
row by row with the direct path (`depth_check.py`, `measure.py`):

- **Depth:** cargo, Syft and GUAC agree on the shallowest depth of all 33 Mohu packages.
  Syft's graph also has 2 build-only crates (autocfg, crunchy) that never run in the
  consumer, so a tool reading Cargo.lock edges has to separate them.
- **Root edges:** Syft's directory scan doesn't say which packages the consumer itself
  declared, so GUAC marks every edge from the consumer UNKNOWN (33 of 33 for Mohu). The
  direct dependencies have to come from Cargo.toml / requirements.in, not from the SBOM.
- **Repository links:** GUAC agrees on all 27 crates.io links and both PyPI links. It has
  no link for the 6 Mohu crates. Syft writes them as `pkg:cargo/mohu-core@0.1.0`, which is
  the purl a crates.io package of that name would have, and keeps the git URL only in an
  external reference. crates.io and deps.dev both return 404 for that name, so the part
  of the tree a Mohu user inherits from Mohu itself has no repository in GUAC and no
  Scorecard. If someone ever published `mohu-core` 0.1.0 on crates.io, a purl lookup
  would find that package instead.
- **Scorecard:** GUAC has results for the same repositories as the public Scorecard data
  (16 of 20 for Mohu, 1 of 2 for PyPI "mohu"), and none for the ones that needed a local
  run.
- **OSV:** no vulnerabilities in any arm, same as osv-scanner.

## What this does and doesn't show

- It compares **what a consumer inherits**, not which library is better. NumPy is a
  20-year-old project with a large team; Mohu is nine months old. A lower Scorecard is
  expected for a young project and doesn't say anything about its code.
- The arms are different ecosystems. NumPy has no declared dependencies because its
  native code is bundled into the wheel; Mohu's comes in as 27 crates. "1 vs 33
  packages" is therefore partly a packaging difference. The OpenBLAS row is there so the
  bundled part isn't counted as zero.
- The Cargo.lock is pinned by being committed, not by a date cutoff; the Python locks are
  pinned by `--exclude-newer 2026-12-01`. Scorecard results are from 2026-12-14.
- One consumer per arm, one platform (linux x86_64 for Python, the host for Rust). Mohu's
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
