#!/usr/bin/env bash
# NumPy vs Mohu: same pipeline, three pinned consumer projects.
#
#   consumers/numpy      a Python project that depends on numpy (PyPI)
#   consumers/mohu       a Rust project that depends on mohu-org/mohu (git, pinned commit)
#   consumers/pypi-mohu  a Python project that runs `pip install mohu` (the name trap)
#
# Needs: uv, cargo, syft 1.57.2, osv-scanner 2.7.1, scorecard 5.7.0, and guacone/guacgql
# built from guacsec/guac (GUAC_BIN). GITHUB_AUTH_TOKEN is only needed for local Scorecard
# runs on repositories the public Scorecard data doesn't cover.
#
# Every raw tool output goes to out/raw/, so measure.py can be rerun offline.
set -euo pipefail
cd "$(dirname "$0")"
CUTOFF=2026-12-01
PY="--python-version 3.12 --python-platform x86_64-unknown-linux-gnu"
RAW=out/raw
mkdir -p "$RAW"

echo "== 1. lock (pinned to $CUTOFF)"
for c in numpy pypi-mohu; do
  (cd consumers/$c && uv pip compile requirements.in --exclude-newer $CUTOFF $PY --no-header -q -o requirements.lock)
done
# Cargo has no date cutoff like uv's --exclude-newer, so the committed Cargo.lock (made on
# 2026-12-14) is the pin. Only make one if it is missing.
[ -f consumers/mohu/Cargo.lock ] || (cd consumers/mohu && cargo generate-lockfile -q)

echo "== 2. install / fetch exactly what was locked"
for c in numpy pypi-mohu; do
  (cd consumers/$c && rm -rf site && uv pip install -q --target site -r requirements.lock --exclude-newer $CUTOFF $PY)
done
(cd consumers/mohu && cargo fetch -q --locked)

echo "== 3. native runtime trees (the reference Syft is checked against)"
(cd consumers/mohu && cargo tree -e normal --no-dedupe --prefix depth --format '{p}' > ../../$RAW/mohu.cargo-tree.txt)
(cd consumers/mohu && cargo metadata --format-version 1 > ../../$RAW/mohu.cargo-metadata.json)
# keep local paths out of the committed outputs
sed -i.bak "s#$PWD/##g; s#$HOME#~#g" $RAW/mohu.cargo-tree.txt $RAW/mohu.cargo-metadata.json && rm -f $RAW/*.bak

echo "== 4. SBOMs with Syft"
syft scan dir:consumers/numpy/site     -o cyclonedx-json@1.6=$RAW/numpy.syft.cdx.json -q
syft scan dir:consumers/pypi-mohu/site -o cyclonedx-json@1.6=$RAW/pypi-mohu.syft.cdx.json -q
syft scan dir:consumers/mohu           -o cyclonedx-json@1.6=$RAW/mohu.syft.cdx.json -q

echo "== 5. OSV"
for c in numpy pypi-mohu; do
  osv-scanner scan source -L requirements.txt:consumers/$c/requirements.lock --format json > $RAW/$c.osv.json || true
done
osv-scanner scan source -L consumers/mohu/Cargo.lock --format json > $RAW/mohu.osv.json || true

echo "== 6. repository links (deps.dev) and Scorecard (public API, local run as fallback)"
python3 collect.py

echo "== 7. GUAC: ingest the same SBOMs, let GUAC's own certifiers attach deps.dev, OSV, Scorecard"
"$GUAC_BIN/guacgql" --gql-backend keyvalue --gql-listen-port 8090 > $RAW/guacgql.log 2>&1 &
GQL=$!
trap 'kill $GQL 2>/dev/null || true' EXIT
sleep 3
mkdir -p out/guac-in && cp $RAW/*.syft.cdx.json out/guac-in/
"$GUAC_BIN/guacone" collect files out/guac-in --gql-addr http://localhost:8090/query --add-depsdev-on-ingest --add-vuln-on-ingest > $RAW/guac-ingest.log 2>&1
"$GUAC_BIN/guacone" certifier scorecard --gql-addr http://localhost:8090/query --poll=false > $RAW/guac-scorecard.log 2>&1 || true
python3 guac_query.py > $RAW/guac.json

echo "== 8. measure"
python3 depth_check.py > /dev/null
python3 measure.py
