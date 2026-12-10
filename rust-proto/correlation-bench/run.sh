#!/bin/sh
# Reproduce the numbers in docs/perf/rust-evaluation.md.
#   PY=/path/to/python3.13 ./run.sh
# Needs PyYAML for gen_data.py only. Each mode runs 3 times; the linear
# (current algorithm) mode runs on the first 50,000 events because it is slow.
set -e
cd "$(dirname "$0")"
PY=${PY:-python3}
"$PY" gen_data.py 500000 20
cargo build --release --quiet
BIN=./target/release/correlation-bench
for i in 1 2 3; do
  "$PY" bench.py parse
  "$PY" bench.py indexed
  $BIN parse
  $BIN indexed
  $BIN ac
done
"$PY" bench.py linear 50000
"$PY" bench.py indexed 50000
$BIN indexed 50000
$BIN ac 50000
