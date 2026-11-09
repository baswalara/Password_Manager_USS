#!/usr/bin/env bash
# Coverage-guided fuzzing of every untrusted-input parser with libFuzzer.
#   scripts/run-fuzz.sh                # 5 minutes per target
#   FUZZ_SECONDS=1800 scripts/run-fuzz.sh vault_parser
# Needs: rustup toolchain install nightly && cargo +nightly install cargo-fuzz --locked
# Crashing inputs are saved in tests/fuzz/artifacts/<target>/ (git-ignored);
# the corpus grows in tests/fuzz/corpus/<target>/ and is reused on the next run.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT/tests/fuzz"
SECONDS_PER_TARGET="${FUZZ_SECONDS:-300}"
TARGETS=("$@")
[ ${#TARGETS[@]} -gt 0 ] || mapfile -t TARGETS < <(cargo +nightly fuzz list)
status=0
for t in "${TARGETS[@]}"; do
  echo "=== $t (${SECONDS_PER_TARGET}s) ==="
  set +e
  cargo +nightly fuzz run -O "$t" -- -max_total_time="$SECONDS_PER_TARGET" -timeout=10 -rss_limit_mb=2048 -print_final_stats=1 2>&1 \
    | grep -E '^(#[0-9]+\s+DONE|stat::number_of_executed_units|stat::peak_rss_mb|==[0-9]+== ERROR|SUMMARY|Test unit written|thread .* panicked)'
  rc=${PIPESTATUS[0]}
  set -e
  if [ "$rc" -ne 0 ]; then
    echo "FAIL $t – crashing input saved under tests/fuzz/artifacts/$t/"
    status=1
  else
    echo "PASS $t – no crash"
  fi
done
exit "$status"
