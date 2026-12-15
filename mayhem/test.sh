#!/usr/bin/env bash
#
# mayhem/test.sh — run the two suites build.sh produced:
#  1. upstream's own QML test suite (tests/qml/tst_*.qml), exactly as upstream CI runs it:
#     mayhem/build/gui/bin/monero-wallet-gui --test-qml, headless (offscreen, software Quick
#     backend). The QtTest "Totals:" lines are summed; no Totals line, or a non-zero exit, fails.
#  2. the known-answer selftest of the fuzzed parsers (mayhem/build/selftest/selftest): zxcvbn
#     strength estimates, OpenPGP key parsing and signature verification of a real signed
#     hashes.txt (genuine passes, tampered and wrong-key fail), and QR decoding of a monero: URI.
#     Every expected check must print PASS; a missing line counts as a failure.
# A no-op binary fails both.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SRC:=/mayhem}"
cd "$SRC"

emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

EXPECTED=(
  zxcvbn_dictionary_word_weak zxcvbn_l33t_word_weak zxcvbn_user_dict_word_weakest zxcvbn_random_strong
  zxcvbn_sequence_match zxcvbn_date_match
  openpgp_initialize openpgp_pubkey_user_id openpgp_pubkey_rsa4096 openpgp_verify_genuine_hashes
  openpgp_reject_tampered_hashes openpgp_reject_wrong_key
  qr_decode_monero_uri qr_decode_blank_none
)

passed=0; failed=0; skipped=0

# 1) Upstream's QML tests.
GUI=mayhem/build/gui/bin/monero-wallet-gui
if [ ! -x "$GUI" ]; then
  echo "test.sh: $GUI missing — mayhem/build.sh did not build it" >&2
  failed=$((failed+1))
else
  qout=$(QT_QPA_PLATFORM=offscreen QT_QUICK_BACKEND=software "$GUI" --test-qml 2>&1); qrc=$?
  echo "$qout"
  totals=$(grep -E '^Totals: [0-9]+ passed, [0-9]+ failed, [0-9]+ skipped' <<<"$qout" || true)
  if [ -z "$totals" ]; then
    echo "test.sh: --test-qml printed no QtTest Totals line (exit $qrc)"; failed=$((failed+1))
  else
    while read -r _ p _ f _ s _; do
      passed=$((passed+p)); failed=$((failed+f)); skipped=$((skipped+s))
    done <<<"$totals"
    if [ "$qrc" -ne 0 ] && [ "$failed" -eq 0 ]; then
      echo "test.sh: --test-qml exited $qrc"; failed=1
    fi
  fi
fi

# 2) The parser selftest.
BIN=mayhem/build/selftest/selftest
if [ ! -x "$BIN" ]; then
  echo "test.sh: $BIN missing — mayhem/build.sh did not build it" >&2
  emit_ctrf qttest+selftest "$passed" "$((failed + ${#EXPECTED[@]}))" "$skipped"
  exit 1
fi

out=$("$BIN" mayhem/testdata 2>&1)
echo "$out"
for t in "${EXPECTED[@]}"; do
  if grep -qx "PASS $t" <<<"$out"; then passed=$((passed+1)); else echo "test.sh: FAIL $t"; failed=$((failed+1)); fi
done
grep -q '^SELFTEST_DONE failures=0$' <<<"$out" || { echo "test.sh: selftest did not complete cleanly"; [ "$failed" -gt 0 ] || failed=1; }
emit_ctrf qttest+selftest "$passed" "$failed" "$skipped"
