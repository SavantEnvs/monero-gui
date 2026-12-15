#!/usr/bin/env bash
#
# mayhem/build.sh — build monero-gui's untrusted-input parsers standalone for fuzzing, as upstream's
# CMake builds them (src/zxcvbn-c, src/openpgp, src/QR-Code-scanner + external/quirc). Objects go
# to mayhem/build/ (gitignored by upstream's `build` rule); fuzzers and their -standalone
# reproducers to /mayhem/. The test suite is built with normal flags: the known-answer selftest
# (mayhem/build/selftest/selftest) and upstream's own QML tests, i.e. the whole GUI with the
# `monero` wallet core, QML_TESTS=ON, Release, as `make release` does (mayhem/build/gui).
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${SRC:=/mayhem}"
: "${STANDALONE_FUZZ_MAIN:=/opt/mayhem/StandaloneFuzzTargetMain.c}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

QUIRC=/opt/toolchains/deps/quirc/src/lib
EPEE=/opt/toolchains/deps/epee/include
H="$SRC/mayhem/harnesses"
QT_CFLAGS=$(pkg-config --cflags Qt6Gui)
QT_LIBS=$(pkg-config --libs Qt6Gui)
GCRYPT_LIBS="-lgcrypt -lgpg-error"
INC="-I$SRC/src/zxcvbn-c -I$SRC/src/openpgp -I$SRC/src/QR-Code-scanner -I$QUIRC -I$EPEE -I$H"

cd "$SRC"

# build_set <outdir> <cflags>: the project's sources (as upstream's CMake lists them) -> objects.
build_set() {
  local out="$1" flags="$2"
  mkdir -p "$out"
  local jobs=()
  $CC  $flags -fPIC -DCHARSET_SIZE=49 -I"$SRC/src/zxcvbn-c" -c src/zxcvbn-c/zxcvbn.c -o "$out/zxcvbn.o" & jobs+=($!)
  for f in decode quirc version_db; do
    $CC $flags -fPIC -I"$QUIRC" -c "$QUIRC/$f.c" -o "$out/quirc_$f.o" & jobs+=($!)
  done
  # quirc's perspective_map() does `(int) rint(x)` on a degenerate (inf/huge) projection on almost
  # every noisy frame. That is real undefined behaviour in quirc, and NOT every caller bounds-checks
  # the result (capstone->center is stored unchecked, identify.c:493; centers are subtracted at
  # identify.c:920; code->corners at 1137-1141). It is relaxed (UBSan float-cast-overflow only, on
  # this one third-party file) purely so the fuzzer gets past the cast to the code behind it;
  # defects downstream of the unchecked cast (e.g. the signed overflow at identify.c:920) are
  # expected and are real quirc bugs. ASan and the rest of UBSan stay halting.
  $CC $flags -fno-sanitize=float-cast-overflow -fPIC -I"$QUIRC" -c "$QUIRC/identify.c" -o "$out/quirc_identify.o" & jobs+=($!)
  $CXX $flags -fPIC -std=c++17 $INC -c src/openpgp/openpgp.cpp -o "$out/openpgp.o" & jobs+=($!)
  $CXX $flags -fPIC -std=c++17 $INC $QT_CFLAGS -c src/QR-Code-scanner/Decoder.cpp -o "$out/Decoder.o" & jobs+=($!)
  for j in "${jobs[@]}"; do wait "$j"; done
}

# 1) The project, instrumented (ASan+UBSan halting, SanCov edges for libFuzzer, DWARF 3), plus the
#    lsan-off hook. fuzzer-no-link adds the coverage instrumentation without the libFuzzer main, so
#    the same objects link into both the fuzzer and the -standalone reproducer.
FUZZ_FLAGS="$SANITIZER_FLAGS $DEBUG_FLAGS -O1"
COV_FLAGS="-fsanitize=fuzzer-no-link"
B=mayhem/build/fuzz
build_set "$B" "$FUZZ_FLAGS $COV_FLAGS"
$CXX $FUZZ_FLAGS -fPIC -c mayhem/lsan_off.cc -o "$B/lsan_off.o"
$CC  $FUZZ_FLAGS -fPIC -c "$STANDALONE_FUZZ_MAIN" -o "$B/standalone_main.o"

# 2) Each harness twice: libFuzzer binary and run-once -standalone reproducer.
link_target() {   # name compiler-src libs...
  local name="$1" src="$2"; shift 2
  local obj="$B/$name.o"
  case "$src" in
    *.c) $CC  $FUZZ_FLAGS $COV_FLAGS -fPIC $INC -c "$H/$src" -o "$obj" ;;
    *)   $CXX $FUZZ_FLAGS $COV_FLAGS -fPIC -std=c++17 $INC $QT_CFLAGS -c "$H/$src" -o "$obj" ;;
  esac
  $CXX $FUZZ_FLAGS $LIB_FUZZING_ENGINE "$obj" "$@" "$B/lsan_off.o" -lm -o "/mayhem/$name"
  $CXX $FUZZ_FLAGS $COV_FLAGS "$B/standalone_main.o" "$obj" "$@" "$B/lsan_off.o" -lm -o "/mayhem/$name-standalone"
}
link_target fuzz_zxcvbn            fuzz_zxcvbn.c            "$B/zxcvbn.o"
link_target fuzz_openpgp_armored   fuzz_openpgp_armored.cpp   "$B/openpgp.o" $GCRYPT_LIBS
link_target fuzz_openpgp_signature fuzz_openpgp_signature.cpp "$B/openpgp.o" $GCRYPT_LIBS
link_target fuzz_openpgp_pubkey    fuzz_openpgp_pubkey.cpp    "$B/openpgp.o" $GCRYPT_LIBS
link_target fuzz_qr_decode         fuzz_qr_decode.cpp         "$B/Decoder.o" "$B"/quirc_*.o $QT_LIBS

# 3) The known-answer selftest with the project's normal flags (upstream builds Release: -O2).
T=mayhem/build/selftest
build_set "$T" "-O2 $COVERAGE_FLAGS"
$CXX -O2 $COVERAGE_FLAGS -fPIC -std=c++17 $INC $QT_CFLAGS -c "$H/selftest.cpp" -o "$T/selftest.o"
$CXX $COVERAGE_FLAGS "$T"/*.o $GCRYPT_LIBS $QT_LIBS -lm -o "$T/selftest"

# 4) Upstream's QML test suite: the real GUI build (CMakeLists.txt add_subdirectory(monero) and
#    external/quirc), normal Release flags, QML_TESTS=ON, DEV_MODE=OFF. The two submodule dirs are
#    empty gitlinks in the checkout (`.gitmodules` sets ignore=all for monero; git shows no change
#    for an uninitialized submodule dir), so they are filled from the pinned in-image copies.
if [ ! -f monero/CMakeLists.txt ]; then
  mkdir -p monero && cp -r /opt/toolchains/deps/monero/src/. monero/
fi
if [ ! -f external/quirc/lib/quirc.h ]; then
  mkdir -p external/quirc && cp -r /opt/toolchains/deps/quirc/src/. external/quirc/
fi
G=mayhem/build/gui
cmake -S . -B "$G" -G Ninja -DCMAKE_BUILD_TYPE=Release -DDEV_MODE=OFF -DQML_TESTS=ON \
  -DMANUAL_SUBMODULES=1 -DCMAKE_C_FLAGS="$COVERAGE_FLAGS" -DCMAKE_CXX_FLAGS="$COVERAGE_FLAGS"
cmake --build "$G" --target monero-wallet-gui -j "$MAYHEM_JOBS"
echo "build.sh: done"
