#!/bin/sh
# Builds everything, then runs the unit tests and both end-to-end tests.
cd "$(dirname "$0")/.." || exit 1
[ "$(uname -s)" = Linux ] && target="-Dtarget=$(uname -m)-linux-musl" || target=""
out=$(mktemp -d) && trap 'rm -rf "$out"' EXIT
if ! nice -n 15 .toolchain/zig build install test -j6 $target --summary failures >"$out/build" 2>&1; then
    grep -vE '^failed command|^\.zig-cache|^error: the following' "$out/build" | head -120
    echo "BUILD OR UNIT TESTS FAILED"; exit 1
fi
echo "build and unit tests: ok"
python3 test/relay_test.py >"$out/relay" 2>&1 & a=$!
python3 test/cli_test.py >"$out/cli" 2>&1 & b=$!
wait $a; ra=$?; wait $b; rb=$?
for t in relay cli; do
    echo "== $t"
    if [ "$VERBOSE" ]; then cat "$out/$t"; else grep -v '^ok ' "$out/$t"; fi
done
[ $ra -eq 0 ] && [ $rb -eq 0 ]
