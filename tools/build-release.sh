#!/bin/sh
# Builds every download into out/.
set -eu
cd "$(dirname "$0")/.."
rm -rf out && mkdir out
build() { .toolchain/zig build "$1" -Doptimize=ReleaseSafe -Dtarget="$2" -Dstrip --prefix "out/tmp"; }
for t in x86_64-linux-musl aarch64-linux-musl x86_64-macos aarch64-macos; do
    build cli $t
    os=${t#*-}
    mv out/tmp/bin/codebridge "out/codebridge-${os%-musl}-${t%%-*}"
done
build cli x86_64-windows-gnu && mv out/tmp/bin/codebridge.exe out/codebridge-windows-x86_64.exe
for t in x86_64-linux-musl aarch64-linux-musl x86_64-openbsd; do
    build relay $t
    os=${t#*-}
    mv out/tmp/bin/codebridge-relay "out/codebridge-relay-${os%-musl}-${t%%-*}"
done
rm -rf out/tmp
cd out && { sha256sum * 2>/dev/null || shasum -a 256 *; } > ../SHA256SUMS && mv ../SHA256SUMS .
ls -l
