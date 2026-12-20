#!/bin/sh
# Downloads the Zig version this project uses into .toolchain, and checks it against the checksums below.
set -eu
cd "$(dirname "$0")/.."
version=0.16.0
case "$(uname -s)-$(uname -m)" in
    Linux-x86_64) name=x86_64-linux ext=tar.xz sum=70e49664a74374b48b51e6f3fdfbf437f6395d42509050588bd49abe52ba3d00 ;;
    Linux-aarch64) name=aarch64-linux ext=tar.xz sum=ea4b09bfb22ec6f6c6ceac57ab63efb6b46e17ab08d21f69f3a48b38e1534f17 ;;
    Darwin-arm64) name=aarch64-macos ext=tar.xz sum=b23d70deaa879b5c2d486ed3316f7eaa53e84acf6fc9cc747de152450d401489 ;;
    Darwin-x86_64) name=x86_64-macos ext=tar.xz sum=0387557ed1877bc6a2e1802c8391953baddba76081876301c522f52977b52ba7 ;;
    MINGW*-x86_64 | MSYS*-x86_64) name=x86_64-windows ext=zip sum=68659eb5f1e4eb1437a722f1dd889c5a322c9954607f5edcf337bc3684a75a7e ;;
    *) echo "No Zig download listed here for this system. Install Zig $version yourself." >&2; exit 1 ;;
esac
file=zig-$name-$version.$ext
curl -fsSLO "https://ziglang.org/download/$version/$file"
echo "$sum  $file" | { sha256sum -c - 2>/dev/null || shasum -a 256 -c -; }
rm -rf .toolchain && mkdir .toolchain
if [ $ext = zip ]; then "$SYSTEMROOT/System32/tar.exe" -xf "$file" -C .toolchain; else tar -xf "$file" -C .toolchain; fi
mv ".toolchain/zig-$name-$version"/* .toolchain/
rm "$file"
