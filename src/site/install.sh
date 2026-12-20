#!/bin/sh
# Installs Codebridge for the current user. No admin rights needed.
set -eu
main() {
    case "$(uname -s)" in
        Linux) os=linux ;;
        Darwin) os=macos ;;
        *) fail "This installer is for Linux and Mac. On Windows, use PowerShell: irm @URL@/install.ps1 | iex" ;;
    esac
    case "$(uname -m)" in
        x86_64 | amd64) cpu=x86_64 ;;
        aarch64 | arm64) cpu=aarch64 ;;
        *) fail "There is no build for $(uname -m) yet." ;;
    esac
    name=codebridge-$os-$cpu
    from=${CODEBRIDGE_DOWNLOAD:-https://github.com/xxparthparekhxx/codebridge/releases/latest/download}
    to=$HOME/.local/bin
    tmp=$(mktemp -d)
    trap 'rm -rf "$tmp"' EXIT

    echo "Downloading $name"
    get "$from/$name" "$tmp/$name" || fail "The download failed. Check your connection and try again."
    get "$from/SHA256SUMS" "$tmp/SHA256SUMS" || fail "The download failed. Check your connection and try again."
    want=$(awk -v n="$name" '$2 == n { print $1 }' "$tmp/SHA256SUMS")
    if command -v sha256sum >/dev/null; then got=$(sha256sum "$tmp/$name"); else got=$(shasum -a 256 "$tmp/$name"); fi
    [ -n "$want" ] && [ "${got%% *}" = "$want" ] || fail "The download was damaged. Try again."

    mkdir -p "$to"
    chmod 755 "$tmp/$name"
    mv "$tmp/$name" "$to/codebridge"
    echo "Installed $("$to/codebridge" version) in $to"

    if [ $os = linux ] && ! command -v bwrap >/dev/null; then
        echo
        echo "Install bubblewrap too, so commands can run in a sandbox. Without it, you'll be asked before each one."
        echo "  Ubuntu or Debian: sudo apt install bubblewrap"
        echo "  Fedora: sudo dnf install bubblewrap"
        echo "  Arch: sudo pacman -S bubblewrap"
    fi
    echo
    case ":$PATH:" in
        *":$to:"*) echo "Next: @LOGIN@" ;;
        *)
            case "${SHELL:-}" in
                */fish) echo "Run this once, then open a new terminal:  fish_add_path ~/.local/bin" ;;
                */zsh) echo "Run this once, then open a new terminal:  echo 'export PATH=\"\$HOME/.local/bin:\$PATH\"' >> ~/.zshrc" ;;
                *) echo "Run this once, then open a new terminal:  echo 'export PATH=\"\$HOME/.local/bin:\$PATH\"' >> ~/.bashrc" ;;
            esac
            echo "After that: @LOGIN@" ;;
    esac
}
get() { if command -v curl >/dev/null; then curl -fsSL -o "$2" "$1"; else wget -qO "$2" "$1"; fi; }
fail() { echo "$1" >&2; exit 1; }
main
