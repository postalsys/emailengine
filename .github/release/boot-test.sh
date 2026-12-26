#!/bin/bash
# boot-test.sh <target>: checks the signature of the build in in/ and runs the project's own
# check-binary.sh on it. Signed macOS builds are installed from their pkg. APP is the
# name of the installed command
set -euo pipefail

target=$1
version=$(tr -d '\r\n' <source/version.txt)

fail() {
    echo "::error::$target: $*"
    exit 1
}

case "$target" in
    linux-*)
        tar -xzf "in/$APP.tar.gz"
        binary="$PWD/$APP"
        ;;
    win-*)
        binary="$PWD/$(ls in/*.exe)"
        ;;
    macos-*)
        pkg=$(ls in/*.pkg 2>/dev/null || true)
        if [ -n "$pkg" ]; then
            pkgutil --check-signature "$pkg" | tee signature.txt
            grep -q 'Developer ID Installer: Postal Systems OU (8JM6VJ352Q)' signature.txt || fail "wrong installer signature"
            xcrun stapler validate "$pkg"
            spctl --assess --type install --verbose=2 "$pkg"
            sudo installer -pkg "$pkg" -target /
            binary="/usr/local/bin/$APP"
            codesign --verify --strict --verbose=2 "$binary"
        else
            binary="$PWD/in/$APP-$target"
            chmod +x "$binary"
        fi
        ;;
esac

.github/release/check-binary.sh "$binary" "$version"
echo "$target: PASS"
