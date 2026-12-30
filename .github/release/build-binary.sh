#!/bin/bash
# build-binary.sh <target>: bundles source/source-dist.tar.gz into out/ for one pkg target. APP is the
# name of the installed command
set -euo pipefail

# The bundler and its locked dependencies
tools=$(cd "$(dirname "$0")/pkg" && pwd)

target=$1
name="$APP-$target"
out="$PWD/out"
mkdir -p "$out" "build/$APP"
tar -xzf source/source-dist.tar.gz -C "build/$APP"
cd "build/$APP"

npm ci --prefix "$tools"
export PATH="$tools/node_modules/.bin:$PATH"
binary=$(node -p "require('./package.json').name")
binary="ee-dist/${binary##*/}-$target"
[ "$target" != win-x64 ] || binary="$binary.exe"
# --output ignores the outputPath of package.json, winconf reads it
mkdir -p ee-dist
pkg --compress Brotli --target "node24-$target" --output "$binary" package.json

# The Node.js inside is whatever pkg-fetch maps the target to, read from the download address that
# Node.js keeps of its own headers. A bare "node-v1.2.3" also occurs in bundled packages
node_version=$(LC_ALL=C grep -aoE 'release/v[0-9.]+/node-v[0-9]+\.[0-9]+\.[0-9]+' "$binary" | sed 's|.*/||' | sort -u)
if [ "$(wc -l <<<"$node_version")" -ne 1 ] || [ -z "$node_version" ]; then
    echo "::error::Could not tell the bundled Node.js version of $name: ${node_version:-none}"
    exit 1
fi
echo "${node_version#node-}" >"$out/bundled-node.txt"

case "$target" in
    win-*)
        # The icon and the version resources, which has to happen before the file is signed. Some
        # projects leave the lock file out of their source archive
        winconf=$(ls winconf.js winconf.cjs 2>/dev/null || true)
        if [ -n "$winconf" ]; then
            if [ -f package-lock.json ]; then npm ci --ignore-scripts; else npm install --ignore-scripts; fi
            node "$winconf"
        fi
        mv "$binary" "$out/$name.exe"
        ;;
    linux-*)
        # Packed here, artifacts do not keep the executable bit
        mv "$binary" "$APP"
        chmod +x "$APP"
        tar -czf "$out/$APP.tar.gz" --owner=0 --group=0 --numeric-owner "$APP"
        ;;
    *)
        mv "$binary" "$out/$name"
        ;;
esac
ls -l "$out"
