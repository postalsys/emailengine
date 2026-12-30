#!/bin/bash
# Makes the source archive every binary is built from, the build information, and swagger.json for a
# project that has a "swagger" script. APP is the name of the installed command.
set -euo pipefail

tools=$(cd "$(dirname "$0")/pkg" && pwd)
out="$PWD/out"
commit=$(git rev-parse HEAD)
mkdir -p "$out"

# A clean export, so that only committed files can end up in the archive
tree="$(mktemp -d)/$APP"
mkdir "$tree"
git archive --format=tar HEAD | tar -x -C "$tree"
cd "$tree"
EE_COMMIT_HASH="$commit" npm run build-source
tar -czf "$out/source-dist.tar.gz" --owner=0 --group=0 --numeric-owner .

if jq -e .scripts.swagger package.json >/dev/null; then
    npm run swagger
    # The document names the address it was fetched from. The published one gets a placeholder
    jq --arg url "https://your-$APP-host" '.servers = [{url: $url}]' swagger.json >"$out/swagger.json"
fi

jq -r '.version' package.json >"$out/version.txt"
jq --arg commit "$commit" --arg node "$(node -v)" --arg npm "$(npm -v)" --arg pkg "$(jq -r '.dependencies["@yao-pkg/pkg"]' "$tools/package.json")" \
    '{product: (.productTitle // .name), version, homepage, commit: $commit, node: $node, npm: $npm, pkg: $pkg}' \
    package.json >"$out/build-info.json"
cat "$out/build-info.json"
