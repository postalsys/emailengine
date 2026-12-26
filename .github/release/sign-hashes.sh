#!/bin/bash
# sign-hashes.sh <artifacts> <out>: collects the release files and signs their list, hashes.txt. APP is
# the name of the installed command
set -euo pipefail

artifacts=$(cd "$1" && pwd)
out=$2
GPG_KEY="B6F07B59064F9CCA"

fail() {
    echo "::error::$*"
    exit 1
}
for name in GPG_PRIVATE_KEY GPG_PASSPHRASE; do
    [ -n "${!name:-}" ] || fail "The secret $name of the release-signing environment is empty"
done

mkdir -p "$out"
files=("$APP-arm.pkg" "$APP.tar.gz" "$APP.exe" source-dist.tar.gz version.txt)
[ ! -f "$artifacts/source/swagger.json" ] || files+=(swagger.json)
for file in "${files[@]}"; do
    # An unsigned .exe or .pkg can not get in, only Linux is taken from the unsigned builds
    found=$(ls "$artifacts"/signed-*/"$file" "$artifacts"/unsigned-linux-x64/"$file" "$artifacts"/source/"$file" 2>/dev/null || true)
    [ "$(wc -l <<<"$found")" -eq 1 ] && [ -n "$found" ] || fail "Expected one $file, found: ${found:-none}"
    cp "$found" "$out"
done

bundled=$(cat "$artifacts"/unsigned-*/bundled-node.txt | sort -u)
[ "$(wc -l <<<"$bundled")" -eq 1 ] || fail "The binaries bundle different Node.js versions: $(xargs <<<"$bundled")"
info() { jq -er ".$1" "$artifacts/source/build-info.json"; }

cd "$out"
{
    echo "$(info product) v$(info version) ($(info homepage))"
    echo ""
    echo "Signed with $GPG_KEY"
    echo "https://api.github.com/users/andris9/gpg_keys"
    echo ""
    echo "Built from $(info commit | cut -c1-8) with node $(info node), npm $(info npm), @yao-pkg/pkg $(info pkg)"
    echo "Binaries bundle Node.js $bundled"
    echo ""
    openssl sha256 "${files[@]}"
} >hashes.txt

GNUPGHOME=$(mktemp -d)
export GNUPGHOME
trap 'gpgconf --kill gpg-agent; rm -rf "$GNUPGHOME"' EXIT
gpg --batch --quiet --import <<<"$GPG_PRIVATE_KEY"
gpg --batch --pinentry-mode loopback --passphrase-fd 3 --local-user "$GPG_KEY" --clearsign hashes.txt 3<<<"$GPG_PASSPHRASE"
mv hashes.txt.asc hashes.txt
# By this key in particular, a plain --verify accepts any key it knows
gpg --batch --verify --status-fd 1 hashes.txt 2>/dev/null | grep -q "^\[GNUPG:\] VALIDSIG [0-9A-F]*$GPG_KEY " ||
    fail "hashes.txt is not signed by $GPG_KEY"
cat hashes.txt
