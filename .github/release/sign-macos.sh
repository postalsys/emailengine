#!/bin/bash
# sign-macos.sh <binary> <pkg>: signs the binary, packs it into a signed installer, notarizes it. APP
# is the name of the installed command
set -euo pipefail

binary=$1
pkg=$2
TEAM_ID="8JM6VJ352Q"
ORG="Postal Systems OU"
# Apple's "Developer ID Certification Authority" G2, which the exported certificates do not include
G2_URL="https://www.apple.com/certificateauthority/DeveloperIDG2CA.cer"
G2_SHA256="f16cd3c54c7f83cea4bf1a3e6a0819c8aaa8e4a1528fd144715f350643d2df3a"

fail() {
    echo "::error::$*"
    exit 1
}
for name in MAC_APP_P12 MAC_APP_P12_PASSWORD MAC_INSTALLER_P12 MAC_INSTALLER_P12_PASSWORD NOTARY_KEY NOTARY_KEY_ID NOTARY_ISSUER_ID; do
    [ -n "${!name:-}" ] || fail "The secret $name of the release-signing environment is empty"
done

umask 077
work=$(mktemp -d)
keychain="$work/signing.keychain-db"
trap 'security delete-keychain "$keychain" 2>/dev/null || true; rm -rf "$work"' EXIT

keychain_password=$(openssl rand -hex 24)
security create-keychain -p "$keychain_password" "$keychain"
security set-keychain-settings "$keychain"
security unlock-keychain -p "$keychain_password" "$keychain"
curl -fsS "$G2_URL" -o "$work/g2.cer"
echo "$G2_SHA256  $work/g2.cer" | shasum -a 256 -c - >/dev/null || fail "Not the G2 certificate: $G2_URL"
security import "$work/g2.cer" -k "$keychain"
base64 -D <<<"$MAC_APP_P12" >"$work/app.p12"
base64 -D <<<"$MAC_INSTALLER_P12" >"$work/installer.p12"
security import "$work/app.p12" -k "$keychain" -P "$MAC_APP_P12_PASSWORD" -T /usr/bin/codesign
security import "$work/installer.p12" -k "$keychain" -P "$MAC_INSTALLER_P12_PASSWORD" -T /usr/bin/productbuild
security set-key-partition-list -S apple-tool:,apple:,codesign: -s -k "$keychain_password" "$keychain" >/dev/null
# codesign finds identities only in keychains on the search list
security list-keychains -d user -s "$keychain" login.keychain-db

# Prints the SHA-1 of the certificate to sign with. Certificates of the older intermediate have the
# same name, and installers signed with them stop installing on 2027-02-01, so the issuer is checked
identity() {
    local sha
    sha=$(security find-identity -v "$keychain" | sed -n "s/^ *[0-9]*) \([0-9A-F]*\) \"$1: $ORG ($TEAM_ID)\"\$/\1/p")
    [ "$(wc -w <<<"$sha")" -eq 1 ] || fail "Expected one certificate '$1: $ORG ($TEAM_ID)'"
    security find-certificate -c "$1: $ORG" -p "$keychain" | openssl x509 -noout -issuer | grep -qE 'OU ?= ?G2' ||
        fail "'$1' was not issued by G2"
    echo "$sha"
}
app=$(identity "Developer ID Application")
installer=$(identity "Developer ID Installer")

mkdir -p "$work/root" "$(dirname "$pkg")"
cp "$binary" "$work/root/$APP"
chmod 755 "$work/root/$APP"
codesign --force --keychain "$keychain" --sign "$app" --options runtime --timestamp \
    --identifier "$APP" --entitlements entitlements.mac.plist "$work/root/$APP"
codesign --verify --strict --verbose=2 "$work/root/$APP"

# The installer refuses to run on an Intel Mac, where it would replace a working older version with a
# binary that can not start. Only a distribution can say that, not the plain component package
version=$(jq -r .version package.json)
pkgbuild --root "$work/root" --identifier "com.postalsys.$APP" --version "$version" \
    --install-location /usr/local/bin "$work/$APP.pkg"
plutil -create xml1 "$work/product.plist"
plutil -insert arch -json '["arm64"]' "$work/product.plist"
productbuild --synthesize --product "$work/product.plist" --package "$work/$APP.pkg" "$work/distribution.xml"
grep -q 'hostArchitectures="arm64"' "$work/distribution.xml" || fail "The installer does not name its architecture"
# The name in the window and the messages of the installer, which are blank without it
title=$(jq -r '.productTitle // .name' package.json)
sed -i '' "s|<options |<title>${title##*/}</title><options |" "$work/distribution.xml"
grep -qF "<title>${title##*/}</title>" "$work/distribution.xml" || fail "The installer has no title"
productbuild --distribution "$work/distribution.xml" --package-path "$work" --version "$version" \
    --keychain "$keychain" --sign "$installer" --timestamp "$pkg"

printf '%s\n' "$NOTARY_KEY" >"$work/notary.p8"
notary=(--key "$work/notary.p8" --key-id "$NOTARY_KEY_ID" --issuer "$NOTARY_ISSUER_ID")
result=$(xcrun notarytool submit "$pkg" "${notary[@]}" --wait --timeout 40m --output-format json)
echo "$result"
if [ "$(jq -r .status <<<"$result")" != Accepted ]; then
    xcrun notarytool log "$(jq -r .id <<<"$result")" "${notary[@]}" || true
    fail "$pkg was not notarized"
fi
xcrun stapler staple "$pkg"
