#!/bin/bash
# check-binary.sh <binary> <version>: starts EmailEngine against a Redis of its own and checks that it
# serves that version. The one script here that is not shared with the other repositories
set -euo pipefail

binary=$1
version=$2
export EENGINE_HOST=127.0.0.1 EENGINE_PORT=7311 EENGINE_REDIS=redis://127.0.0.1:6379/12
base="http://127.0.0.1:$EENGINE_PORT"

fail() {
    echo "::error::$*"
    [ ! -f server.log ] || tail -n 40 server.log | cut -c1-600
    exit 1
}

"$binary" --version | tee version-output.txt
grep -qF "$version" version-output.txt || fail "--version does not say $version"

case "$(uname -s)" in
    Linux)
        docker run -d -p 127.0.0.1:6379:6379 redis:8.2.10-alpine
        ;;
    Darwin)
        # The version the Linux tests use, Homebrew only has the latest
        curl -fsSL https://download.redis.io/releases/redis-8.2.10.tar.gz -o redis.tar.gz
        echo "d33935732f7fc15476295fe05f5ce740927bc14847798e47b3f67b4f27b8b478  redis.tar.gz" | shasum -a 256 -c -
        tar -xzf redis.tar.gz
        make -C redis-8.2.10 -j4 MALLOC=libc redis-server >redis-build.log 2>&1 || {
            tail -n 30 redis-build.log
            fail "could not build Redis"
        }
        redis-8.2.10/src/redis-server --daemonize yes --bind 127.0.0.1 --save ''
        ;;
    *)
        # Redis has no Windows build of its own, Memurai is a compatible one
        choco install memurai-developer --yes --no-progress
        ;;
esac

# On Linux with a home directory it can not write to, which is what a service user can have: the binary
# unpacks files there and did not start without one from v2.87.0 to v2.99.1. macOS and Windows cover
# the usual case
home=${HOME:-}
[ "$(uname -s)" != Linux ] || home=$binary
HOME=$home "$binary" >server.log 2>&1 &
pid=$!
trap 'kill "$pid" 2>/dev/null || true' EXIT

# /health answers 503 until the IMAP workers have registered
for attempt in $(seq 1 90); do
    ! curl -fsS "$base/health" >/dev/null 2>&1 || break
    kill -0 "$pid" 2>/dev/null || fail "stopped while starting"
    [ "$attempt" -lt 90 ] || fail "never became healthy"
    sleep 2
done
echo "healthy after $attempt tries"

served=$(curl -fsS "$base/swagger.json" | jq -r .info.version | tr -d '\r')
[ "$served" = "$version" ] || fail "serves version $served, expected $version"
check() {
    local got
    got=$(curl -s -o response.txt -w '%{http_code}' "$base$1")
    [ "$got" = "$2" ] || fail "$1 answered $got, expected $2"
}
check /v1/stats 401
check /admin/login 200
check /static/js/ui.js 200

errors=$(grep -E '"level":(50|60)' server.log | grep -v 'No active license' | grep -v '"code":"WorkersUnavailable"' || true)
[ -z "$errors" ] || fail "logged errors: $(head -n 3 <<<"$errors" | cut -c1-400)"
echo "serves $version"

# The console needs a terminal, and Python has no pseudo-terminal of its own on Windows
python=$(command -v python3 || command -v python)
[ "${OS:-}" != Windows_NT ] || "$python" -m pip install --quiet --disable-pip-version-check pywinpty==3.0.2
"$python" .github/release/check-console.py "$version" "$binary"
