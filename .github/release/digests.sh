#!/bin/bash
# digests.sh record <key> <directory>: sets the digests of the files in a directory as an output of the step
# digests.sh check <directory>...: fails unless every file in the directories is in the list DIGESTS
#
# A job finds the files of another one by the name of an artifact. The digests travel as job outputs, so
# what is signed and published is what the build job made and the boot test started
set -euo pipefail

mode=$1
shift

fail() {
    echo "::error::$*"
    exit 1
}

# "<sha256>  <file name>" of every file below a directory. Names are unique within a release, except for
# bundled-node.txt, which every build has
list() {
    local file sum
    find "$1" -type f | LC_ALL=C sort | while IFS= read -r file; do
        sum=$(openssl dgst -sha256 -r "$file")
        echo "${sum%% *}  ${file##*/}"
    done
}

case "$mode" in
    record)
        digests=$(list "$2")
        [ -n "$digests" ] || fail "No files in $2"
        printf '%s<<DIGESTS_END\n%s\nDIGESTS_END\n' "$1" "$digests" >>"$GITHUB_OUTPUT"
        echo "$digests"
        ;;
    check)
        for directory in "$@"; do
            found=$(list "$directory")
            [ -n "$found" ] || fail "No files in $directory"
            while IFS= read -r line; do
                grep -qxF -- "$line" <<<"${DIGESTS:-}" || fail "$directory holds a file that no earlier job made: $line"
            done <<<"$found"
        done
        echo "Checked: $*"
        ;;
    *)
        fail "Unknown mode $mode"
        ;;
esac
