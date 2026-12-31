#!/usr/bin/env bash
# Downloads one asset of the pinned rsk-emu release and checks it against the
# release's SHA256SUMS file, which is itself checked against the pinned hash.
#
# Usage: fetch-rsk-emu.sh ASSET OUTPUT
# Needs RSK_EMU_VERSION and RSK_EMU_SHA256SUMS.
set -eu

asset=$1
output=$2
release="https://github.com/RS-Key/rsk-emu/releases/download/$RSK_EMU_VERSION"

# Reads the file on stdin: given a name with a backslash, sha256sum escapes it
# and marks the line with a leading backslash.
sha256() {
    if command -v sha256sum >/dev/null; then
        sha256sum <"$1" | cut -d ' ' -f 1
    else
        shasum -a 256 <"$1" | cut -d ' ' -f 1
    fi
}

sums=$(mktemp)
trap 'rm -f "$sums"' EXIT
curl -fsSL -o "$sums" "$release/SHA256SUMS"

if [ "$(sha256 "$sums")" != "$RSK_EMU_SHA256SUMS" ]; then
    echo "SHA256SUMS of $RSK_EMU_VERSION does not match the pinned hash" >&2
    exit 1
fi

want=$(awk -v name="./$asset" '$2 == name { print $1 }' "$sums")
if [ -z "$want" ]; then
    echo "$asset is not in SHA256SUMS" >&2
    exit 1
fi

curl -fsSL -o "$output" "$release/$asset"

if [ "$(sha256 "$output")" != "$want" ]; then
    echo "$asset does not match SHA256SUMS" >&2
    exit 1
fi
