#!/usr/bin/env bash
# Prepares a GitHub-hosted macOS runner for scripts/emulator-test.sh: MacUSBIP,
# the USB/IP client that attaches the emulated key, and rsk-emu.
#
# Needs RSK_EMU_VERSION and RSK_EMU_SHA256SUMS; see .github/workflows/key.yml.
set -eu

macusbip_version=0.1.58
macusbip_sha256=8e385bbdcaac65d98fe84c6edc20785a89d20860ab6d4564cc24743db531fcc7

pkg="$RUNNER_TEMP/MacUSBIP.pkg"
curl -fsSL -o "$pkg" \
    "https://github.com/tarekwasfy01/MacUSBIP/releases/download/v$macusbip_version/MacUSBIP-$macusbip_version.pkg"
echo "$macusbip_sha256  $pkg" | shasum -a 256 -c -
sudo installer -pkg "$pkg" -target /

dmg="$RUNNER_TEMP/rsk-emu.dmg"
mount="$RUNNER_TEMP/rsk-emu-dmg"
"$(dirname "$0")/fetch-rsk-emu.sh" "rsk-emu-$RSK_EMU_VERSION-macos-arm64.dmg" "$dmg"
hdiutil attach -quiet -nobrowse -readonly -mountpoint "$mount" "$dmg"
cp -R "$mount/RS-Key Emulator.app" /Applications/
hdiutil detach -quiet "$mount"

echo "/Applications/RS-Key Emulator.app/Contents/MacOS" >>"$GITHUB_PATH"
"/Applications/RS-Key Emulator.app/Contents/MacOS/rsk-emu" --version
