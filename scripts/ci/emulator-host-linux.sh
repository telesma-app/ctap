#!/usr/bin/env bash
# Prepares a GitHub-hosted Linux runner for scripts/emulator-test.sh: the
# USB/IP client, access to the key's hidraw node, PC/SC and rsk-emu.
#
# Needs RSK_EMU_VERSION and RSK_EMU_SHA256SUMS; see .github/workflows/key.yml.
set -eu

# Which package carries usbip depends on the runner kernel; vhci_hcd is in its
# base modules.
sudo apt-get update
sudo apt-get install -y linux-tools-common libpcsclite1 jq pcscd libccid
for package in "linux-tools-$(uname -r)" "linux-modules-extra-$(uname -r)"; do
    sudo apt-get install -y "$package" || echo "::notice::$package is not available"
done

sudo modprobe vhci_hcd
usbip version

# The runner has no login seat, so uaccess would not grant anything.
echo 'SUBSYSTEM=="hidraw", DEVPATH=="*/vhci_hcd.*/*", ATTRS{idVendor}=="1209", ATTRS{idProduct}=="f1d2", MODE="0666"' |
    sudo tee /etc/udev/rules.d/70-rsk-emu.rules >/dev/null
sudo udevadm control --reload-rules

# libccid drives only the readers on its list, and the key's 1209:f1d2 is not
# there yet. The three arrays run in parallel, so each gets its entry first.
plist=/usr/lib/pcsc/drivers/ifd-ccid.bundle/Contents/Info.plist
for entry in ifdVendorID=0x1209 ifdProductID=0xF1D2 "ifdFriendlyName=RS-Key Security Key"; do
    sudo sed -i --follow-symlinks \
        "/<key>${entry%%=*}<\/key>/{n;s|<array>|<array>\n\t\t<string>${entry#*=}</string>|}" "$plist"
done
[ "$(grep -c -E '<string>(0x1209|0xF1D2|RS-Key Security Key)</string>' "$plist")" -ge 3 ]

# For the same reason polkit would refuse access to pcscd.
sudo tee /etc/polkit-1/rules.d/70-pcsc.rules >/dev/null <<'RULES'
polkit.addRule(function (action, subject) {
  if (action.id == "org.debian.pcsc-lite.access_pcsc" ||
      action.id == "org.debian.pcsc-lite.access_card") {
    return polkit.Result.YES;
  }
});
RULES
sudo systemctl restart polkit
sudo systemctl stop pcscd.service || true
sudo systemctl restart pcscd.socket

asset="rsk-emu-$RSK_EMU_VERSION-linux-x86_64.tar.gz"
"$(dirname "$0")/fetch-rsk-emu.sh" "$asset" "$RUNNER_TEMP/$asset"
tar -xzf "$RUNNER_TEMP/$asset" -C "$RUNNER_TEMP"
install -Dm755 "$(find "$RUNNER_TEMP" -name rsk-emu -type f | head -n 1)" "$HOME/.local/bin/rsk-emu"
echo "$HOME/.local/bin" >>"$GITHUB_PATH"
"$HOME/.local/bin/rsk-emu" --version
