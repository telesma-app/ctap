#!/usr/bin/env bash
# Runs the opt-in emulator tests against a throwaway RS-Key emulator key.
#
# Needs rsk-emu, jq, the usbip client and the vhci_hcd module, plus read/write
# access to the key's hidraw node. Extra `rsk-emu start` flags go in
# RSK_EMU_START_FLAGS (for example --sudo-usbip); extra arguments go to
# `go test`. CTAP_COVERDIR collects coverage data. CTAP_EMULATOR_PCSC=1 also
# runs the tests through PC/SC, which needs pcscd. See TESTING.md.
set -eu
umask 077

key=ctap-ci
root=$(cd "$(dirname "$0")/.." && pwd)

mkdir -p "$root/runs"
work=$(mktemp -d "$root/runs/emulator.XXXXXX")
export RSK_EMU_HOME="$work/keys"
echo "Private output: ${work#"$root"/}"

cleanup() {
	code=$?
	trap - EXIT

	if ! rsk-emu stop "$key" >"$work/stop.json" 2>"$work/stop.log"; then
		echo "Check key cleanup before reusing this host" >&2
		[ "$code" -ne 0 ] || code=1
	fi

	exit "$code"
}

trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Presence is confirmed automatically, so the key must never be a real one.
pcsc=
[ "${CTAP_EMULATOR_PCSC:-}" != 1 ] || pcsc=--wait-pcsc

# shellcheck disable=SC2086 # RSK_EMU_START_FLAGS holds separate flags.
rsk-emu start --name "$key" --auto $pcsc ${RSK_EMU_START_FLAGS:-} >"$work/start.json"

hid=
reader=
for _ in $(seq 60); do
	if rsk-emu status "$key" --json >"$work/status.json" 2>"$work/status.log" &&
		[ "$(jq -r '.ready' "$work/status.json")" = true ]; then
		hid=$(jq -r '.hid // empty' "$work/status.json")
		reader=$(jq -r '.reader // empty' "$work/status.json")

		if [ -n "$hid" ] && { [ -z "$pcsc" ] || [ -n "$reader" ]; }; then
			break
		fi

		hid=
	fi

	sleep 1
done

if [ -z "$hid" ]; then
	echo "The key did not become ready. Last status:" >&2
	cat "$work/status.json" "$work/status.log" >&2 || true
	exit 1
fi

if [ ! -r "$hid" ] || [ ! -w "$hid" ]; then
	echo "No read/write access to $hid. Check the udev rule for hidraw." >&2
	exit 1
fi

cd "$root"

# With CTAP_COVERDIR set, the run leaves coverage data for the whole module
# there, in the format `go tool covdata` reads.
if [ -n "${CTAP_COVERDIR:-}" ]; then
	mkdir -p "$CTAP_COVERDIR"
	set -- "$@" -cover -coverpkg=./... ./internal/emulatortest -args "-test.gocoverdir=$CTAP_COVERDIR"
else
	set -- "$@" ./internal/emulatortest
fi

CTAP_EMULATOR_HID="$hid" CTAP_EMULATOR_READER="$reader" go test -count=1 -run '^TestEmulator' "$@"
