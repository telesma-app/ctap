#!/usr/bin/env bash
# Runs the opt-in emulator tests against a throwaway RS-Key emulator key.
#
# Works on Linux, macOS and Windows (Git Bash). Needs rsk-emu, jq and the
# USB/IP client of the system; see TESTING.md.
#
#   RSK_EMU_START_FLAGS   extra `rsk-emu start` flags, for example --sudo-usbip
#   CTAP_EMULATOR_PCSC=1  also run the tests through PC/SC
#   CTAP_COVERDIR         directory that receives coverage data
#
# Extra arguments go to `go test`.
set -eu
umask 077

key=ctap-ci
root=$(cd "$(dirname "$0")/.." && pwd)

case $(uname -s) in
Linux) os=linux ;;
Darwin) os=macos ;;
MINGW* | MSYS*) os=windows ;;
*)
    echo "Unsupported system: $(uname -s)" >&2
    exit 1
    ;;
esac

mkdir -p "$root/runs"
work=$(mktemp -d "$root/runs/emulator.XXXXXX")
echo "Private output: ${work#"$root"/}"

# rsk-emu on Windows accepts a key store only with a private ACL, which a
# directory made here does not have. Its default store is used there.
[ "$os" = windows ] || export RSK_EMU_HOME="$work/keys"

# Prints what the system sees of the key, for a run that failed.
usb_state() {
    case $os in
    linux)
        usbip port || true
        ;;
    macos)
        ioreg -p IOUSB -w 0 | grep -F 'RS-Key' || echo "No RS-Key in IOUSB"
        ;;
    windows)
        "$PROGRAMFILES/USBip/usbip.exe" port || true
        powershell -NoProfile -Command \
            "Get-PnpDevice -PresentOnly | Where-Object InstanceId -Like '*VID_1209&PID_F1D2*' | Format-Table Class, Status, FriendlyName -AutoSize" || true
        ;;
    esac
}

cleanup() {
    code=$?
    trap - EXIT

    if [ "$code" -ne 0 ]; then
        cat "$work/start.log" "$work/status.json" "$work/status.log" 2>/dev/null || true
        usb_state >&2 2>&1 || true
    fi

    if ! rsk-emu stop "$key" >"$work/stop.json" 2>"$work/stop.log"; then
        echo "Check key cleanup before reusing this host" >&2
        [ "$code" -ne 0 ] || code=1
    fi

    exit "$code"
}

trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# The reader of the key as PC/SC names it, or nothing while there is none.
pcsc_reader() {
    if [ "$os" != windows ]; then
        jq -r '.reader // empty' "$work/status.json" | tr -d '\r'
        return
    fi

    # Windows runs the Smart Card service only while a reader exists, and
    # rsk-emu checks the service before it attaches the key. So the key starts
    # without --wait-pcsc and the name comes from the registry.
    reg query 'HKLM\SOFTWARE\Microsoft\Cryptography\Calais\Readers' 2>/dev/null |
        tr -d '\r' | sed -n 's/.*\\Readers\\\(.*RS-Key.*\)$/\1/p' | head -n 1
}

want_pcsc=${CTAP_EMULATOR_PCSC:-}
wait_pcsc=
[ "$want_pcsc" != 1 ] || [ "$os" = windows ] || wait_pcsc=--wait-pcsc

# Presence is confirmed automatically, so the key must never be a real one.
# Both streams go to files: the key's own process inherits them and would keep
# a pipe open.
# shellcheck disable=SC2086 # RSK_EMU_START_FLAGS holds separate flags.
rsk-emu start --name "$key" --auto --timeout 300 $wait_pcsc ${RSK_EMU_START_FLAGS:-} \
    >"$work/start.json" 2>"$work/start.log"

hid=
reader=
for _ in $(seq 120); do
    if rsk-emu status "$key" --json >"$work/status.json" 2>"$work/status.log" &&
        [ "$(jq -r '.ready' "$work/status.json" | tr -d '\r')" = true ]; then
        hid=$(jq -r '.hid // empty' "$work/status.json" | tr -d '\r')
        [ "$want_pcsc" != 1 ] || reader=$(pcsc_reader)

        if [ -n "$hid" ] && { [ "$want_pcsc" != 1 ] || [ -n "$reader" ]; }; then
            break
        fi

        hid=
    fi

    sleep 1
done

if [ -z "$hid" ]; then
    echo "The key did not become ready" >&2
    exit 1
fi

case $os in
linux)
    if [ ! -r "$hid" ] || [ ! -w "$hid" ]; then
        echo "No read/write access to $hid. Check the udev rule for hidraw." >&2
        exit 1
    fi
    ;;
macos)
    # rsk-emu prints the IORegistry entry ID in decimal; the hid package names
    # a device by the same ID in hexadecimal.
    hid=$(printf '%x' "$hid")
    ;;
esac

cd "$root"

# With CTAP_COVERDIR set, the run leaves coverage data for the whole module
# there, in the format `go tool covdata` reads. The test binary runs in the
# package directory, so it gets an absolute path, in the system's own form.
if [ -n "${CTAP_COVERDIR:-}" ]; then
    mkdir -p "$CTAP_COVERDIR"

    if [ "$os" = windows ]; then
        coverdir=$(cd "$CTAP_COVERDIR" && pwd -W)
    else
        coverdir=$(cd "$CTAP_COVERDIR" && pwd)
    fi

    set -- "$@" -cover -coverpkg=./... ./internal/emulatortest -args "-test.gocoverdir=$coverdir"
else
    set -- "$@" ./internal/emulatortest
fi

CTAP_EMULATOR_HID="$hid" CTAP_EMULATOR_READER="$reader" go test -count=1 -run '^TestEmulator' "$@"
