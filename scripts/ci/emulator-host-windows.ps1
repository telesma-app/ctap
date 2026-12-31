# Prepares a GitHub-hosted Windows runner for scripts/emulator-test.sh:
# usbip-win2, the USB/IP client that attaches the emulated key, and rsk-emu.
#
# Needs RSK_EMU_VERSION and RSK_EMU_SHA256SUMS; see .github/workflows/key.yml.
$ErrorActionPreference = 'Stop'

$usbipVersion = '0.9.8.1'
$usbipSha256 = '38cad6d4432b52d5bb9409d9ad03b72fdffc4ada4cd3a48fbeca1a2752a8518a'

$installer = Join-Path $env:RUNNER_TEMP "USBip-$usbipVersion-x64.exe"
curl.exe -fsSL -o $installer "https://github.com/vadimgrn/usbip-win2/releases/download/v.$usbipVersion/USBip-$usbipVersion-x64.exe"
if ($LASTEXITCODE -ne 0) { throw 'cannot download usbip-win2' }
if ((Get-FileHash $installer -Algorithm SHA256).Hash -ne $usbipSha256) { throw 'usbip-win2 installer hash mismatch' }

# The installer asks for a restart, but the driver works without one.
$log = Join-Path $env:RUNNER_TEMP 'usbip-install.log'
$setup = Start-Process $installer -ArgumentList '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', "/LOG=$log" -Wait -PassThru
if ($setup.ExitCode -ne 0) {
    Get-Content $log -Tail 40 -ErrorAction SilentlyContinue
    throw "usbip-win2 installer exited with $($setup.ExitCode)"
}
& "$env:ProgramFiles\USBip\usbip.exe" --version

$asset = "rsk-emu-$env:RSK_EMU_VERSION-windows-x64.zip"
$zip = Join-Path $env:RUNNER_TEMP $asset
bash (Join-Path $PSScriptRoot 'fetch-rsk-emu.sh') $asset $zip
if ($LASTEXITCODE -ne 0) { throw 'cannot fetch rsk-emu' }

$dir = Join-Path $env:RUNNER_TEMP 'rsk-emu'
Expand-Archive $zip -DestinationPath $dir
$bin = Get-ChildItem $dir -Recurse -Filter rsk-emu.exe | Select-Object -First 1
if (-not $bin) { throw 'rsk-emu.exe is not in the archive' }
$bin.DirectoryName >> $env:GITHUB_PATH
& $bin.FullName --version
