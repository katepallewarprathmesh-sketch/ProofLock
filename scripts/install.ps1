# ProofLock CLI installer for Windows (PowerShell 5.1+).
#
#   irm https://raw.githubusercontent.com/katepallewarprathmesh-sketch/ProofLock/main/scripts/install.ps1 | iex
#
# Or from a local clone:  powershell -ExecutionPolicy Bypass -File scripts\install.ps1
# Requires Python 3.9+ on PATH (https://www.python.org/downloads/ — tick "Add to PATH").
$ErrorActionPreference = "Stop"

$RawBase = "https://raw.githubusercontent.com/katepallewarprathmesh-sketch/ProofLock/main"
if ($env:PROOFLOCK_RAW_BASE) { $RawBase = $env:PROOFLOCK_RAW_BASE }

$InstallDir = if ($env:PROOFLOCK_INSTALL_DIR) { $env:PROOFLOCK_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA "Programs\ProofLock" }
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null

# Prefer a local clone copy when run inside the repo; download otherwise.
# ($PSScriptRoot is empty when piped via `irm | iex` — handled.)
$localCli = $null
if ($PSScriptRoot) {
    $candidate = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot "..\cli\prooflock.py"))
    if (Test-Path $candidate) { $localCli = $candidate }
}
if (-not $localCli -and (Test-Path "cli\prooflock.py")) {
    $localCli = (Resolve-Path "cli\prooflock.py").Path
}

$target = Join-Path $InstallDir "prooflock.py"
if ($localCli) {
    Copy-Item $localCli $target -Force
} else {
    Write-Host "Downloading ProofLock CLI from $RawBase/cli/prooflock.py"
    Invoke-WebRequest -Uri "$RawBase/cli/prooflock.py" -OutFile $target
}

# Shim: prooflock.cmd → python prooflock.py %*
$pyCmd = $null
if (Get-Command py -ErrorAction SilentlyContinue) { $pyCmd = "py -3" }
elseif (Get-Command python -ErrorAction SilentlyContinue) { $pyCmd = "python" }
if (-not $pyCmd) {
    throw "Python 3.9+ not found on PATH. Install Python from python.org (tick 'Add to PATH'), then re-run this installer."
}
$shim = "@echo off`r`n$pyCmd `"%~dp0prooflock.py`" %*`r`n"
Set-Content -Path (Join-Path $InstallDir "prooflock.cmd") -Value $shim -Encoding ASCII

# Add install dir to the *user* PATH if missing (no admin needed).
$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
$existing = @()
if ($userPath) { $existing = $userPath -split ";" }
if ($existing -notcontains $InstallDir) {
    $newPath = ($existing -join ";")
    if ($newPath) { $newPath += ";" }
    $newPath += $InstallDir
    [Environment]::SetEnvironmentVariable("Path", $newPath, "User")
    Write-Host "Added $InstallDir to your user PATH (open a new terminal to use it)."
}

Write-Host "Installed: $(Join-Path $InstallDir 'prooflock.cmd')"
Write-Host "Try in a new terminal (inside a ProofLock checkout, or with a gateway running):"
Write-Host "  prooflock up        # auto-starts the local gateway stack"
Write-Host "  prooflock authorize --amount 65.00 --auto-up"
