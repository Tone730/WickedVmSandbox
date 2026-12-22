#Requires -Version 5
<#
.SYNOPSIS
    Build a standalone Windows .exe of WickedVmSandbox.

.DESCRIPTION
    Runs PyInstaller against lab.spec and leaves the result at
    dist\lab.exe. The exe bundles Python + all project files -- end users
    don't need Python installed to run it.

    PyInstaller is a BUILD-time dependency only. The runtime code in
    lab.py is still pure stdlib; PyInstaller just packages the
    interpreter + bytecode into a single executable.

.PARAMETER Clean
    Delete dist/ and build/ before building. Default: on.

.PARAMETER Python
    Python executable to use. Default: whatever `python` resolves to.

.EXAMPLE
    .\scripts\build-exe.ps1
    # -> dist\lab.exe (standalone, ~15 MB)

.EXAMPLE
    .\scripts\build-exe.ps1 -Python "C:\Python313\python.exe"
#>
[CmdletBinding()]
param(
    [switch]$Clean = $true,
    [string]$Python = "python"
)

$ErrorActionPreference = "Stop"

# Resolve the project root as this script's parent's parent, so running
# the script from anywhere lands us in the right directory.
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$projectRoot = Split-Path -Parent $scriptDir
Set-Location $projectRoot

Write-Host "sandbox-lab build-exe" -ForegroundColor Cyan
Write-Host "  project root: $projectRoot"
Write-Host "  python:       $Python"

# Verify Python is runnable.
try {
    $pyVersion = & $Python --version 2>&1
    Write-Host "  version:      $pyVersion"
} catch {
    Write-Error "Cannot run '$Python' -- is Python installed and on PATH?"
    exit 1
}

# Ensure PyInstaller is available, install into the user site if not.
$pyiCheck = & $Python -c "import PyInstaller; print(PyInstaller.__version__)" 2>&1
if ($LASTEXITCODE -ne 0) {
    Write-Host "  PyInstaller not found -- installing to user site..." -ForegroundColor Yellow
    & $Python -m pip install --user --quiet pyinstaller
    if ($LASTEXITCODE -ne 0) {
        Write-Error "Failed to install PyInstaller. Try: $Python -m pip install pyinstaller"
        exit 1
    }
    $pyiCheck = & $Python -c "import PyInstaller; print(PyInstaller.__version__)" 2>&1
}
Write-Host "  PyInstaller:  $pyiCheck"

if ($Clean) {
    Write-Host "  cleaning dist/ and build/..."
    if (Test-Path dist) { Remove-Item -Recurse -Force dist }
    if (Test-Path build) { Remove-Item -Recurse -Force build }
}

Write-Host "`nRunning PyInstaller (this takes 30-60 seconds)..." -ForegroundColor Cyan
& $Python -m PyInstaller --clean lab.spec

if ($LASTEXITCODE -ne 0) {
    Write-Error "PyInstaller failed with exit code $LASTEXITCODE"
    exit $LASTEXITCODE
}

$exePath = Join-Path $projectRoot "dist\lab.exe"
if (-not (Test-Path $exePath)) {
    Write-Error "Build succeeded but $exePath is missing"
    exit 1
}

$exeSize = (Get-Item $exePath).Length
$exeSizeMb = [math]::Round($exeSize / 1MB, 1)

Write-Host "`nBuilt: $exePath ($exeSizeMb MB)" -ForegroundColor Green

# Smoke-test the exe before claiming success.
Write-Host "`nSmoke test:"
& $exePath --version
if ($LASTEXITCODE -ne 0) {
    Write-Error "dist\lab.exe --version failed"
    exit 1
}

Write-Host "`nReady to go. The exe writes its runtime state (runs/, logs/," -ForegroundColor Green
Write-Host "reports/, config.json) next to itself. To put that elsewhere,"
Write-Host "set WICKEDVMSANDBOX_WORKDIR before running lab.exe."
