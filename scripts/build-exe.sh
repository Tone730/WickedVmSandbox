#!/usr/bin/env bash
# Build a standalone executable of WickedVmSandbox on Linux/macOS.
#
# Runs PyInstaller against lab.spec and leaves the result at dist/lab.
# The exe bundles Python + all project files -- end users don't need
# Python installed to run it.
#
# PyInstaller is a BUILD-time dependency only. The runtime code in
# lab.py is still pure stdlib; PyInstaller just packages the
# interpreter + bytecode into a single executable.
#
# Usage:
#   ./scripts/build-exe.sh                    # use `python3`
#   PYTHON=python3.12 ./scripts/build-exe.sh  # pick a specific interpreter
#   CLEAN=no ./scripts/build-exe.sh           # skip the dist/ build/ wipe

set -euo pipefail

PYTHON="${PYTHON:-python3}"
CLEAN="${CLEAN:-yes}"

# Resolve the project root relative to this script so running the script
# from anywhere lands us in the right directory.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$PROJECT_ROOT"

printf 'sandbox-lab build-exe\n'
printf '  project root: %s\n' "$PROJECT_ROOT"
printf '  python:       %s (%s)\n' "$PYTHON" "$("$PYTHON" --version 2>&1 || echo missing)"

if ! command -v "$PYTHON" > /dev/null 2>&1; then
    printf 'ERROR: cannot find %s on PATH\n' "$PYTHON" >&2
    exit 1
fi

# Ensure PyInstaller is available, install to the user site if not.
if ! "$PYTHON" -c "import PyInstaller" 2>/dev/null; then
    printf '  PyInstaller not found -- installing to user site...\n'
    "$PYTHON" -m pip install --user --quiet pyinstaller
fi
printf '  PyInstaller:  %s\n' "$("$PYTHON" -c "import PyInstaller; print(PyInstaller.__version__)")"

if [[ "$CLEAN" == "yes" ]]; then
    printf '  cleaning dist/ and build/...\n'
    rm -rf dist build
fi

printf '\nRunning PyInstaller (this takes 30-60 seconds)...\n'
"$PYTHON" -m PyInstaller --clean lab.spec

# PyInstaller writes an extensionless executable on Linux/macOS, lab.exe on Win.
if [[ -f "$PROJECT_ROOT/dist/lab" ]]; then
    EXE="$PROJECT_ROOT/dist/lab"
elif [[ -f "$PROJECT_ROOT/dist/lab.exe" ]]; then
    EXE="$PROJECT_ROOT/dist/lab.exe"
else
    printf 'ERROR: build succeeded but no lab or lab.exe in dist/\n' >&2
    exit 1
fi

SIZE_BYTES=$(stat -c%s "$EXE" 2>/dev/null || stat -f%z "$EXE" 2>/dev/null || wc -c < "$EXE")
SIZE_MB=$(awk "BEGIN { printf \"%.1f\", $SIZE_BYTES / 1048576 }")
printf '\nBuilt: %s (%s MB)\n' "$EXE" "$SIZE_MB"

printf '\nSmoke test:\n'
"$EXE" --version

printf '\nReady to go. The exe writes its runtime state (runs/, logs/,\n'
printf 'reports/, config.json) next to itself. To put that elsewhere,\n'
printf 'set WICKEDVMSANDBOX_WORKDIR before running lab.\n'
