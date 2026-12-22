# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller spec for WickedVmSandbox.

Builds a single-file standalone executable that bundles Python + the full
sandbox-lab project. End users don't need Python installed.

Usage (platform-specific build scripts drive this):
    pyinstaller --clean lab.spec

Output: dist/lab (Linux/macOS) or dist/lab.exe (Windows).

Design notes
------------
- lab.py is a pure-stdlib argparse CLI, so there are no third-party runtime
  dependencies to bundle. The hidden-imports list below is only for the
  project's own internal modules that lab.py loads lazily (e.g. mcp_server
  is `import mcp_server` inside main() to avoid a cycle, so static analysis
  can miss it).
- Data files: yara_rules/, docs/ and lab.ps1 ship with the exe so a fresh
  download has the starter YARA ruleset and documentation right there.
- Runtime data path: PyInstaller unpacks data files into sys._MEIPASS at
  startup. lab.py's own ROOT = Path(__file__).resolve().parent points at
  that temp dir in a single-file build, which is correct for READ-ONLY
  bundled assets. Runtime state (runs/, logs/, evidence/, reports/,
  staging/, config.json) must stay next to the EXE, not inside the temp
  bundle -- see WICKEDVMSANDBOX_WORKDIR in lab.py.
"""
from pathlib import Path
import os

HERE = Path(os.environ.get("PYI_SPEC_DIR") or ".").resolve()

# Project source files and read-only bundled assets.
# docs/ and yara_rules/ ship as data because the CLI references them at
# runtime (docs/USER_GUIDE.md via `lab.py guide`, yara_rules/ as the
# default YARA bundle when --yara-rules is not given).
datas = []
for data_dir in ("docs", "yara_rules", "scripts"):
    src = HERE / data_dir
    if src.is_dir():
        datas.append((str(src), data_dir))
for data_file in ("README.md", "SECURITY.md", "CHANGELOG.md", "LICENSE",
                  "config.example.json", "lab.ps1"):
    f = HERE / data_file
    if f.is_file():
        datas.append((str(f), "."))

# Project's own modules lab.py imports. These are already top-level
# imports, so PyInstaller finds them, but listing them here is defense in
# depth -- a stray lazy import elsewhere in the codebase won't silently
# strip something.
hiddenimports = [
    "audit", "cape_client", "carve", "clamav_scan", "dashboard_html",
    "detection", "detection_gen", "evidence", "guest_monitor",
    "hardening", "ioc_export", "iso9660_writer", "malware_bazaar",
    "mcp_server", "network_profiles", "notify", "pcap_summary",
    "protection", "report_html", "report_style", "report_summary",
    "sinkhole", "triage", "triage_html", "verdict", "vt_lookup",
    "web_panel",
]
# Filter to only the ones that actually exist in this tree -- older tags
# won't have every module, and we want the spec to work across them too.
hiddenimports = [m for m in hiddenimports if (HERE / f"{m}.py").is_file()]

a = Analysis(
    ["lab.py"],
    pathex=[str(HERE)],
    binaries=[],
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[
        # Nothing from these needs to come along for a CLI tool, and
        # excluding them shaves several MB off the final exe.
        "tkinter", "IPython", "notebook", "pytest", "sphinx",
        "setuptools", "pip",
    ],
    noarchive=False,
    optimize=0,
)

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="lab",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,          # Users triage packed binaries; shipping a packed
                        # binary ourselves would be user-hostile.
    upx_exclude=[],
    runtime_tmpdir=None,
    console=True,       # CLI tool -- always run in a console window.
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
