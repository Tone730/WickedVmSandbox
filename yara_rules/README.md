# sandbox-lab default YARA rules

A small, conservative starter ruleset so `lab.py triage --yara-rules yara_rules/`
(or `lab.py check` when it finds this folder) does something useful out of
the box — rather than reporting "YARA installed but no rules given."

These rules are entirely **detection patterns** (public byte signatures and
known-bad strings) — they contain no malware, no payloads, no evasion
tradecraft. They catch some of the obvious and well-documented things:

- `sandbox_lab_packers.yar` — common packer section names (UPX, ASPack,
  MPRESS, MEW, PEtite, FSG, Themida/VMProtect markers). Matches are a
  signal, not a verdict — many legitimate installers are also packed.
- `sandbox_lab_suspicious_strings.yar` — launch stubs seen in real-world
  droppers and loaders: `powershell -enc`, `cmd.exe /c` + download/pipe
  patterns, `mshta` + HTTP URLs, `regsvr32 /s /u /i:http`, `rundll32`
  + `javascript:`, Base64-encoded MZ header (`TVqQ`-prefixed payloads).
- `sandbox_lab_office_macros.yar` — classic VBA macro red flags
  (Auto_Open / AutoOpen / Workbook_Open combined with Shell, WScript,
  CreateObject, or URLDownloadToFile). Same shape as the detection.py
  macro heuristic; redundant with it on purpose so a user running YARA
  directly still sees them.

What this is **not**: a comprehensive ruleset. It's ~15 rules intended as
scaffolding. For real coverage, point `--yara-rules` at a community
ruleset you trust — Florian Roth's signature-base
(<https://github.com/Neo23x0/signature-base>), YARA-Rules
(<https://github.com/Yara-Rules/rules>), or your own.

Hits from any rule here are **context for a human to weigh**, not a
verdict. The static triage pipeline handles sample bytes read-only and
never executes them; see SECURITY.md for the full picture.
