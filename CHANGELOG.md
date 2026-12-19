# Changelog

## 1.0.0 — unreleased

Finishing pass on top of the P0–P18 feature work (see `docs/ROADMAP.md`):

- Fixed the documented/menu CLI shapes that argparse used to reject:
  `lab.py create <name>` (positional name, `--name` still works),
  menu-driven `snapshot`/`restore <vm> <snapshot>`, and the global flags
  (`--dry-run`, `--no-color`, `--config`) after the subcommand, e.g.
  `lab.py status --no-color`. Conflicting positional + flag values are
  rejected instead of silently picking one.
- `lab.py --version`.
- CI workflow prepared (`.github/workflows/tests.yml`: full unit suite
  on Ubuntu + Windows, Python 3.10/3.12/3.13) -- to be added via the
  GitHub web editor, since the Muse GitHub App cannot create workflow
  files.
- `.gitignore` now covers every runtime directory the tool writes
  (`captures/`, `quarantine/`, `reports/`, generated `dashboard.html`,
  `*.pcap`/`*.vir`/`*.iso`), so a sample, capture, or report can't be
  committed by accident.
- `lab.ps1` forwards extra arguments for every command instead of
  silently dropping them on the no-argument ones.
- QUICKSTART's first-run commands now match the real CLI and the
  `SL-` prefix `create` adds.

## Before 1.0.0

- P18: dashboard redesign, MalwareBazaar + ClamAV triage scanners,
  terminal banner.
- P17: guided `setup` wizard, optional VirusTotal hash lookup, MCP server.
- P0–P16: VirtualBox linked-clone controller, network isolation profiles,
  anti-fingerprinting hardening, evidence intake/quarantine, static
  triage, CAPEv2 connector, audit log, panic kill switch, INetSim
  simulated-internet profile, HTML dashboard. Detail in
  `docs/ROADMAP.md`.
