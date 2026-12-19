# Quickstart

The condensed version. For the full picture, see README.md; for exact
VBoxManage flags and config fields, the module docstrings are the source of
truth.

## 1. Install prerequisites

- Python 3.10+ (nothing else -- this project has zero third-party
  dependencies; it's stdlib + the `VBoxManage` CLI).
- [VirtualBox](https://www.virtualbox.org/wiki/Downloads).

## 2. Run setup

```sh
python3 lab.py setup
```

This is safe to re-run any time -- it never overwrites an existing
`config.json`, only fills in what's missing. It will:
- check that `VBoxManage` is on PATH (and tell you what to do if it isn't)
- create `config.json` from `config.example.json` if you don't have one yet
- optionally ask for a [VirusTotal](https://www.virustotal.com/gui/join-us)
  API key (free tier) to enable `triage --vt-lookup` later -- skip this if
  you don't want it, you can add one any time
- create the `runs/`, `logs/`, `evidence/`, `staging/`, `reports/`,
  `captures/`, and `quarantine/` directories this project writes into

## 3. Create a base VM (one-time, in VirtualBox itself)

1. In VirtualBox, create a new VM (Windows 10, Windows 11, or Ubuntu --
   whatever you want to test software against) and install the OS normally.
2. Once it's booted and set up the way you want every disposable clone to
   start from, **take a snapshot named `clean`**. This is the state every
   `lab.py create` clones from.
3. Point `config.json` at it:
   ```json
   "base_vm": "YourVmName",
   "base_snapshot": "clean"
   ```
   Or, to support multiple OSes at once, add it under `base_images` (see
   `lab.py base-images`) and pick it later with `lab.py create NAME --os win11`.

## 4. Confirm it's wired up

```sh
python3 lab.py doctor
```

This checks VirtualBox, your base VM, and (once you have any VMs) their
isolation posture, and tells you plainly what's missing.

## 5. Go

```sh
python3 lab.py menu
```

An interactive, categorized walkthrough of every command -- the fastest way
to find what you need without memorizing flags. Or jump straight to:

```sh
python3 lab.py create test1          # clone a disposable VM (named SL-test1)
python3 lab.py start SL-test1 --gui  # boot it with a window
python3 lab.py triage somefile.exe   # static triage before you even touch the VM
python3 lab.py transfer-in somefile.exe SL-test1   # consent-gated host -> VM copy
python3 lab.py dashboard --open      # open the browser dashboard
python3 lab.py panic                 # kill switch: stop every lab VM, now
```

### Extra scanners (all opt-in, all independent)

`triage` already does static analysis (type / entropy / hashes / PE
overview / optional YARA) with no network and no execution. Three more
scanners layer on top — any combination works, each degrades gracefully
if it can't reach anything:

```sh
python3 lab.py triage somefile.exe --vt-lookup    # VirusTotal hash lookup (needs vt_api_key)
python3 lab.py triage somefile.exe --mb-lookup    # abuse.ch MalwareBazaar hash lookup (no key needed)
python3 lab.py triage somefile.exe --clamav       # local ClamAV scan (free, offline)
python3 lab.py triage somefile.exe --vt-lookup --mb-lookup --clamav   # all three
```

`--vt-lookup` and `--mb-lookup` send **only** the file's SHA-256 hash —
never the file itself. `--clamav` runs entirely locally via the `clamscan`
CLI (install with `apt install clamav` / `brew install clamav`); nothing
leaves your machine. See SECURITY.md for the full honest picture.

## Using it from Claude Desktop / Claude Code (optional)

See [MCP.md](MCP.md) to let an MCP-speaking assistant read this lab's status,
run triage, and check isolation posture directly -- without ever being able
to create, destroy, or start a VM itself.

## If something's wrong

`lab.py doctor` is the first thing to run. After that, `lab.py status` for a
one-screen live view, or `lab.py audit --limit 50` to see exactly what ran
and when.
