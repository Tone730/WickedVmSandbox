# Install

Three ways to install WickedVmSandbox, in order of easiness.

- [Option 1 (easiest): download the prebuilt exe](#option-1-prebuilt-exe)
- [Option 2: run from source](#option-2-run-from-source)
- [Option 3: build your own exe from source](#option-3-build-your-own-exe)

After any option, you still need **VirtualBox** installed to actually
create / run VMs. Downloads: <https://www.virtualbox.org/wiki/Downloads>.
Everything *except* the VM-creation commands works without VirtualBox
(triage, check, dashboard, etc.) -- useful while you decide if this is
the right tool.

## Option 1: prebuilt exe

**Windows.** Go to the [Releases page](https://github.com/Tone730/WickedVmSandbox/releases)
and download `lab.exe` from the latest release. Put it in a folder you
want this project's data (runs/, logs/, reports/, config.json) to live
under -- say `C:\Users\<you>\sandbox-lab\`. That folder becomes your
working directory; nothing is installed system-wide.

```powershell
# One-time setup
cd C:\Users\<you>\sandbox-lab
.\lab.exe setup
.\lab.exe doctor
```

Then jump to the [Everyday use](#everyday-use) section below.

**Linux.** `lab-linux-x86_64` from the releases page:

```sh
chmod +x lab-linux-x86_64
mv lab-linux-x86_64 ~/bin/lab   # or wherever you keep binaries
cd ~/sandbox-lab-data
lab setup
```

**macOS.** `lab-macos-arm64` from the releases page. On first run macOS
Gatekeeper will refuse an unsigned binary -- allow it from System
Settings -> Privacy & Security after the first launch attempt.

### Where runtime state goes

The exe writes its runtime state (runs/, logs/, reports/, staging/,
config.json, ...) **next to the exe itself** by default. To put it
elsewhere, set the `WICKEDVMSANDBOX_WORKDIR` environment variable before
running:

```powershell
# PowerShell
$env:WICKEDVMSANDBOX_WORKDIR = "D:\sandbox-lab-data"
.\lab.exe setup
```

```sh
# bash / zsh
export WICKEDVMSANDBOX_WORKDIR=~/.local/share/sandbox-lab
lab setup
```

## Option 2: run from source

Requires **Python 3.10 or later**. No other dependencies -- this project
is stdlib-only at runtime.

```sh
git clone https://github.com/Tone730/WickedVmSandbox.git
cd WickedVmSandbox
python3 lab.py setup
python3 lab.py doctor
```

On Windows, substitute `python lab.py` or use the included PowerShell
wrapper `lab.ps1`:

```powershell
git clone https://github.com/Tone730/WickedVmSandbox.git
cd WickedVmSandbox
.\lab.ps1 setup
.\lab.ps1 doctor
```

Updating is just `git pull`.

## Option 3: build your own exe

If you want a self-contained exe but don't trust prebuilt binaries from
GitHub Releases, build your own in a few minutes.

Requires Python 3.10+. The build pulls in **PyInstaller** as a build-time
dependency (nothing in the runtime code changes -- PyInstaller only runs
at build time).

**Windows:**

```powershell
git clone https://github.com/Tone730/WickedVmSandbox.git
cd WickedVmSandbox
.\scripts\build-exe.ps1
# -> dist\lab.exe
```

**Linux/macOS:**

```sh
git clone https://github.com/Tone730/WickedVmSandbox.git
cd WickedVmSandbox
./scripts/build-exe.sh
# -> dist/lab
```

The script installs PyInstaller to your user site if it isn't already
there, cleans `dist/` and `build/`, runs PyInstaller against `lab.spec`,
and smoke-tests the result with `--version`.

## Everyday use

Once `lab.exe setup` has run and `lab.exe doctor` reports VirtualBox is
findable:

1. In VirtualBox GUI, create a base VM (Windows 10/11 or Ubuntu),
   install the OS, take a snapshot named `clean`. **Do this once per OS
   you want to test against.**
2. Point `config.json` at it: `"base_vm": "YourVmName", "base_snapshot": "clean"`.
3. Test a file:
   ```
   lab.exe check  C:\Downloads\something.exe      # no VM, no execution
   lab.exe run    C:\Downloads\something.exe      # clone + attach + GUI
   lab.exe triage C:\Downloads\something.exe --all-scanners --html
   lab.exe panic                                  # kill-switch for every lab VM
   ```
4. For an interactive menu instead of memorizing commands: `lab.exe menu`.

Full walkthrough: [docs/USER_GUIDE.md](docs/USER_GUIDE.md).

Security read-me-first: [SECURITY.md](SECURITY.md).

## Upgrading

- **Exe**: download the new `lab.exe` from Releases, replace the old
  one. Your config.json / runs/ / reports/ stay put, they live next to
  the exe.
- **Source**: `git pull` in the clone.

## Uninstalling

- **Exe**: delete the exe. If you no longer want the lab data, delete
  the `runs/`, `logs/`, `reports/`, `evidence/`, etc. folders next to it.
- **Source**: `rm -rf WickedVmSandbox`.
- **VirtualBox VMs**: `lab.exe gc --yes` deletes every lab VM older than
  the retention window; `lab.exe list` + `destroy` by name does one at
  a time. The base VM you created yourself in VirtualBox GUI is never
  touched by any of this -- delete it from the VirtualBox GUI if you
  want it gone.
