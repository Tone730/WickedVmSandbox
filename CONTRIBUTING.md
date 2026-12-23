# Contributing to WickedVmSandbox

Thanks for wanting to help. This doc covers the things worth knowing
before you open a PR.

## Project ground rules

The project has three hard constraints the codebase is organised around.
A change that breaks any of them won't merge:

1. **Dependency-free at runtime.** `lab.py` and its modules use only
   the Python standard library. PyInstaller and PyYAML (if ever needed)
   are *build-time* / *test-time* dependencies, never runtime ones.
   This is what lets the project ship as a single standalone exe.
2. **Nothing executes a sample by default.** Any code path that could
   detonate untrusted bytes needs an explicit flag (and ideally a
   confirmation prompt). Static triage, hashing, YARA scanning, and
   the sinkhole are the only things the sandbox does to a sample
   without a user saying "run it."
3. **Nothing leaves the machine unless the user asked.** Hash lookups
   (VT, MalwareBazaar) send only the SHA-256, never the file. CAPE
   submissions send the sample bytes only when explicitly invoked.
   Add network calls? Document what leaves and when, and make it
   opt-in by default.

Read [SECURITY.md](SECURITY.md) first if you're changing anything
isolation-related.

## Getting set up

You need **Python 3.10 or later**, and nothing else:

```sh
git clone https://github.com/Tone730/WickedVmSandbox.git
cd WickedVmSandbox
python3 lab.py --version
```

Running the test suite:

```sh
# From the project root.
python3 -I -m unittest discover -s tests

# Or a single file:
python3 -I -m unittest discover -s tests -p "test_triage.py" -v
```

The `-I` (isolated mode) flag strips user-site + current-directory from
`sys.path`, which matches the exact behavior CI uses. Pass **no** `-p`
to run everything.

### Optional dev dependencies

If you're working on something that needs them:

```sh
pip install -r requirements-dev.txt
```

- **`pyinstaller`** — only needed if you're building the standalone
  exe locally (`./scripts/build-exe.sh` or `.ps1`). The runtime code
  doesn't import it.
- **`yara-python`** — only needed if you want to compile the bundled
  YARA rules in the test suite. The actual scanning uses the `yara`
  CLI at runtime, not the Python binding.

Everything in `requirements-dev.txt` is optional; the project works
without any of it.

## Making changes

### Before you push

Run the suite:

```sh
python3 -I -m unittest discover -s tests
```

CI runs this on Ubuntu + Windows across Python 3.10 / 3.12 / 3.13 on
every PR. **Please avoid Python 3.12+ features in production code** —
f-strings with backslashes in `{…}` expressions, `type` statements,
PEP 695 generics, etc. If you need one, guard it behind a version
check.

Smoke-test the CLI shape:

```sh
python3 lab.py --dry-run create plan-check --base-vm UbuntuBase --snapshot clean
python3 lab.py status --no-color
```

### Writing tests

New modules go under `tests/test_<module>.py`. Keep them:

- **Stdlib-only** — `unittest`, `unittest.mock`, `tempfile`,
  `pathlib`. No pytest fixtures.
- **Fast** — the full suite runs in under 4 seconds. Mock the
  filesystem, mock subprocess, mock `urllib`.
- **Self-contained** — a test file should set up and tear down its
  own `tempfile.TemporaryDirectory()`; never hard-code `/tmp/foo` or
  assume CWD.
- **Platform-portable** — avoid shell escapes, path separators, or
  symlinks that behave differently on Windows.

### Commit style

Short imperative subject + what and why in the body. No strict format
beyond that. The CHANGELOG under "Unreleased" is where user-visible
changes go — prepend a bullet there if your change ships behaviour
someone would notice.

### PR size

Small is better than big. PRs that touch a single module are easy to
review; PRs that touch ten aren't. If your work splits cleanly into
pieces, split it — a stack of three small PRs lands faster than one
mega-PR that's held up by any one of its pieces.

## Adding a subcommand

Full checklist:

1. Add the `cmd_<name>` function in `lab.py`.
2. Add the `sub.add_parser("<name>", ...)` block in `build_parser`.
3. Add the dispatch branch in `main()`.
4. Add a menu entry in `cmd_menu` if it's user-facing.
5. Add a `lab.ps1` switch case if it's a VM-management command.
6. Add tests in `tests/test_lab.py` under a new `Cmd<Name>Tests` class.
7. If the project has shell completions (`scripts/sandbox-lab.*-completion`),
   add the name to each — the drift test will fail otherwise.
8. Update the `--version` help text's categorized list in the epilog.
9. CHANGELOG entry under `## Unreleased`.

## Reporting a security issue

**Please don't open a public issue for vulnerability reports.** Email
the maintainer (listed on the GitHub profile) or use GitHub's "Report
a vulnerability" private advisory flow on the Security tab. We'll
confirm receipt within 7 days and coordinate disclosure.

For bugs that aren't security-sensitive, open a regular GitHub issue
using the bug-report template.

## Questions

For how-to-use questions, start with [docs/USER_GUIDE.md](docs/USER_GUIDE.md)
and [docs/QUICKSTART.md](docs/QUICKSTART.md). If those don't cover
what you need, open an issue with the "question" label.
