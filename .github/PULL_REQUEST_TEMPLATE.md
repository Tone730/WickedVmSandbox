<!--
Thanks for the PR. A short template so this gets reviewed quickly.
Delete sections that don't apply.
-->

## Summary

<!-- One or two sentences on what this does and why. -->

## What changed

<!-- The visible-from-outside changes. New subcommands, new flags, new
     config keys, new output formats. Not an internal-refactor
     walkthrough. -->

## Why

<!-- The underlying problem. Link an issue if there is one. -->

Fixes # (issue number, or delete this line)

## Test plan

<!-- How you verified it. CI runs the full unittest suite on Ubuntu +
     Windows across Python 3.10 / 3.12 / 3.13 automatically, so you
     don't need to mirror that -- just say what you did locally. -->

- [ ] `python -m unittest discover -s tests` passes locally
- [ ] Smoke-tested at the CLI:
  <!-- The exact commands you ran, so a reviewer can rerun them. -->

## Checklist

- [ ] Runtime stays dependency-free (stdlib only in `.py` files outside
      `tests/` and `scripts/`)
- [ ] No code path auto-executes a sample without a flag
- [ ] No code path auto-sends bytes anywhere (hash lookups only, or
      opt-in)
- [ ] New subcommand? Updated menu + dispatch + help epilog + tests
      + CHANGELOG
- [ ] Docs updated (README / SECURITY.md / USER_GUIDE.md) where
      user-visible behavior changed
- [ ] CHANGELOG `## Unreleased` entry added for anything a user would
      notice
