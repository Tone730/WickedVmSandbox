#!/usr/bin/env python3
"""Named argument presets for sandbox-lab.

A profile is a saved bundle of arguments for the commands that have a
lot of them -- typically ``create`` and ``run``. For an analyst who
repeatedly runs "2-CPU, 4GB, isolated-intnet, tripwire=L2, record,
memdump" this turns a 40-character command line into
``lab.py profile use ransomware-basic``.

The store is a single JSON file at ``<ROOT>/profiles.json`` with the
shape ``{"profiles": {"<name>": {"description": "...", "args":
["--cpus", "2", ...]}}}``. Deliberately simple: we do NOT try to
validate the args against the parser at save time (the parser changes,
and a saved profile should still let the user see what it contains
even if a flag was renamed). Validation happens at ``use`` time when
the args are actually parsed.

Names are restricted to letters/digits/hyphens/underscores -- same
safety as VM names -- so a profile name can never get interpreted as
a shell argument elsewhere.
"""
from __future__ import annotations

import json
import re
from pathlib import Path


PROFILE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")


class ProfileError(RuntimeError):
    pass


def _validate_name(name: str) -> None:
    if not isinstance(name, str) or not PROFILE_NAME_RE.match(name):
        raise ProfileError(
            f"profile name {name!r} must be 1-64 chars of letters, "
            "digits, hyphens or underscores, starting with a "
            "letter or digit.")


def load_store(store_path: Path) -> dict:
    """Load the profiles store. Returns an empty-but-valid store if
    the file doesn't exist yet. Raises ProfileError on corrupt JSON so
    the caller can surface the path to the user."""
    store_path = Path(store_path)
    if not store_path.is_file():
        return {"profiles": {}}
    try:
        text = store_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ProfileError(f"could not read {store_path}: {exc}") from None
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ProfileError(
            f"{store_path} is not valid JSON: {exc}") from None
    if not isinstance(data, dict) or "profiles" not in data \
            or not isinstance(data["profiles"], dict):
        raise ProfileError(
            f"{store_path} is not a valid profiles store (missing "
            "'profiles' object)")
    return data


def save_store(store_path: Path, store: dict) -> None:
    """Write the store atomically (temp file + rename) so a crash
    mid-write can't leave a half-written JSON file in place."""
    store_path = Path(store_path)
    store_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = store_path.with_suffix(store_path.suffix + ".tmp")
    tmp.write_text(
        json.dumps(store, indent=2, sort_keys=True) + "\n",
        encoding="utf-8")
    tmp.replace(store_path)


def save_profile(store_path: Path, name: str, args: list,
                 description: str | None = None,
                 overwrite: bool = False) -> dict:
    """Save a profile with the given args. Refuses to overwrite an
    existing profile unless overwrite=True, so an ambiguous save can't
    silently clobber a careful user's preset."""
    _validate_name(name)
    if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
        raise ProfileError(
            f"args must be a list of strings, got {type(args).__name__}")
    if description is not None and not isinstance(description, str):
        raise ProfileError(
            f"description must be a string, got {type(description).__name__}")
    store = load_store(store_path)
    if name in store["profiles"] and not overwrite:
        raise ProfileError(
            f"profile {name!r} already exists; use --overwrite to replace it.")
    entry = {"args": list(args)}
    if description:
        entry["description"] = description
    store["profiles"][name] = entry
    save_store(store_path, store)
    return entry


def get_profile(store_path: Path, name: str) -> dict:
    """Load a single profile by name. Raises ProfileError if not found."""
    _validate_name(name)
    store = load_store(store_path)
    if name not in store["profiles"]:
        raise ProfileError(
            f"profile {name!r} not found; "
            f"existing: {sorted(store['profiles']) or ['(none)']}")
    return store["profiles"][name]


def list_profiles(store_path: Path) -> list[dict]:
    """Return all profiles as a list of {name, description, args} dicts,
    sorted by name."""
    store = load_store(store_path)
    entries: list[dict] = []
    for name in sorted(store["profiles"]):
        entry = store["profiles"][name]
        entries.append({
            "name": name,
            "description": entry.get("description", ""),
            "args": entry.get("args", []),
        })
    return entries


def delete_profile(store_path: Path, name: str) -> bool:
    """Delete a profile by name. Returns True if deleted, False if it
    didn't exist (no-op, not an error -- "delete idempotent" is less
    friction than raising)."""
    _validate_name(name)
    store = load_store(store_path)
    if name not in store["profiles"]:
        return False
    del store["profiles"][name]
    save_store(store_path, store)
    return True


def resolve_args(store_path: Path, name: str, extra_args: list) -> list:
    """Load a profile and append the caller's extra args. Extra args
    come LAST so they override the profile's defaults (argparse's
    last-wins rule for the same flag). This is what ``lab.py profile
    use <name> -- [extra args]`` is built on."""
    profile = get_profile(store_path, name)
    if not isinstance(extra_args, list):
        raise ProfileError("extra_args must be a list")
    return list(profile["args"]) + list(extra_args)
