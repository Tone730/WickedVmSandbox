#!/usr/bin/env python3
"""Evidence intake for sandbox-lab (roadmap P1).

Nothing in this module runs, opens, or extracts a submitted file. It only
reads bytes to hash them, and records metadata (hash, size, name, time) in
small per-run JSON records under quotas and retention limits. The point is
that a submitted sample never gets executed or even copied by this tool —
if you need to run it, stage it read-only (see stage_iso_readonly) and hand
it to a VM the normal lab.py way.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

CHUNK = 1024 * 1024

# A run directory is only "recognized" (counted toward quota, eligible for
# pruning) if its name matches the run-id scheme record_submission mints:
# YYYYMMDD-HHMMSS-<12 hex> with an optional -N uniqueness suffix. Anything
# else that happens to sit under the evidence root (a stray folder, another
# tool's output) is neither counted nor deleted by quota enforcement.
_RUN_ID_RE = re.compile(r"^\d{8}-\d{6}-[0-9a-f]{12}(?:-\d+)?$")


class EvidenceError(RuntimeError):
    pass


def _nofollow_flag() -> int:
    # O_NOFOLLOW is POSIX-only; Windows has no direct equivalent in os.
    return getattr(os, "O_NOFOLLOW", 0)


def _write_new_file(path: Path, data: bytes) -> None:
    """Create *path* exclusively, refusing to follow a symlink planted at
    that location (O_EXCL alone already refuses an existing symlink on
    POSIX and Windows; O_NOFOLLOW is belt-and-braces where available)."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _nofollow_flag()
    fd = os.open(path, flags, 0o644)
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)


def _copy_new_file(source: Path, dest: Path) -> None:
    """Copy source -> dest, where dest must not already exist in any form
    (including as a broken symlink, which Path.exists() reports as absent
    but a plain copy would happily write through)."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _nofollow_flag()
    fd = os.open(dest, flags, 0o644)
    try:
        with os.fdopen(fd, "wb") as out, source.open("rb") as inp:
            shutil.copyfileobj(inp, out, CHUNK)
    except BaseException:
        dest.unlink(missing_ok=True)
        raise


def sha256_file(path: Path) -> str:
    """Hash a file's bytes without ever executing or parsing it."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(CHUNK)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


@dataclass(frozen=True)
class EvidenceConfig:
    root: Path
    max_total_bytes: int = 2 * 1024 * 1024 * 1024  # 2 GiB
    max_runs: int = 100

    def __post_init__(self) -> None:
        if isinstance(self.max_runs, bool) or not isinstance(self.max_runs, int) \
                or self.max_runs <= 0:
            raise ValueError(
                f"max_runs must be a positive integer, got {self.max_runs!r}")
        if isinstance(self.max_total_bytes, bool) \
                or not isinstance(self.max_total_bytes, int) \
                or self.max_total_bytes < 0:
            raise ValueError(
                f"max_total_bytes must be a non-negative integer, "
                f"got {self.max_total_bytes!r}")


class EvidenceStore:
    """Per-run evidence directories, quota- and retention-bounded.

    A "run" is one evidence record (a hash + metadata, a canary result) —
    never a copy of a submitted sample's bytes. Keeping the sample itself
    off the host disk by default is the point: record_submission only
    ever writes a small JSON record, not the file.
    """

    def __init__(self, config: EvidenceConfig):
        # Re-validate in case a config was mutated past the frozen guard.
        EvidenceConfig(root=config.root,
                       max_total_bytes=config.max_total_bytes,
                       max_runs=config.max_runs)
        self.config = config
        self.config.root.mkdir(parents=True, exist_ok=True)

    def record_submission(self, file_path: Path, note: str = "") -> dict:
        if not file_path.is_file():
            raise EvidenceError(f"No such file: {file_path}")
        digest = sha256_file(file_path)
        size = file_path.stat().st_size
        base_id = f"{datetime.now().strftime('%Y%m%d-%H%M%S')}-{digest[:12]}"
        # Same file recorded twice within one second must not collide and
        # silently overwrite the first record: claim the directory
        # exclusively, suffixing -2, -3, ... until one is free.
        run_id = base_id
        suffix = 1
        while True:
            try:
                (self.config.root / run_id).mkdir(parents=False, exist_ok=False)
                break
            except FileExistsError:
                suffix += 1
                run_id = f"{base_id}-{suffix}"
        record = {
            "run_id": run_id,
            "recorded_utc": datetime.now(timezone.utc).isoformat(),
            "original_name": file_path.name,
            "sha256": digest,
            "size_bytes": size,
            "note": note,
            "host_copy_made": False,
        }
        _write_new_file(
            self.config.root / run_id / "record.json",
            (json.dumps(record, indent=2) + "\n").encode("utf-8"),
        )
        removed = self.enforce_quota()
        # Report quota outcome on the record itself: with a tiny byte
        # quota the run just recorded can be the one pruned, and the
        # caller must be able to tell instead of assuming it persisted.
        record["pruned_run_ids"] = removed
        record["pruned_by_quota"] = run_id in removed
        return record

    def run_ids(self) -> list[str]:
        # Timestamp-prefixed run_ids sort lexicographically == chronologically.
        # Only recognized run dirs count; symlinks are never followed.
        try:
            entries = list(self.config.root.iterdir())
        except FileNotFoundError:
            return []
        return sorted(
            p.name for p in entries
            if _RUN_ID_RE.match(p.name) and p.is_dir() and not p.is_symlink()
        )

    def total_bytes(self) -> int:
        total = 0
        for run_id in self.run_ids():
            run_dir = self.config.root / run_id
            for dirpath, dirnames, filenames in os.walk(run_dir, followlinks=False):
                # Never descend into symlinked subdirectories.
                dirnames[:] = [
                    d for d in dirnames
                    if not (Path(dirpath) / d).is_symlink()
                ]
                for name in filenames:
                    path = Path(dirpath) / name
                    if path.is_symlink():
                        continue
                    try:
                        total += path.stat().st_size
                    except OSError:
                        continue
        return total

    def enforce_quota(self) -> list[str]:
        """Prune oldest runs until under max_runs and max_total_bytes."""
        EvidenceConfig(root=self.config.root,
                       max_total_bytes=self.config.max_total_bytes,
                       max_runs=self.config.max_runs)
        removed: list[str] = []
        ids = self.run_ids()
        while len(ids) > self.config.max_runs:
            removed.append(self._remove_run(ids.pop(0)))
        while ids and self.total_bytes() > self.config.max_total_bytes:
            removed.append(self._remove_run(ids.pop(0)))
        return removed

    def _remove_run(self, run_id: str) -> str:
        if not _RUN_ID_RE.match(run_id):
            raise EvidenceError(f"Refusing to remove unrecognized run dir: {run_id!r}")
        target = self.config.root / run_id
        if target.is_symlink():
            target.unlink()  # remove the link itself, never its target
        else:
            shutil.rmtree(target, ignore_errors=True)
        return run_id


def stage_iso_readonly(source: Path, staging_root: Path, name: str | None = None) -> Path:
    """Copy a file into a staging directory and mark it read-only.

    One-way by design: nothing here reads anything back out of a guest,
    and the destination is chmod'd read-only immediately after the copy
    so nothing — including a later run of this tool — can quietly
    rewrite it. Attach the staged file to a VM as a read-only optical
    drive via VBoxManage; never as a writable shared folder.

    The destination name is a plain basename: a name containing path
    separators (``../x``, ``sub/x``, ``C:\\x``) is refused outright rather
    than silently flattened, so a caller bug or hostile name can never
    stage a file outside the staging root.
    """
    if not source.is_file():
        raise EvidenceError(f"No such file: {source}")
    dest_name = name if name is not None else source.name
    if not isinstance(dest_name, str) or not dest_name \
            or dest_name in (".", "..") \
            or "/" in dest_name or "\\" in dest_name \
            or "\x00" in dest_name \
            or Path(dest_name).name != dest_name:
        raise EvidenceError(
            f"Staging name must be a plain file name, got {dest_name!r}")
    staging_root.mkdir(parents=True, exist_ok=True)
    root_resolved = staging_root.resolve()
    dest = root_resolved / dest_name
    if dest.parent != root_resolved:
        raise EvidenceError(f"Refusing to stage outside {root_resolved}: {dest_name!r}")
    if os.path.lexists(dest):
        # lexists, not exists: a broken symlink at dest must not be
        # written through to wherever it points.
        raise EvidenceError(f"{dest} already exists; pass --name or remove it first")
    _copy_new_file(source, dest)
    os.chmod(dest, stat.S_IREAD | (stat.S_IRGRP if hasattr(stat, "S_IRGRP") else 0))
    return dest


# The de-facto convention across AV vendors and malware-sample
# repositories for password-protecting a sample in transit -- not a
# secret, deliberately: the point is to stop automated scanners from
# detonating on the file in an email/cloud pipeline, not to hide it from
# the person who asked for it. See quarantine_file()'s docstring.
QUARANTINE_ZIP_PASSWORD = "infected"


def quarantine_file(source: Path, quarantine_root: Path, keep_original: bool = False,
                     zip_tool: str | None = None) -> dict:
    """Pull a suspicious file out of circulation the way malware analysts
    conventionally do (see e.g. the SANS ISC "Handling Malware Samples"
    diary and the de-facto "infected" zip-password convention used across
    AV vendors and malware-sample repos):

    - Append (never replace) a `.vir` extension -- not associated with any
      application, so it can't be double-clicked into running by accident,
      on Windows or otherwise.
    - Move it (by default) into a dedicated quarantine directory, away
      from Downloads/Desktop/wherever it landed.
    - Make it read-only.
    - If a zip/7z CLI is available, also wrap it in a password-protected
      ("infected") ZIP -- the convention exists specifically so the file
      can be moved around, attached to tickets, or synced to cloud storage
      without antivirus or mail/cloud scanners detonating on it in
      transit. Encryption is CLI-dependent: Python's stdlib `zipfile` can
      only *read* password-protected zips, not create them, so this is
      best-effort and openly degrades -- no encrypted copy is made if
      neither `zip` nor `7z` is on PATH, and the caller is told so rather
      than being handed a silent gap.

    Never executes, opens, or parses the file -- only hashes, renames,
    moves, and (optionally) shells out to an archiver CLI on it, mirroring
    stage_iso_readonly's "never touch the bytes except to copy them"
    posture.
    """
    if not source.is_file():
        raise EvidenceError(f"No such file: {source}")
    quarantine_root.mkdir(parents=True, exist_ok=True)
    digest = sha256_file(source)
    # Pick a destination name whose file, zip, and JSON sidecar are ALL
    # free (lexists: a planted symlink counts as taken). Sidecar/zip names
    # are derived from the ACTUAL destination name, so a collision-renamed
    # quarantine can never overwrite an earlier record or zip.
    candidates = [source.name + ".vir",
                  f"{source.name}.{digest[:8]}.vir"]
    candidates += [f"{source.name}.{digest[:8]}-{n}.vir" for n in range(2, 100)]
    dest: Path | None = None
    for candidate in candidates:
        trial = quarantine_root / candidate
        if not os.path.lexists(trial) \
                and not os.path.lexists(quarantine_root / (candidate + ".zip")) \
                and not os.path.lexists(quarantine_root / (candidate + ".json")):
            dest = trial
            break
    if dest is None:
        raise EvidenceError(
            f"No free quarantine name for {source.name!r} in {quarantine_root}")

    if keep_original:
        _copy_new_file(source, dest)
    else:
        shutil.move(str(source), str(dest))
    try:
        os.chmod(dest, stat.S_IREAD)
    except OSError:
        pass  # best-effort -- some filesystems/platforms don't support it

    zip_path: Path | None = None
    zip_tool_used: str | None = None
    resolved_tool = zip_tool or shutil.which("7z") or shutil.which("zip")
    if resolved_tool:
        zip_candidate = quarantine_root / (dest.name + ".zip")
        tool_name = Path(resolved_tool).stem.lower()
        if "7z" in tool_name:
            command = [resolved_tool, "a", "-tzip", f"-p{QUARANTINE_ZIP_PASSWORD}",
                       "-mem=ZipCrypto", str(zip_candidate), str(dest)]
        else:
            command = [resolved_tool, "-P", QUARANTINE_ZIP_PASSWORD, "-j",
                       str(zip_candidate), str(dest)]
        try:
            result = subprocess.run(command, check=False, capture_output=True,
                                     text=True, encoding="utf-8", errors="replace",
                                     shell=False, stdin=subprocess.DEVNULL,
                                     timeout=300)
            if result.returncode == 0 and zip_candidate.is_file() \
                    and not zip_candidate.is_symlink():
                zip_path = zip_candidate
                zip_tool_used = resolved_tool
            # else: archiver present but failed -- don't claim a zip that
            # doesn't exist (or that is a symlink to somewhere else).
        except (OSError, subprocess.SubprocessError):
            zip_path = None

    record = {
        "quarantined_utc": datetime.now(timezone.utc).isoformat(),
        "original_name": source.name,
        "original_path": str(source) if keep_original else None,
        "quarantined_path": str(dest),
        "sha256": digest,
        "size_bytes": dest.stat().st_size,
        "original_removed": not keep_original,
        "zip_path": str(zip_path) if zip_path else None,
        "zip_password": QUARANTINE_ZIP_PASSWORD if zip_path else None,
        "zip_tool_used": zip_tool_used,
    }
    # Exclusive, no-follow create: never write the record through a
    # symlink planted at the sidecar path.
    _write_new_file(
        quarantine_root / (dest.name + ".json"),
        (json.dumps(record, indent=2) + "\n").encode("utf-8"),
    )
    return record


def run_canary(store: EvidenceStore) -> dict:
    """A harmless, self-contained smoke test of the evidence pipeline.

    Writes a small text file with known content, hashes it through the
    exact same code path a real submission would use, and checks the
    result against hashlib computed independently. No network, no VM,
    no external binary involved — this proves record_submission, the
    run-id scheme, and quota enforcement work end to end, without ever
    downloading or running anything resembling malware to "test" it.
    """
    payload = b"sandbox-lab canary " + datetime.now(timezone.utc).isoformat().encode()
    with tempfile.NamedTemporaryFile(delete=False, suffix=".canary") as handle:
        handle.write(payload)
        tmp_path = Path(handle.name)
    try:
        expected = hashlib.sha256(payload).hexdigest()
        record = store.record_submission(tmp_path, note="canary")
        record["canary_passed"] = (
            record["sha256"] == expected and record["size_bytes"] == len(payload)
        )
        return record
    finally:
        tmp_path.unlink(missing_ok=True)
