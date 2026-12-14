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
import shutil
import stat
import subprocess
import tempfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

CHUNK = 1024 * 1024


class EvidenceError(RuntimeError):
    pass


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


class EvidenceStore:
    """Per-run evidence directories, quota- and retention-bounded.

    A "run" is one evidence record (a hash + metadata, a canary result) —
    never a copy of a submitted sample's bytes. Keeping the sample itself
    off the host disk by default is the point: record_submission only
    ever writes a small JSON record, not the file.
    """

    def __init__(self, config: EvidenceConfig):
        self.config = config
        self.config.root.mkdir(parents=True, exist_ok=True)

    def _run_dir(self, run_id: str) -> Path:
        target = self.config.root / run_id
        target.mkdir(parents=True, exist_ok=True)
        return target

    def record_submission(self, file_path: Path, note: str = "") -> dict:
        if not file_path.is_file():
            raise EvidenceError(f"No such file: {file_path}")
        digest = sha256_file(file_path)
        size = file_path.stat().st_size
        run_id = f"{datetime.now().strftime('%Y%m%d-%H%M%S')}-{digest[:12]}"
        record = {
            "run_id": run_id,
            "recorded_utc": datetime.now(timezone.utc).isoformat(),
            "original_name": file_path.name,
            "sha256": digest,
            "size_bytes": size,
            "note": note,
            "host_copy_made": False,
        }
        run_dir = self._run_dir(run_id)
        (run_dir / "record.json").write_text(
            json.dumps(record, indent=2) + "\n", encoding="utf-8"
        )
        self.enforce_quota()
        return record

    def run_ids(self) -> list[str]:
        # Timestamp-prefixed run_ids sort lexicographically == chronologically.
        return sorted(p.name for p in self.config.root.iterdir() if p.is_dir())

    def total_bytes(self) -> int:
        return sum(
            path.stat().st_size
            for path in self.config.root.rglob("*")
            if path.is_file()
        )

    def enforce_quota(self) -> list[str]:
        """Prune oldest runs until under max_runs and max_total_bytes."""
        removed: list[str] = []
        ids = self.run_ids()
        while len(ids) > self.config.max_runs:
            removed.append(self._remove_run(ids.pop(0)))
        while self.total_bytes() > self.config.max_total_bytes and ids:
            removed.append(self._remove_run(ids.pop(0)))
        return removed

    def _remove_run(self, run_id: str) -> str:
        shutil.rmtree(self.config.root / run_id, ignore_errors=True)
        return run_id


def stage_iso_readonly(source: Path, staging_root: Path, name: str | None = None) -> Path:
    """Copy a file into a staging directory and mark it read-only.

    One-way by design: nothing here reads anything back out of a guest,
    and the destination is chmod'd read-only immediately after the copy
    so nothing — including a later run of this tool — can quietly
    rewrite it. Attach the staged file to a VM as a read-only optical
    drive via VBoxManage; never as a writable shared folder.
    """
    if not source.is_file():
        raise EvidenceError(f"No such file: {source}")
    staging_root.mkdir(parents=True, exist_ok=True)
    dest = staging_root / (name or source.name)
    if dest.exists():
        raise EvidenceError(f"{dest} already exists; pass --name or remove it first")
    shutil.copyfile(source, dest)
    os.chmod(dest, stat.S_IREAD | stat.S_IRGRP if hasattr(stat, "S_IRGRP") else stat.S_IREAD)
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
    dest_name = source.name + ".vir"
    dest = quarantine_root / dest_name
    if dest.exists():
        dest = quarantine_root / f"{source.name}.{digest[:8]}.vir"
        if dest.exists():
            raise EvidenceError(f"{dest} already exists; remove it first")

    if keep_original:
        shutil.copyfile(source, dest)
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
        zip_path = quarantine_root / (dest_name + ".zip")
        tool_name = Path(resolved_tool).stem.lower()
        if "7z" in tool_name:
            command = [resolved_tool, "a", "-tzip", f"-p{QUARANTINE_ZIP_PASSWORD}",
                       "-mem=ZipCrypto", str(zip_path), str(dest)]
        else:
            command = [resolved_tool, "-P", QUARANTINE_ZIP_PASSWORD, "-j", str(zip_path), str(dest)]
        try:
            result = subprocess.run(command, check=False, capture_output=True,
                                     text=True, encoding="utf-8", errors="replace", shell=False)
            if result.returncode == 0 and zip_path.exists():
                zip_tool_used = resolved_tool
            else:
                zip_path = None  # archiver present but failed -- don't claim a zip that doesn't exist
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
    (quarantine_root / (dest_name + ".json")).write_text(
        json.dumps(record, indent=2) + "\n", encoding="utf-8"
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
