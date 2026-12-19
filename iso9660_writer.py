#!/usr/bin/env python3
"""Dependency-free ISO 9660 + Joliet image writer for sandbox-lab.

This writes a genuine, mountable CD image (ECMA-119 / ISO 9660 primary
volume descriptor, a Joliet supplementary volume descriptor with UCS-2
escape sequences, L/M path tables for both trees, root directory records
for both trees, and file extents padded to 2048-byte sectors) using only
the standard library. The point is to hand a sample to a VirtualBox guest
as a read-only optical drive: the guest sees the sample under its original
(long) filename via Joliet, while plain ISO 9660 readers see unique 8.3
names for the same extents.

Scope, deliberately: a single directory level (everything lives in the
root). That is all a sample-delivery disc needs, and it keeps the writer
small enough to audit. Files are streamed from disk, never loaded whole
(except ``bytes`` inputs, which the caller already holds), and nothing
here executes, unpacks, or parses the files being written -- it only
copies their bytes into extents, the same posture as evidence.py.

API
---
build_iso(files, output_path, volume_label="SANDBOX_SAMPLE") -> Path
    ``files`` is an iterable of ``(arcname, source)`` pairs (a mapping of
    arcname -> source is also accepted). ``source`` is either a path
    (``str``/``os.PathLike``) to a regular file on disk, or the file's
    contents as ``bytes``/``bytearray``/``memoryview``. ``arcname`` is the
    name the file carries inside the image; it must be a plain filename
    (no ``/`` or ``\\`` -- root level only). Long names are preserved in
    the Joliet tree (truncated to fit Joliet's 64-character identifier
    limit, preserving the extension, if absurdly long) and mangled to
    unique 8.3 names in the ISO 9660 tree.

build_sample_iso(sample_path, output_path, extra_text_files=None,
                 volume_label="SANDBOX_SAMPLE") -> Path
    Convenience wrapper: the sample under its original filename, a
    README.TXT manifest (sample name, size, SHA-256, and a warning not to
    run it outside the VM), plus any ``extra_text_files`` mapping of
    arcname -> str/bytes.

Safety: the output path is refused if it is a symlink (never followed),
and refused if it resolves to one of the source files. The image is
written to a temporary file in the output directory and moved into place
only once complete, so a failure never leaves a half-written .iso where
a good one was expected.
"""
from __future__ import annotations

import hashlib
import os
import re
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import BinaryIO, Iterable, Mapping, Union

SECTOR_SIZE = 2048

# Layout (sector numbers). 0-15 system area, then descriptors, path
# tables, the two root directories, then file extents.
_PVD_SECTOR = 16
_SVD_SECTOR = 17
_TERMINATOR_SECTOR = 18
_FIRST_PATH_TABLE_SECTOR = 19  # L(iso), M(iso), L(joliet), M(joliet)

# Joliet file identifiers are at most 128 bytes of UCS-2 = 64 chars,
# including the ";1" version suffix we append.
_JOLIET_MAX_NAME_CHARS = 62

SourceLike = Union[str, os.PathLike, bytes, bytearray, memoryview]


class IsoWriteError(ValueError):
    """Raised for unusable input (bad arcname, missing source, symlink
    output, ...). Subclasses ValueError so callers can catch either."""


# --------------------------------------------------------------------------
# Low-level ECMA-119 field encodings
# --------------------------------------------------------------------------

def _both16(value: int) -> bytes:
    return value.to_bytes(2, "little") + value.to_bytes(2, "big")


def _both32(value: int) -> bytes:
    return value.to_bytes(4, "little") + value.to_bytes(4, "big")


def _dir_record(extent: int, size: int, when: datetime, is_dir: bool,
                identifier: bytes) -> bytes:
    """One directory record. ``identifier`` is already encoded (ASCII for
    ISO 9660, UTF-16BE for Joliet, b'\\x00'/b'\\x01' for '.'/'..')."""
    record = bytearray()
    record.append(0)  # length, patched below
    record.append(0)  # extended attribute record length
    record += _both32(extent)
    record += _both32(size)
    record += bytes([
        max(0, min(255, when.year - 1900)), when.month, when.day,
        when.hour, when.minute, when.second, 0,  # 0 = GMT
    ])
    record.append(2 if is_dir else 0)  # file flags
    record.append(0)  # file unit size (no interleaving)
    record.append(0)  # interleave gap size
    record += _both16(1)  # volume sequence number
    record.append(len(identifier))
    record += identifier
    if len(identifier) % 2 == 0:
        record.append(0)  # padding to even length
    if len(record) > 255:
        raise IsoWriteError("directory record too long (filename too long)")
    record[0] = len(record)
    return bytes(record)


def _pack_directory(records: list[bytes]) -> bytes:
    """Join directory records into whole sectors; a record never crosses
    a sector boundary (the rest of the sector is zero padding)."""
    out = bytearray()
    for record in records:
        offset_in_sector = len(out) % SECTOR_SIZE
        if offset_in_sector + len(record) > SECTOR_SIZE:
            out += b"\x00" * (SECTOR_SIZE - offset_in_sector)
        out += record
    if len(out) % SECTOR_SIZE:
        out += b"\x00" * (SECTOR_SIZE - len(out) % SECTOR_SIZE)
    return bytes(out) or b"\x00" * SECTOR_SIZE


def _path_table(root_extent: int, byteorder: str) -> bytes:
    """Path table for a disc whose only directory is the root."""
    table = bytearray()
    table.append(1)  # length of directory identifier
    table.append(0)  # extended attribute record length
    table += root_extent.to_bytes(4, byteorder)  # type: ignore[arg-type]
    table += (1).to_bytes(2, byteorder)  # parent directory number  # type: ignore[arg-type]
    table.append(0)  # root identifier
    table.append(0)  # padding (identifier length is odd)
    return bytes(table)


def _volume_datetime(when: datetime) -> bytes:
    text = when.strftime("%Y%m%d%H%M%S") + "00"  # hundredths
    return text.encode("ascii") + b"\x00"  # 0 = GMT


_UNSPECIFIED_DATETIME = b"0" * 16 + b"\x00"


def _iso_text(text: str, length: int) -> bytes:
    """Fixed-length ISO 9660 a/d-character field, space padded."""
    cleaned = re.sub(r"[^A-Z0-9_ ]", "_", text.upper())[:length]
    return cleaned.ljust(length).encode("ascii")


def _joliet_text(text: str, length: int) -> bytes:
    """Fixed-length Joliet field: UTF-16BE, space (U+0020) padded."""
    chars = text[: length // 2]
    encoded = chars.encode("utf-16-be", errors="replace")
    padded = encoded + b"\x00\x20" * ((length - len(encoded)) // 2)
    # Odd-length fields (the 37-byte copyright/abstract/bibliographic
    # identifiers) get one trailing zero byte to reach full length.
    return padded + b"\x00" * (length - len(padded))


def _volume_descriptor(descriptor_type: int, *, joliet: bool,
                       volume_label: str, volume_sectors: int,
                       path_table_size: int, l_table_sector: int,
                       m_table_sector: int, root_record: bytes,
                       when: datetime) -> bytes:
    text = _joliet_text if joliet else _iso_text
    desc = bytearray()
    desc.append(descriptor_type)
    desc += b"CD001"
    desc.append(1)  # descriptor version
    desc.append(0)  # unused
    desc += text("WICKEDVM", 32)  # system identifier
    desc += text(volume_label, 32)  # volume identifier
    desc += b"\x00" * 8  # unused
    desc += _both32(volume_sectors)  # volume space size
    if joliet:
        # Escape sequences field: %/E = UCS-2 level 3 (Joliet).
        desc += b"%/E" + b"\x00" * 29
    else:
        desc += b"\x00" * 32  # unused
    desc += _both16(1)  # volume set size
    desc += _both16(1)  # volume sequence number
    desc += _both16(SECTOR_SIZE)  # logical block size
    desc += _both32(path_table_size)
    desc += l_table_sector.to_bytes(4, "little")
    desc += (0).to_bytes(4, "little")  # optional L path table
    desc += m_table_sector.to_bytes(4, "big")
    desc += (0).to_bytes(4, "big")  # optional M path table
    assert len(root_record) == 34
    desc += root_record
    desc += text(volume_label, 128)  # volume set identifier
    desc += text("WICKED VM SANDBOX", 128)  # publisher
    desc += text("WICKED VM SANDBOX", 128)  # data preparer
    desc += text("WICKED VM SANDBOX", 128)  # application
    desc += text("", 37)  # copyright file
    desc += text("", 37)  # abstract file
    desc += text("", 37)  # bibliographic file
    desc += _volume_datetime(when)  # creation
    desc += _volume_datetime(when)  # modification
    desc += _UNSPECIFIED_DATETIME  # expiration
    desc += _volume_datetime(when)  # effective
    desc.append(1)  # file structure version
    desc.append(0)  # reserved
    desc += b"\x00" * 512  # application use
    desc += b"\x00" * 653  # reserved
    assert len(desc) == SECTOR_SIZE, len(desc)
    return bytes(desc)


# --------------------------------------------------------------------------
# Filename handling
# --------------------------------------------------------------------------

def _validate_arcname(arcname: str) -> str:
    if not isinstance(arcname, str) or not arcname:
        raise IsoWriteError(f"arcname must be a non-empty string: {arcname!r}")
    if "/" in arcname or "\\" in arcname:
        raise IsoWriteError(
            f"arcname {arcname!r} contains a path separator; "
            "this writer is root-directory only"
        )
    if arcname in (".", "..") or "\x00" in arcname:
        raise IsoWriteError(f"invalid arcname: {arcname!r}")
    return arcname


def _split_ext(name: str) -> tuple[str, str]:
    stem, dot, ext = name.rpartition(".")
    if not dot or not stem:
        return name, ""
    return stem, ext


def _joliet_name(arcname: str, taken: set[str]) -> str:
    """Name for the Joliet tree: the original, truncated only if it
    exceeds Joliet's identifier limit, uniquified case-insensitively."""
    name = arcname
    if len(name) > _JOLIET_MAX_NAME_CHARS:
        stem, ext = _split_ext(name)
        if ext and len(ext) <= 10:
            keep = _JOLIET_MAX_NAME_CHARS - len(ext) - 1
            name = stem[:keep] + "." + ext
        else:
            name = name[:_JOLIET_MAX_NAME_CHARS]
    candidate, counter = name, 1
    while candidate.casefold() in taken:
        stem, ext = _split_ext(name)
        suffix = f"_{counter}"
        trimmed = stem[: _JOLIET_MAX_NAME_CHARS - len(suffix) - (len(ext) + 1 if ext else 0)]
        candidate = trimmed + suffix + ("." + ext if ext else "")
        counter += 1
    taken.add(candidate.casefold())
    return candidate


def _iso83_name(arcname: str, taken: set[str]) -> str:
    """Unique 8.3 name (without the ';1' version) for the ISO tree."""
    stem, ext = _split_ext(arcname)
    clean = lambda s: re.sub(r"[^A-Z0-9_]", "_", s.upper())  # noqa: E731
    stem, ext = clean(stem) or "FILE", clean(ext)[:3]
    candidate = stem[:8] + ("." + ext if ext else "")
    counter = 1
    while candidate in taken:
        suffix = f"_{counter}"
        candidate = stem[: 8 - len(suffix)] + suffix + ("." + ext if ext else "")
        counter += 1
    taken.add(candidate)
    return candidate


# --------------------------------------------------------------------------
# File entries
# --------------------------------------------------------------------------

class _Entry:
    __slots__ = ("arcname", "joliet_name", "iso_name", "size",
                 "source_path", "data", "extent")

    def __init__(self, arcname: str, source: SourceLike):
        self.arcname = arcname
        self.joliet_name = ""
        self.iso_name = ""
        self.extent = 0
        if isinstance(source, (bytes, bytearray, memoryview)):
            self.data: bytes | None = bytes(source)
            self.source_path: Path | None = None
            self.size = len(self.data)
        elif isinstance(source, (str, os.PathLike)):
            self.data = None
            self.source_path = Path(source)
            if not self.source_path.is_file():
                raise IsoWriteError(f"source file not found: {self.source_path}")
            self.size = self.source_path.stat().st_size
        else:
            raise IsoWriteError(
                f"source for {arcname!r} must be a path or bytes, "
                f"got {type(source).__name__}"
            )
        if self.size > 0xFFFFFFFF:
            raise IsoWriteError(
                f"{arcname!r} is {self.size} bytes; ISO 9660 directory "
                "records cap a single file extent at 4 GiB - 1"
            )

    @property
    def sectors(self) -> int:
        return (self.size + SECTOR_SIZE - 1) // SECTOR_SIZE


def _write_entry(handle: BinaryIO, entry: _Entry) -> None:
    written = 0
    if entry.data is not None:
        handle.write(entry.data)
        written = len(entry.data)
    else:
        assert entry.source_path is not None
        with entry.source_path.open("rb") as source:
            while True:
                chunk = source.read(1024 * 1024)
                if not chunk:
                    break
                # Never write past the size the directory records claim;
                # a file that grew mid-write is an error, not a longer
                # extent than the disc advertises.
                if written + len(chunk) > entry.size:
                    raise IsoWriteError(
                        f"source file changed size while writing: {entry.source_path}"
                    )
                handle.write(chunk)
                written += len(chunk)
    if written != entry.size:
        raise IsoWriteError(
            f"source file changed size while writing: {entry.source_path}"
        )
    padding = entry.sectors * SECTOR_SIZE - entry.size
    if padding:
        handle.write(b"\x00" * padding)


# --------------------------------------------------------------------------
# Public API
# --------------------------------------------------------------------------

def build_iso(files: Iterable[tuple[str, SourceLike]] | Mapping[str, SourceLike],
              output_path: str | os.PathLike,
              volume_label: str = "SANDBOX_SAMPLE",
              *, timestamp: datetime | None = None) -> Path:
    """Build an ISO 9660 + Joliet image. See module docstring for the
    ``files`` contract. Returns the output path.

    ``timestamp`` (aware or naive; treated as UTC) stamps the volume and
    directory records -- pass a fixed value for reproducible images.
    """
    output = Path(output_path)
    if output.is_symlink():
        raise IsoWriteError(f"refusing to write through a symlink: {output}")
    if output.exists() and not output.is_file():
        raise IsoWriteError(f"output exists and is not a file: {output}")

    pairs = list(files.items()) if isinstance(files, Mapping) else list(files)
    entries: list[_Entry] = []
    seen_arcnames: set[str] = set()
    for arcname, source in pairs:
        _validate_arcname(arcname)
        if arcname.casefold() in seen_arcnames:
            raise IsoWriteError(f"duplicate arcname: {arcname!r}")
        seen_arcnames.add(arcname.casefold())
        entries.append(_Entry(arcname, source))

    resolved_output = output.resolve()
    for entry in entries:
        if entry.source_path is not None and entry.source_path.resolve() == resolved_output:
            raise IsoWriteError("output path is also a source file; refusing to overwrite it")

    joliet_taken: set[str] = set()
    iso_taken: set[str] = set()
    for entry in entries:
        entry.joliet_name = _joliet_name(entry.arcname, joliet_taken)
        entry.iso_name = _iso83_name(entry.arcname, iso_taken)

    when = timestamp or datetime.now(timezone.utc)
    if when.tzinfo is not None:
        when = when.astimezone(timezone.utc).replace(tzinfo=None)

    # Directory sizes depend only on the names, so lay out the disc
    # before writing anything: path tables, both root directories, then
    # file extents in input order.
    def directory_bytes(joliet: bool, root_extent: int, root_size: int) -> bytes:
        records = [
            _dir_record(root_extent, root_size, when, True, b"\x00"),
            _dir_record(root_extent, root_size, when, True, b"\x01"),
        ]
        for entry in entries:
            if joliet:
                identifier = (entry.joliet_name + ";1").encode(
                    "utf-16-be", errors="replace")
            else:
                identifier = (entry.iso_name + ";1").encode("ascii")
            records.append(_dir_record(entry.extent, entry.size, when,
                                       False, identifier))
        return _pack_directory(records)

    # Root directory size is known once records are packed; extent values
    # inside records don't change record lengths, so a probe pass with
    # placeholder extents gives the true sizes.
    iso_dir_size = len(directory_bytes(False, 0, SECTOR_SIZE))
    joliet_dir_size = len(directory_bytes(True, 0, SECTOR_SIZE))

    iso_root_sector = _FIRST_PATH_TABLE_SECTOR + 4
    joliet_root_sector = iso_root_sector + iso_dir_size // SECTOR_SIZE
    next_sector = joliet_root_sector + joliet_dir_size // SECTOR_SIZE
    for entry in entries:
        entry.extent = next_sector
        next_sector += entry.sectors
    volume_sectors = next_sector

    iso_dir = directory_bytes(False, iso_root_sector, iso_dir_size)
    joliet_dir = directory_bytes(True, joliet_root_sector, joliet_dir_size)
    path_table = _path_table(iso_root_sector, "little")
    joliet_path_table = _path_table(joliet_root_sector, "little")

    def root_record(extent: int, size: int) -> bytes:
        # The root record embedded in a volume descriptor is exactly 34
        # bytes: a directory record whose identifier is the single 0x00.
        return _dir_record(extent, size, when, True, b"\x00")

    pvd = _volume_descriptor(
        1, joliet=False, volume_label=volume_label,
        volume_sectors=volume_sectors, path_table_size=len(path_table),
        l_table_sector=_FIRST_PATH_TABLE_SECTOR,
        m_table_sector=_FIRST_PATH_TABLE_SECTOR + 1,
        root_record=root_record(iso_root_sector, iso_dir_size), when=when)
    svd = _volume_descriptor(
        2, joliet=True, volume_label=volume_label,
        volume_sectors=volume_sectors, path_table_size=len(joliet_path_table),
        l_table_sector=_FIRST_PATH_TABLE_SECTOR + 2,
        m_table_sector=_FIRST_PATH_TABLE_SECTOR + 3,
        root_record=root_record(joliet_root_sector, joliet_dir_size), when=when)
    terminator = bytes([255]) + b"CD001" + bytes([1]) + b"\x00" * (SECTOR_SIZE - 7)

    output.parent.mkdir(parents=True, exist_ok=True)
    # Re-check after creating parents: the output itself must still not
    # be a symlink someone planted in the meantime.
    if output.is_symlink():
        raise IsoWriteError(f"refusing to write through a symlink: {output}")

    tmp_handle = tempfile.NamedTemporaryFile(
        dir=output.parent, prefix=output.name + ".", suffix=".tmp",
        delete=False)
    tmp_path = Path(tmp_handle.name)
    try:
        with tmp_handle as handle:
            handle.write(b"\x00" * (SECTOR_SIZE * _PVD_SECTOR))  # system area
            handle.write(pvd)
            handle.write(svd)
            handle.write(terminator)
            for table, byteorder in ((path_table, "little"),
                                     (_path_table(iso_root_sector, "big"), "big"),
                                     (joliet_path_table, "little"),
                                     (_path_table(joliet_root_sector, "big"), "big")):
                handle.write(table)
                handle.write(b"\x00" * (SECTOR_SIZE - len(table)))
            handle.write(iso_dir)
            handle.write(joliet_dir)
            for entry in entries:
                _write_entry(handle, entry)
        os.replace(tmp_path, output)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise
    return output


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def build_sample_iso(sample_path: str | os.PathLike,
                     output_path: str | os.PathLike,
                     extra_text_files: Mapping[str, str | bytes] | None = None,
                     volume_label: str = "SANDBOX_SAMPLE") -> Path:
    """ISO containing the sample under its original filename plus a
    README.TXT manifest with its SHA-256 (see module docstring).

    ``extra_text_files`` maps arcname -> str (encoded UTF-8) or bytes.
    Extra names may not collide with the sample or the README.
    """
    sample = Path(sample_path)
    if not sample.is_file():
        raise IsoWriteError(f"sample not found: {sample}")
    digest = _sha256_file(sample)
    size = sample.stat().st_size

    readme_name = "README.TXT"
    if sample.name.casefold() == readme_name.casefold():
        readme_name = "SANDBOX_README.TXT"

    extras: list[tuple[str, bytes]] = []
    for arcname, content in (extra_text_files or {}).items():
        _validate_arcname(arcname)
        if arcname.casefold() in (sample.name.casefold(), readme_name.casefold()):
            raise IsoWriteError(f"extra file name collides with sample/README: {arcname!r}")
        data = content.encode("utf-8") if isinstance(content, str) else bytes(content)
        extras.append((arcname, data))

    lines = [
        "WICKED VM SANDBOX - SAMPLE DISC",
        "===============================",
        "",
        "WARNING: the sample on this disc may be malicious. Only open or",
        "run it inside the isolated sandbox VM, never on the host.",
        "",
        "Manifest",
        "--------",
        f"Sample file : {sample.name}",
        f"Size (bytes): {size}",
        f"SHA-256     : {digest}",
        f"Generated   : {datetime.now(timezone.utc).isoformat()}",
        "",
        "Files on this disc",
        "------------------",
        f"{sample.name}  ({size} bytes, sha256 {digest})",
        f"{readme_name}  (this file)",
    ]
    for arcname, data in extras:
        lines.append(
            f"{arcname}  ({len(data)} bytes, sha256 {hashlib.sha256(data).hexdigest()})")
    readme = ("\r\n".join(lines) + "\r\n").encode("utf-8")

    files: list[tuple[str, SourceLike]] = [
        (sample.name, sample),
        (readme_name, readme),
        *extras,
    ]
    return build_iso(files, output_path, volume_label=volume_label)
