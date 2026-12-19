import hashlib
import os
import struct
import tempfile
import unittest
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from iso9660_writer import IsoWriteError, build_iso, build_sample_iso

SECTOR = 2048


def _both32(data, offset):
    little = struct.unpack_from("<I", data, offset)[0]
    big = struct.unpack_from(">I", data, offset + 4)[0]
    assert little == big, "both-endian field mismatch"
    return little


def _parse_directory(image, extent, size, joliet=False):
    """Return {name: (extent, size)} for file records in a root directory."""
    entries = {}
    data = image[extent * SECTOR: extent * SECTOR + size]
    offset = 0
    while offset < len(data):
        record_len = data[offset]
        if record_len == 0:
            offset += SECTOR - (offset % SECTOR)
            continue
        record = data[offset:offset + record_len]
        file_extent = _both32(record, 2)
        file_size = _both32(record, 10)
        flags = record[25]
        name_len = record[32]
        raw_name = record[33:33 + name_len]
        offset += record_len
        if raw_name in (b"\x00", b"\x01"):
            continue
        if joliet:
            name = raw_name.decode("utf-16-be")
        else:
            name = raw_name.decode("ascii")
        entries[name] = (file_extent, file_size, flags)
    return entries


def _root_record(image, descriptor_sector):
    desc = image[descriptor_sector * SECTOR:(descriptor_sector + 1) * SECTOR]
    root = desc[156:156 + 34]
    return desc, _both32(root, 2), _both32(root, 10)


def _extract(image, extent, size):
    return image[extent * SECTOR: extent * SECTOR + size]


class BuildIsoTests(unittest.TestCase):
    def test_pvd_joliet_svd_and_terminator(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "disc.iso"
            build_iso([("HELLO.TXT", b"hello")], out, volume_label="TESTDISC")
            image = out.read_bytes()
            self.assertEqual(len(image) % SECTOR, 0)
            pvd = image[16 * SECTOR:17 * SECTOR]
            self.assertEqual(pvd[0], 1)
            self.assertEqual(pvd[1:6], b"CD001")
            self.assertEqual(pvd[40:48], b"TESTDISC")
            self.assertEqual(_both32(pvd, 80), len(image) // SECTOR)
            svd = image[17 * SECTOR:18 * SECTOR]
            self.assertEqual(svd[0], 2)
            self.assertEqual(svd[1:6], b"CD001")
            self.assertIn(b"%/E", svd[88:120])  # Joliet escape sequences
            self.assertEqual(svd[40:56].decode("utf-16-be"), "TESTDISC")
            terminator = image[18 * SECTOR:19 * SECTOR]
            self.assertEqual(terminator[0], 255)
            self.assertEqual(terminator[1:6], b"CD001")

    def test_round_trip_sample_readme_long_name_empty_and_multisector(self):
        sample = bytes(range(256)) * 20  # 5120 bytes, spans 3 sectors
        long_name = "a very long sample filename for testing.exe"
        with tempfile.TemporaryDirectory() as tmp:
            sample_path = Path(tmp) / long_name
            sample_path.write_bytes(sample)
            out = Path(tmp) / "sample.iso"
            result = build_sample_iso(sample_path, out,
                                      extra_text_files={"notes.txt": "hi",
                                                        "empty.bin": b""})
            self.assertEqual(result, out)
            image = out.read_bytes()

            # ISO 9660 tree: 8.3 names, contents intact.
            _, root_extent, root_size = _root_record(image, 16)
            iso_entries = _parse_directory(image, root_extent, root_size)
            self.assertIn("README.TXT;1", iso_entries)
            readme_extent, readme_size, _ = iso_entries["README.TXT;1"]
            readme = _extract(image, readme_extent, readme_size).decode("utf-8")
            self.assertIn(hashlib.sha256(sample).hexdigest(), readme)
            self.assertIn(long_name, readme)
            iso_sample_names = [n for n in iso_entries
                                if n not in ("README.TXT;1", "NOTES.TXT;1",
                                             "EMPTY.BIN;1")]
            self.assertEqual(len(iso_sample_names), 1)
            stem, _, rest = iso_sample_names[0].partition(".")
            self.assertLessEqual(len(stem), 8)
            extent, size, _ = iso_entries[iso_sample_names[0]]
            self.assertEqual(size, len(sample))
            self.assertEqual(hashlib.sha256(
                _extract(image, extent, size)).hexdigest(),
                hashlib.sha256(sample).hexdigest())
            empty_extent, empty_size, _ = iso_entries["EMPTY.BIN;1"]
            self.assertEqual(empty_size, 0)
            self.assertEqual(_extract(image, empty_extent, empty_size), b"")

            # Joliet tree: original long filename preserved.
            _, j_root_extent, j_root_size = _root_record(image, 17)
            joliet_entries = _parse_directory(image, j_root_extent,
                                              j_root_size, joliet=True)
            self.assertIn(long_name + ";1", joliet_entries)
            self.assertIn("README.TXT;1", joliet_entries)
            self.assertIn("empty.bin;1", joliet_entries)
            j_extent, j_size, _ = joliet_entries[long_name + ";1"]
            self.assertEqual(_extract(image, j_extent, j_size), sample)

    def test_iso83_names_unique_on_collision(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "disc.iso"
            build_iso([("longfilename1.txt", b"one"),
                       ("longfilename2.txt", b"two"),
                       ("long file name!.txt", b"three")], out)
            image = out.read_bytes()
            _, root_extent, root_size = _root_record(image, 16)
            entries = _parse_directory(image, root_extent, root_size)
            self.assertEqual(len(entries), 3)
            contents = sorted(
                _extract(image, extent, size)
                for extent, size, _ in entries.values())
            self.assertEqual(contents, [b"one", b"three", b"two"])

    def test_mapping_input_and_path_source(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "src.bin"
            source.write_bytes(b"\x01\x02" * 3000)
            out = Path(tmp) / "disc.iso"
            build_iso({"data.bin": source}, out)
            image = out.read_bytes()
            _, root_extent, root_size = _root_record(image, 16)
            entries = _parse_directory(image, root_extent, root_size)
            extent, size, _ = entries["DATA.BIN;1"]
            self.assertEqual(_extract(image, extent, size), source.read_bytes())

    def test_rejects_bad_arcnames_and_missing_source(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "disc.iso"
            with self.assertRaises(IsoWriteError):
                build_iso([("sub/dir.txt", b"x")], out)
            with self.assertRaises(IsoWriteError):
                build_iso([("a.txt", Path(tmp) / "missing.bin")], out)
            with self.assertRaises(IsoWriteError):
                build_iso([("dup.txt", b"1"), ("DUP.TXT", b"2")], out)

    @unittest.skipUnless(hasattr(os, "symlink"), "no symlink support")
    def test_refuses_symlink_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "target.iso"
            target.write_bytes(b"original")
            link = Path(tmp) / "link.iso"
            try:
                link.symlink_to(target)
            except OSError:
                self.skipTest("cannot create symlinks here")
            with self.assertRaises(IsoWriteError):
                build_iso([("a.txt", b"x")], link)
            self.assertEqual(target.read_bytes(), b"original")

    def test_refuses_output_equal_to_source(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "sample.bin"
            source.write_bytes(b"precious")
            with self.assertRaises(IsoWriteError):
                build_iso([("sample.bin", source)], source)
            self.assertEqual(source.read_bytes(), b"precious")

    def test_sample_named_readme_gets_distinct_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "README.TXT"
            sample.write_bytes(b"not really a readme")
            out = Path(tmp) / "disc.iso"
            build_sample_iso(sample, out)
            image = out.read_bytes()
            _, root_extent, root_size = _root_record(image, 17)
            entries = _parse_directory(image, root_extent, root_size,
                                       joliet=True)
            self.assertIn("README.TXT;1", entries)
            self.assertIn("SANDBOX_README.TXT;1", entries)


if __name__ == "__main__":
    unittest.main()
