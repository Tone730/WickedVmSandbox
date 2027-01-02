"""fuzzy_hash.py — Pure-Python fuzzy hashing for sample correlation.

Implements a ctph (context-triggered piecewise hash), in the spirit of
ssdeep, without the C dependency or fiddly ssdeep build. The goal is:
given two binaries that differ only in small regions (padding, a tweaked
string, an encoded config), produce similar fingerprints.

Algorithm (simplified ssdeep):
  1. Pick a reset block size based on file length (next power-of-2 above
     file_size / 64, minimum 3).
  2. Run a small rolling window over the bytes, using Adler-32 as a
     rolling-ish hash (cheap and decent for this).
  3. When the rolling hash mod block_size == block_size - 1, that's a
     "trigger": emit the low 6 bits of the FNV-1a of the bytes since the
     last trigger as a base64-ish character, and reset.

Returns a fingerprint like "BS:hash1:hash2" where BS is the block size,
hash1 is for that block size, hash2 is for 2*block_size (so near-miss
sizes still align).

compare_hashes(a, b) returns 0-100 similarity. > 80 = very similar.

No dependencies. Never raises from the public API.
"""
from __future__ import annotations

import os
from typing import List, Optional, Tuple

MAX_BYTES = 256 * 1024 * 1024  # 256 MiB scan cap
MIN_BLOCK_SIZE = 3
ROLLING_WINDOW = 7
# Base64-ish alphabet (ssdeep uses this exact one)
_B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

# FNV-1a 32-bit constants
_FNV_PRIME = 0x01000193
_FNV_OFFSET = 0x811c9dc5


def _pick_block_size(file_size: int) -> int:
    """Return the smallest block size such that file_size / block_size <= 64 * spamsum chars."""
    # Target ~64 trigger points per hash. The original ssdeep uses this formula.
    bs = MIN_BLOCK_SIZE
    while bs * 64 < file_size:
        bs *= 2
    return max(bs, MIN_BLOCK_SIZE)


class _Rolling:
    """A minimal rolling hash using Adler-32 style sums."""
    __slots__ = ("h1", "h2", "h3", "window", "size")

    def __init__(self):
        self.h1 = 0
        self.h2 = 0
        self.h3 = 0
        self.window = bytearray(ROLLING_WINDOW)
        self.size = 0

    def roll(self, byte: int) -> int:
        """Slide the window by one byte; return the current rolling hash."""
        out = self.window[self.size % ROLLING_WINDOW]
        self.h2 = (self.h2 - self.h1 + ROLLING_WINDOW * byte) & 0xffffffff
        self.h1 = (self.h1 + byte - out) & 0xffffffff
        self.window[self.size % ROLLING_WINDOW] = byte
        self.size += 1
        self.h3 = ((self.h3 << 5) ^ byte) & 0xffffffff
        return (self.h1 + self.h2 + self.h3) & 0xffffffff


def _fnv1a_update(state: int, byte: int) -> int:
    return ((state ^ byte) * _FNV_PRIME) & 0xffffffff


def _compute_one_size(data: bytes, block_size: int) -> str:
    """Compute a single fuzzy hash for the given block size."""
    rolling = _Rolling()
    h = _FNV_OFFSET
    out: List[int] = []
    for b in data:
        h = _fnv1a_update(h, b)
        r = rolling.roll(b)
        if r % block_size == block_size - 1:
            out.append(h & 0x3f)
            h = _FNV_OFFSET
            # ssdeep caps output at 64 chars by doubling block_size on overflow --
            # we keep it simple and just cap
            if len(out) >= 64:
                break
    # Emit one final char for the tail
    if len(out) < 64 and rolling.size > 0:
        out.append(h & 0x3f)
    return "".join(_B64[x] for x in out)


def hash_bytes(data: bytes) -> str:
    """Compute a fuzzy hash for a byte string. Returns a string like 'BS:h1:h2'."""
    if not data:
        return "3:"
    bs = _pick_block_size(len(data))
    while True:
        h1 = _compute_one_size(data, bs)
        h2 = _compute_one_size(data, bs * 2)
        # If h1 is too short (sparse sample), shrink block size. Otherwise accept.
        if len(h1) >= 4 or bs <= MIN_BLOCK_SIZE:
            break
        bs //= 2
    return f"{bs}:{h1}:{h2}"


def hash_file(path: str) -> Optional[str]:
    """Compute fuzzy hash for a file on disk. Returns None on I/O error."""
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as f:
            data = f.read(min(size, MAX_BYTES))
    except OSError:
        return None
    return hash_bytes(data)


def _parse_hash(h: str) -> Optional[Tuple[int, str, str]]:
    parts = h.split(":")
    if len(parts) != 3:
        return None
    try:
        return int(parts[0]), parts[1], parts[2]
    except ValueError:
        return None


def _edit_distance(a: str, b: str, cap: int = 256) -> int:
    """Levenshtein distance between two short strings, capped."""
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    # Swap so b is the shorter one
    if len(a) < len(b):
        a, b = b, a
    if len(a) > cap or len(b) > cap:
        return max(len(a), len(b))
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i] + [0] * len(b)
        for j, cb in enumerate(b, 1):
            cost = 0 if ca == cb else 1
            cur[j] = min(
                prev[j] + 1,      # deletion
                cur[j - 1] + 1,   # insertion
                prev[j - 1] + cost,  # substitution
            )
        prev = cur
    return prev[-1]


def _similarity_of_block(a: str, b: str, block_size: int) -> int:
    """Map an edit distance to a 0-100 similarity score."""
    if not a and not b:
        return 100
    if not a or not b:
        return 0
    dist = _edit_distance(a, b)
    total = len(a) + len(b)
    if total == 0:
        return 100
    # Normalize: identical -> 100, completely different -> 0
    # Roughly: sim = 100 * (1 - dist / max_possible)
    max_dist = max(len(a), len(b))
    if max_dist == 0:
        return 100
    sim = int(100 * (1 - dist / max_dist))
    return max(0, min(100, sim))


def compare_hashes(hash_a: str, hash_b: str) -> int:
    """Compare two fuzzy hashes, return 0-100 similarity."""
    pa = _parse_hash(hash_a)
    pb = _parse_hash(hash_b)
    if not pa or not pb:
        return 0
    bs_a, a1, a2 = pa
    bs_b, b1, b2 = pb
    # Try matching same block sizes first
    if bs_a == bs_b:
        return max(
            _similarity_of_block(a1, b1, bs_a),
            _similarity_of_block(a2, b2, bs_a * 2),
        )
    # Off-by-one factor-of-two: compare a's larger block against b's smaller
    if bs_a == bs_b * 2:
        return _similarity_of_block(a2, b1, bs_a)
    if bs_b == bs_a * 2:
        return _similarity_of_block(a1, b2, bs_b)
    # Too different; ssdeep returns 0
    return 0


def find_similar(target_hash: str, candidates: List[Tuple[str, str]],
                 min_score: int = 50) -> List[Tuple[str, int]]:
    """Given a target fuzzy hash and a list of (identifier, hash) tuples,
    return [(identifier, similarity_score)] sorted by score descending,
    filtered to score >= min_score. Identifier is up to the caller
    (usually a path, a SHA-256, or a sample name)."""
    results: List[Tuple[str, int]] = []
    for ident, h in candidates:
        score = compare_hashes(target_hash, h)
        if score >= min_score:
            results.append((ident, score))
    results.sort(key=lambda x: x[1], reverse=True)
    return results


def cluster_files(paths: List[str], min_score: int = 70) -> List[List[str]]:
    """Cluster files by fuzzy-hash similarity. Returns a list of clusters,
    each cluster being a list of paths. Singletons included. Files that
    fail to hash are skipped."""
    hashes: List[Tuple[str, str]] = []
    for p in paths:
        h = hash_file(p)
        if h:
            hashes.append((p, h))
    # Simple greedy clustering: each file joins the first cluster whose
    # representative is similar enough.
    clusters: List[List[Tuple[str, str]]] = []
    for path, h in hashes:
        placed = False
        for cluster in clusters:
            rep_path, rep_hash = cluster[0]
            if compare_hashes(h, rep_hash) >= min_score:
                cluster.append((path, h))
                placed = True
                break
        if not placed:
            clusters.append([(path, h)])
    return [[p for p, _ in cluster] for cluster in clusters]
