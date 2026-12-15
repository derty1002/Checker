"""Entropy and randomness helpers.

High entropy is treated as context, never as proof of maliciousness.  The
functions here are used by the section analyser to describe a section and to
find small low-entropy islands hidden inside otherwise random-looking data.
"""

from __future__ import annotations

import math
import zlib
from collections import Counter
from dataclasses import dataclass
from typing import Iterable, Optional


# Sampling limits.  Multi-hundred-megabyte executables (Electron apps, games)
# are common; running entropy/zlib over the whole buffer would dominate the
# scan time.  Entropy and compressibility are estimated from evenly spaced
# samples, which is statistically equivalent for the thresholds used here.
_ENTROPY_SAMPLE_BYTES = 512 * 1024
_COMPRESSION_SAMPLE_BYTES = 1 * 1024 * 1024
_SAMPLE_CHUNK = 64 * 1024

# Upper bound for the windowed island scan.  Larger buffers are scanned at the
# beginning and at the end, which is where an appended island can live.
ISLAND_SCAN_LIMIT = 64 * 1024 * 1024

_PRINTABLE_TABLE = bytes(
    1 if (0x20 <= value <= 0x7E or value in (0x09, 0x0A, 0x0D)) else 0
    for value in range(256)
)

# Precomputed c*log2(c) for the 256-byte island windows.  The island scanner
# evaluates hundreds of thousands of windows; calling math.log2 for every
# distinct byte dominated the runtime.  With this table entropy is a single
# 256-entry sum.
_C_LOG_C = [0.0] + [count * math.log2(count) for count in range(1, 257)]


def _window_entropy_256(chunk: bytes) -> float:
    """Entropy of an exactly 256-byte window using the lookup table."""
    if len(chunk) != 256:
        return shannon_entropy(chunk)
    counts = Counter(chunk)
    total = 0.0
    table = _C_LOG_C
    for count in counts.values():
        total += table[count]
    return 8.0 - total / 256.0


def _sample(data: bytes, max_bytes: int) -> bytes:
    """Return an evenly spaced sample of at most ``max_bytes`` bytes."""
    if len(data) <= max_bytes:
        return data
    chunks = max(1, max_bytes // _SAMPLE_CHUNK)
    step = max(1, (len(data) - _SAMPLE_CHUNK) // chunks)
    parts = [
        bytes(data[index * step : index * step + _SAMPLE_CHUNK])
        for index in range(chunks)
    ]
    return b"".join(parts)


def shannon_entropy(data: bytes) -> float:
    """Return Shannon entropy in bits per byte (0.0 .. 8.0).

    Large buffers are sampled; see ``_ENTROPY_SAMPLE_BYTES``.
    """
    if not data:
        return 0.0
    sample = _sample(data, _ENTROPY_SAMPLE_BYTES)
    counts = Counter(sample)
    length = len(sample)
    entropy = 0.0
    for count in counts.values():
        if count:
            p = count / length
            entropy -= p * math.log2(p)
    return entropy


def byte_histogram(data: bytes) -> dict[int, int]:
    return dict(Counter(_sample(data, _ENTROPY_SAMPLE_BYTES)))


def distinct_bytes(data: bytes) -> int:
    return len(set(_sample(data, _ENTROPY_SAMPLE_BYTES)))


def compression_ratio(data: bytes, level: int = 1) -> float:
    """zlib size / original size.  Random data is ~1.0; code is lower.

    Level 1 keeps this cheap on large buffers; the ratio is only compared
    against a coarse 0.95 threshold.  The input is sampled for very large
    buffers.
    """
    if not data:
        return 0.0
    sample = _sample(data, _COMPRESSION_SAMPLE_BYTES)
    try:
        return len(zlib.compress(sample, level)) / len(sample)
    except Exception:
        return 1.0


def printable_ratio(data: bytes) -> float:
    if not data:
        return 0.0
    sample = _sample(data, _ENTROPY_SAMPLE_BYTES)
    if not isinstance(sample, bytes):
        sample = bytes(sample)
    return sum(sample.translate(_PRINTABLE_TABLE)) / len(sample)


def zero_ratio(data: bytes) -> float:
    if not data:
        return 0.0
    sample = _sample(data, _ENTROPY_SAMPLE_BYTES)
    if not isinstance(sample, bytes):
        sample = bytes(sample)
    return sample.count(0) / len(sample)


def chi_square_uniformity(data: bytes) -> float:
    """Chi-square statistic for a uniform byte distribution.

    For 255 degrees of freedom the expected value is ~255.  Values far above
    that indicate a non-uniform (e.g. code/text) distribution.
    """
    if not data:
        return 0.0
    sample = _sample(data, _ENTROPY_SAMPLE_BYTES)
    counts = Counter(sample)
    expected = len(sample) / 256.0
    if expected <= 0:
        return 0.0
    stat = 0.0
    for value in range(256):
        observed = counts.get(value, 0)
        stat += ((observed - expected) ** 2) / expected
    return stat


def entropy_profile(data: bytes, chunk_size: int = 256) -> list[tuple[int, float]]:
    return [
        (offset, shannon_entropy(data[offset : offset + chunk_size]))
        for offset in range(0, len(data), chunk_size)
        if data[offset : offset + chunk_size]
    ]


@dataclass
class EntropySummary:
    entropy: float
    size: int
    distinct_bytes: int
    compression_ratio: float
    printable_ratio: float
    zero_ratio: float
    chi_square: float
    classification: str

    def to_dict(self) -> dict[str, float | int | str]:
        return {
            "entropy": round(self.entropy, 4),
            "size": self.size,
            "distinct_bytes": self.distinct_bytes,
            "compression_ratio": round(self.compression_ratio, 4),
            "printable_ratio": round(self.printable_ratio, 4),
            "zero_ratio": round(self.zero_ratio, 4),
            "chi_square": round(self.chi_square, 2),
            "classification": self.classification,
        }


def summarize(data: bytes) -> EntropySummary:
    entropy = shannon_entropy(data)
    ratio = compression_ratio(data)
    if not data:
        classification = "empty"
    elif entropy >= 7.9 and ratio >= 0.95:
        classification = "near-random"
    elif entropy >= 7.2:
        classification = "high"
    elif entropy >= 5.0:
        classification = "medium"
    else:
        classification = "low"
    return EntropySummary(
        entropy=entropy,
        size=len(data),
        distinct_bytes=distinct_bytes(data),
        compression_ratio=ratio,
        printable_ratio=printable_ratio(data),
        zero_ratio=zero_ratio(data),
        chi_square=chi_square_uniformity(data),
        classification=classification,
    )


@dataclass
class EntropyIsland:
    offset: int  # offset inside the supplied buffer
    size: int
    entropy: float
    compression_ratio: float

    def to_dict(self) -> dict[str, float | int]:
        return {
            "offset": self.offset,
            "size": self.size,
            "entropy": round(self.entropy, 4),
            "compression_ratio": round(self.compression_ratio, 4),
        }


def _find_islands_in(
    data: bytes,
    base_offset: int,
    *,
    window: int,
    threshold: float,
    min_size: int,
    max_gap_windows: int,
) -> list[EntropyIsland]:
    if len(data) < window:
        return []

    windows: list[tuple[int, int, float]] = []
    for offset in range(0, len(data) - window + 1, window):
        chunk = data[offset : offset + window]
        if window == 256 and len(chunk) == 256:
            # Incompressible 256-byte windows are random-looking and cannot
            # be the low-entropy code island we are looking for.  This cheap
            # zlib pre-filter avoids the exact histogram for most of a packed
            # section; compressible windows still get the exact calculation.
            raw = chunk if isinstance(chunk, bytes) else bytes(chunk)
            if len(zlib.compress(raw, 1)) > 260:
                entropy = 8.0
            else:
                entropy = _window_entropy_256(raw)
        else:
            entropy = shannon_entropy(chunk)
        windows.append((offset, window, entropy))

    islands: list[EntropyIsland] = []
    current_start: Optional[int] = None
    current_end = 0
    gap = 0

    def flush() -> None:
        nonlocal current_start, current_end, gap
        if current_start is None:
            return
        size = current_end - current_start
        if size >= min_size:
            chunk = data[current_start:current_end]
            islands.append(
                EntropyIsland(
                    offset=base_offset + current_start,
                    size=size,
                    entropy=shannon_entropy(chunk),
                    compression_ratio=compression_ratio(chunk),
                )
            )
        current_start = None
        current_end = 0
        gap = 0

    for offset, size, entropy in windows:
        if entropy <= threshold:
            if current_start is None:
                current_start = offset
                current_end = offset + size
            else:
                if offset > current_end:
                    gap += 1
                    if gap > max_gap_windows:
                        flush()
                        current_start = offset
                current_end = offset + size
                gap = 0
        else:
            if current_start is not None:
                gap += 1
                if gap > max_gap_windows:
                    flush()

    flush()
    return islands


def find_low_entropy_islands(
    data: bytes,
    *,
    window: int = 256,
    threshold: float = 7.0,
    min_size: int = 512,
    max_gap_windows: int = 1,
) -> list[EntropyIsland]:
    """Find contiguous low-entropy windows.

    This is intentionally a coarse detector.  Callers must validate an island
    as code (with Capstone) before treating it as meaningful.  The function is
    linear in the input size.  For buffers larger than ``ISLAND_SCAN_LIMIT``
    only the beginning and the end are scanned: an appended island lives at
    one of those edges, and scanning a multi-hundred-megabyte code section
    window-by-window would dominate the runtime.  The section analyser marks
    this case as an incomplete scan so it can never become a silent CLEAN.
    """
    if len(data) < window:
        return []
    if len(data) > ISLAND_SCAN_LIMIT:
        half = ISLAND_SCAN_LIMIT // 2
        head = _find_islands_in(
            data[:half],
            0,
            window=window,
            threshold=threshold,
            min_size=min_size,
            max_gap_windows=max_gap_windows,
        )
        tail_start = len(data) - half
        tail = _find_islands_in(
            data[tail_start:],
            tail_start,
            window=window,
            threshold=threshold,
            min_size=min_size,
            max_gap_windows=max_gap_windows,
        )
        return sorted(head + tail, key=lambda island: island.offset)
    return _find_islands_in(
        data,
        0,
        window=window,
        threshold=threshold,
        min_size=min_size,
        max_gap_windows=max_gap_windows,
    )


def entropy_of_range(data: bytes, start: int, size: int) -> float:
    return shannon_entropy(data[start : start + size])


def is_near_random(data: bytes) -> bool:
    if len(data) < 256:
        return False
    return shannon_entropy(data) >= 7.9 and compression_ratio(data) >= 0.95
