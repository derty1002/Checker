"""Optional on-disk analysis cache.

The cache key is the file's SHA-256 combined with a fingerprint of the
analyser version, the signature set and the analysis-affecting configuration.
Changing any of those invalidates old entries.  Entries are written atomically
so an interrupted scan cannot leave a half-written JSON file behind.

The cache is a convenience only: if it is disabled, unreadable or corrupted,
analysis proceeds normally.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Optional

from .config import Config
from .models import AnalysisResult

CACHE_SCHEMA = 4
_CHUNK = 1024 * 1024


def hash_file(path: str | os.PathLike[str]) -> tuple[str, str, int]:
    """Return ``(sha256, md5, size)`` using a single streaming pass."""
    sha256 = hashlib.sha256()
    md5 = hashlib.md5()
    size = 0
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(_CHUNK)
            if not chunk:
                break
            size += len(chunk)
            sha256.update(chunk)
            md5.update(chunk)
    return sha256.hexdigest(), md5.hexdigest(), size


def _file_digest(path: Optional[str]) -> str:
    if not path:
        return ""
    try:
        return hashlib.sha256(Path(path).read_bytes()).hexdigest()
    except Exception:
        return "missing"


def default_cache_dir() -> Path:
    base = os.environ.get("LOCALAPPDATA") or os.environ.get("XDG_CACHE_HOME")
    if base:
        return Path(base) / "HolyCheckDetector" / "cache"
    return Path.home() / ".holycheck-cache"


def config_fingerprint(config: Config) -> str:
    """Fingerprint everything that can change an analysis result."""
    # Imported lazily to avoid a cycle at module import time.
    try:
        from reports.report import TOOL_NAME, TOOL_VERSION
    except Exception:  # pragma: no cover
        TOOL_NAME, TOOL_VERSION = "HolyCheck Detector", "0"

    signature_path = config.signatures_file or str(
        Path(__file__).resolve().parent.parent / "signatures" / "builtin.json"
    )
    parts = [
        f"schema={CACHE_SCHEMA}",
        f"tool={TOOL_NAME}",
        f"version={TOOL_VERSION}",
        f"signatures={_file_digest(signature_path)}",
        f"yara={_file_digest(config.yara_rules_file)}",
    ]
    ignored = {
        "verbose",
        "show_findings",
        "show_hotkeys",
        "json_indent",
        "jobs",
        "use_cache",
        "cache_dir",
        "progress",
        "recursive",
        "extensions",
        "extra",
    }
    for key in sorted(vars(config)):
        if key in ignored:
            continue
        parts.append(f"{key}={getattr(config, key)!r}")
    return hashlib.sha256("\n".join(parts).encode("utf-8")).hexdigest()


class AnalysisCache:
    def __init__(self, directory: str | os.PathLike[str] | None = None):
        self.directory = Path(directory) if directory else default_cache_dir()
        self._fingerprint: Optional[str] = None

    @property
    def fingerprint(self) -> str:
        if self._fingerprint is None:
            raise RuntimeError("cache fingerprint has not been initialised")
        return self._fingerprint

    def prepare(self, config: Config) -> None:
        self._fingerprint = config_fingerprint(config)

    def _entry_path(self, sha256: str) -> Path:
        key = hashlib.sha256(
            f"{sha256}:{self.fingerprint}".encode("ascii")
        ).hexdigest()
        return self.directory / key[:2] / f"{key}.json"

    def get(self, sha256: str) -> Optional[AnalysisResult]:
        if not sha256 or not self._fingerprint:
            return None
        path = self._entry_path(sha256)
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            return None
        try:
            return AnalysisResult.from_dict(payload)
        except Exception:
            # A stale/incompatible entry must never break the scan.
            return None

    def put(self, sha256: str, result: AnalysisResult) -> None:
        if not sha256 or not self._fingerprint:
            return
        if result.context.analysis_incomplete or not result.pe.is_pe:
            return
        path = self._entry_path(sha256)
        temporary: Optional[Path] = None
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            payload = result.to_dict()
            # Reports round scores for display; the cache must round-trip the
            # exact value so a hit is indistinguishable from a fresh analysis.
            payload["verdict"]["score"] = result.verdict.score
            payload["verdict"]["score_breakdown"] = dict(
                result.verdict.score_breakdown
            )
            temporary = path.with_suffix(f".{os.getpid()}.tmp")
            temporary.write_text(
                json.dumps(payload, ensure_ascii=False),
                encoding="utf-8",
            )
            os.replace(temporary, path)
        except Exception:
            # Cache failures are non-fatal.
            if temporary is not None:
                try:
                    temporary.unlink(missing_ok=True)
                except Exception:
                    pass
