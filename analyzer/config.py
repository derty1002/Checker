"""Configuration for HolyCheck Detector.

Every analysis module can be switched off independently.  The defaults are
chosen so that a normal scan is useful out of the box while still allowing a
conservative, structure-only run when optional libraries are missing.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Config:
    # ---- module toggles ------------------------------------------------
    enable_sections: bool = True
    enable_entrypoint: bool = True
    enable_imports: bool = True
    enable_loader: bool = True
    enable_hotkey: bool = True
    enable_control_flow: bool = True
    enable_signatures: bool = True
    # Universal static API-origin tracking.  It enriches loader/hotkey/import
    # reporting and does not add score by itself.
    enable_api_tracking: bool = True

    # ---- code analysis -------------------------------------------------
    # Number of bytes after the entry point that address-taken targets may
    # point to.  The hidden payload island is ~1.7 MB past the loader, so we
    # deliberately do not follow it by default; the loader window is enough
    # to observe the architecture.
    code_window: int = 0x4000
    max_cfg_instructions: int = 4000
    max_cfg_blocks: int = 1024
    max_block_bytes: int = 1024
    # A hidden island is validated only if it is at least this large.
    min_island_size: int = 512
    # Entropy threshold used by the section analyser.
    entropy_threshold: float = 7.0

    # ---- scoring / verdict --------------------------------------------
    threshold_suspicious: float = 3.0
    threshold_match: float = 6.0
    # Minimum family scores required for a MATCH verdict.
    loader_core_min: float = 2.0
    hotkey_core_min: float = 2.0
    handoff_min: float = 1.0

    # ---- signatures ----------------------------------------------------
    signatures_file: str = ""
    yara_rules_file: str = ""

    # ---- reporting -----------------------------------------------------
    verbose: bool = False
    show_findings: bool = True
    show_hotkeys: bool = True
    json_indent: int = 2

    # ---- corpus / batch ------------------------------------------------
    recursive: bool = True
    extensions: tuple[str, ...] = (".exe", ".dll", ".sys", ".scr", ".cpl")

    # ---- performance ---------------------------------------------------
    # Conservative default: two worker processes.  Each worker analyses one
    # file at a time and releases the mapping immediately afterwards.
    jobs: int = 2
    use_cache: bool = True
    cache_dir: str = ""
    progress: bool = True

    extra: dict = field(default_factory=dict)
