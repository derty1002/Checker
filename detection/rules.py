"""Rule layer: turn module results into independent evidence families."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from analyzer.models import AnalysisContext


FAMILIES = (
    "loader_core",
    "hotkey_core",
    "handoff",
    "hidden_island",
    "structural",
    "imports",
    "signature",
)

FAMILY_WEIGHTS = {
    "loader_core": 1.0,
    "hotkey_core": 1.0,
    "handoff": 1.0,
    "hidden_island": 0.5,
    "structural": 0.5,
    "imports": 0.25,
    "signature": 0.25,
}


@dataclass
class Evidence:
    family: str
    points: float
    reason: str
    finding_id: str = ""
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "family": self.family,
            "points": round(self.points, 2),
            "reason": self.reason,
            "finding_id": self.finding_id,
            "details": self.details,
        }


def collect_evidence(context: AnalysisContext) -> list[Evidence]:
    evidence: list[Evidence] = []
    loader = context.loader_analysis
    hotkey = context.hotkey_analysis
    cfg = context.cfg_analysis
    sections = context.section_analysis
    imports = context.import_analysis
    signatures = context.signature_analysis

    # ---- loader core --------------------------------------------------
    if loader is not None and getattr(loader, "available", False):
        if loader.peb_access and loader.ldr_access:
            evidence.append(
                Evidence(
                    "loader_core",
                    1.0,
                    "PEB and loader-data access",
                    "LOADER_PEB_ACCESS",
                    {"peb": loader.peb_instruction, "ldr": loader.ldr_access},
                )
            )
        if loader.name_hash_loop:
            evidence.append(
                Evidence(
                    "loader_core",
                    1.0,
                    "ror/add name-hash loop",
                    "LOADER_HASH_LOOP",
                    {"instruction": loader.hash_instruction},
                )
            )
        if loader.export_parse:
            evidence.append(
                Evidence(
                    "loader_core",
                    1.0,
                    "manual export-directory parsing",
                    "LOADER_EXPORT_PARSE",
                    {"offsets": loader.export_offsets_found},
                )
            )
        if loader.exitprocess_hook:
            evidence.append(
                Evidence(
                    "loader_core",
                    0.75,
                    "FF 25 ExitProcess hook",
                    "LOADER_FF25_HOOK",
                )
            )
        if loader.dynamic_calls >= 3:
            evidence.append(
                Evidence(
                    "loader_core",
                    0.5,
                    f"{loader.dynamic_calls} indirect calls",
                    "",
                )
            )
        if len(loader.api_names) >= 3:
            evidence.append(
                Evidence(
                    "loader_core",
                    0.25,
                    "resolved API name cluster",
                    "LOADER_API_STRINGS",
                    {"api_names": loader.api_names},
                )
            )
        if loader.create_thread_handoff:
            evidence.append(
                Evidence(
                    "loader_core",
                    0.25,
                    "thread start address inside the EP section",
                    "LOADER_THREAD_HANDOFF",
                )
            )
        if getattr(loader, "dynamic_code_memory", False):
            evidence.append(
                Evidence(
                    "loader_core",
                    0.5,
                    "executable-memory allocation/protection in loader context",
                    "LOADER_CODE_MEMORY",
                    {
                        "dynamic_loader_api_names": list(
                            getattr(loader, "dynamic_loader_api_names", [])
                        ),
                        "runtime_loader_resolution": getattr(
                            loader, "runtime_loader_resolution", False
                        ),
                    },
                )
            )

    # ---- hotkey core --------------------------------------------------
    if hotkey is not None and getattr(hotkey, "available", False):
        if hotkey.register_hotkey_call or getattr(
            hotkey, "resolved_hotkey_call", False
        ):
            evidence.append(
                Evidence(
                    "hotkey_core",
                    1.5,
                    f"RegisterHotKey call ({hotkey.hotkey_name or '?'})",
                    "HOTKEY_REGISTER",
                    {
                        "modifiers": hotkey.modifiers,
                        "virtual_key": hotkey.virtual_key,
                        "resolution": (
                            "legacy_strict"
                            if hotkey.register_hotkey_call
                            else "tracked_dynamic_export"
                        ),
                    },
                )
            )
        if hotkey.wm_hotkey_compare:
            evidence.append(
                Evidence(
                    "hotkey_core",
                    1.0,
                    "WM_HOTKEY (0x312) comparison",
                    "HOTKEY_WM_HOTKEY",
                )
            )
        if hotkey.message_loop:
            evidence.append(
                Evidence(
                    "hotkey_core",
                    0.75,
                    "message pump around the WM_HOTKEY check",
                    "HOTKEY_MESSAGE_LOOP",
                )
            )
        if hotkey.handler_thread_create:
            evidence.append(
                Evidence(
                    "hotkey_core",
                    0.5,
                    "hotkey handler thread",
                    "HOTKEY_HANDLER_THREAD",
                )
            )

    # ---- handoff ------------------------------------------------------
    if cfg is not None and getattr(cfg, "available", False):
        if cfg.backward_handoff:
            evidence.append(
                Evidence(
                    "handoff",
                    1.0,
                    "cross-section backward hand-off",
                    "CFG_BACKWARD_HANDOFF",
                    {"target": cfg.handoff_target},
                )
            )
        if cfg.restore_jumps:
            evidence.append(
                Evidence(
                    "handoff",
                    1.0,
                    "register restore before the hand-off jump",
                    "CFG_RESTORE_AND_JUMP",
                )
            )
        if cfg.entry_register_save:
            evidence.append(
                Evidence(
                    "handoff",
                    0.5,
                    "full register save at the entry point",
                    "CFG_ENTRY_REGISTER_SAVE",
                )
            )

    # ---- structural ---------------------------------------------------
    if sections is not None:
        if sections.appended_like:
            evidence.append(
                Evidence(
                    "structural",
                    0.75,
                    "appended last section containing the entry point",
                    "SEC_APPENDED_LIKE",
                )
            )
        if sections.ep_in_last_section:
            evidence.append(
                Evidence(
                    "structural",
                    0.5,
                    "entry point in the last section",
                    "SEC_EP_IN_LAST",
                )
            )
        if (
            sections.ep_in_later_executable_section
            and sections.ep_at_section_start
        ):
            # Several legitimate binaries place the entry point in a later
            # code section; only the narrow "new section starts at the EP"
            # layout is scored (the informational finding is unchanged).
            evidence.append(
                Evidence(
                    "structural",
                    0.5,
                    "entry point starts a later executable section",
                    "SEC_EP_IN_LATER_CODE",
                    {
                        "earlier_executable_sections": list(
                            sections.earlier_executable_sections
                        )
                    },
                )
            )
        if sections.random_filler:
            evidence.append(
                Evidence(
                    "structural",
                    0.5,
                    "large near-random filler",
                    "SEC_RANDOM_FILLER",
                )
            )
        if sections.rwx_sections:
            evidence.append(
                Evidence(
                    "structural",
                    0.25,
                    "read-write-execute section",
                    "SEC_RWX",
                )
            )

    # ---- hidden island ------------------------------------------------
    if sections is not None and sections.hidden_islands:
        valid = [island for island in sections.hidden_islands if island.valid_code]
        evidence.append(
            Evidence(
                "hidden_island",
                0.75 if valid else 0.4,
                "low-entropy code island inside random data",
                "SEC_HIDDEN_ISLAND",
                {
                    "islands": [island.to_dict() for island in sections.hidden_islands]
                },
            )
        )
        if loader is not None and getattr(loader, "hidden_island_ref", False):
            evidence.append(
                Evidence(
                    "hidden_island",
                    0.5,
                    "loader data references the hidden island",
                    "LOADER_ISLAND_REF",
                    {"targets": loader.hidden_island_targets},
                )
            )

    # ---- imports ------------------------------------------------------
    if imports is not None:
        if imports.groups:
            evidence.append(
                Evidence(
                    "imports",
                    0.25,
                    "notable API groups imported statically",
                    "IMP_API_GROUPS",
                    {"groups": {k: v for k, v in imports.groups.items()}},
                )
            )
        dynamic_names = {
            api.name
            for api in imports.dynamic_apis
            if api.name not in imports.imported_names
        }
        if "RegisterHotKey" in dynamic_names:
            evidence.append(
                Evidence(
                    "imports",
                    0.5,
                    "RegisterHotKey resolved dynamically",
                    "IMP_DYNAMIC_HOTKEY",
                )
            )

    # ---- signature ----------------------------------------------------
    if signatures is not None and signatures.hits:
        evidence.append(
            Evidence(
                "signature",
                min(1.0, 0.15 * len(signatures.hits)),
                "generic signature matches",
                "SIG_MATCHES",
                {"hits": [hit.id for hit in signatures.hits]},
            )
        )

    return evidence
