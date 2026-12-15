"""Report generation package."""

from .report import (
    TOOL_NAME,
    TOOL_VERSION,
    format_batch_summary,
    format_result_text,
    print_batch_summary,
    print_result,
    results_to_payload,
    write_json_report,
)

__all__ = [
    "TOOL_NAME",
    "TOOL_VERSION",
    "format_batch_summary",
    "format_result_text",
    "print_batch_summary",
    "print_result",
    "results_to_payload",
    "write_json_report",
]
