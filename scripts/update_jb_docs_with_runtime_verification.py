#!/usr/bin/env python3
"""
Append runtime + IDA verification results to JB patch docs.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List


ROOT = Path(__file__).resolve().parents[1]
DOC_DIR = ROOT / "research" / "kernel_patch_jb"
RUNTIME_DIR = DOC_DIR / "runtime_verification"
RUNTIME_REPORT = RUNTIME_DIR / "runtime_verification_report.json"
IDA_REPORT = RUNTIME_DIR / "ida_runtime_patch_points.json"
PATCH_COMPARISON = ROOT / "research" / "patch_comparison_all_variants.md"

SECTION_TITLE = "## Runtime + IDA Verification (2026-03-05)"
SECTION_END = "<!-- END_RUNTIME_IDA_VERIFICATION_2026_03_05 -->"


# High-risk list is driven by current scheduler policy.
# Keep empty unless methods are explicitly re-classified as high-impact.
HIGH_RISK_METHODS = set()


def verdict_for(method: str, status: str, scheduled: bool) -> str:
    if status == "error":
        return "harmful"
    if status == "nohit":
        return "questionable" if scheduled else "redundant"
    return "valid" if scheduled else "questionable"


def recommendation_for(method: str, status: str, scheduled: bool) -> str:
    if status == "error":
        return "Disable this patch path immediately; fix matcher/logic before re-enable."
    if status == "nohit" and scheduled:
        return "Patch is scheduled but not hitting on this kernel; remove from active schedule or rewrite matcher."
    if status == "nohit" and not scheduled:
        return "Keep disabled; matcher currently does not hit and patch is not contributing."
    if not scheduled and method in HIGH_RISK_METHODS:
        return "Gate behind explicit feature flag; enable only with targeted boot/runtime regression testing."
    if not scheduled:
        return "Hit is valid but patch is inactive in find_all(); enable only after staged validation."
    return "Keep enabled for this kernel build; continue monitoring for pattern drift."


def to_hex_u64(v: int | None) -> str:
    if v is None:
        return "n/a"
    return f"0x{v:016X}"


def format_key_points(method_entry: dict, ida_rows: List[dict], limit: int = 6) -> List[str]:
    by_va = {r["va_hex"]: r for r in ida_rows}
    out: List[str] = []
    for patch in method_entry["patches"][:limit]:
        ida = by_va.get(patch["va_hex"], {})
        func = ida.get("ida_func_name") or "code-cave/data"
        out.append(
            f"- `{patch['va_hex']}` (`{func}`): {patch['description']} | `{patch['before_bytes_hex']} -> {patch['after_bytes_hex']}`"
        )
    return out


def upsert_section(content: str, section: str) -> str:
    if SECTION_TITLE in content and SECTION_END in content:
        start = content.index(SECTION_TITLE)
        end = content.index(SECTION_END) + len(SECTION_END)
        prefix = content[:start].rstrip()
        suffix = content[end:].lstrip("\n")
        merged = prefix + "\n\n" + section + "\n"
        if suffix:
            merged += "\n" + suffix
        return merged
    return content.rstrip() + "\n\n" + section + "\n"


def main() -> None:
    runtime = json.loads(RUNTIME_REPORT.read_text(encoding="utf-8"))
    ida_rows: List[dict] = []
    ida_status = "ok"
    ida_status_detail = "IDA runtime mapping loaded."
    if not IDA_REPORT.exists():
        ida_status = "missing"
        ida_status_detail = "IDA runtime mapping file is missing; runtime-only evidence used."
    else:
        try:
            ida_rows = json.loads(IDA_REPORT.read_text(encoding="utf-8"))
        except Exception:
            ida_status = "invalid"
            ida_status_detail = "IDA runtime mapping file is unreadable/invalid; runtime-only evidence used."
            ida_rows = []

    methods = {m["method"]: m for m in runtime["methods"]}
    scheduled = set(runtime["scheduler_coverage"]["methods_scheduled"])
    ida_by_method: Dict[str, List[dict]] = {}
    for row in ida_rows:
        ida_by_method.setdefault(row["method"], []).append(row)

    now_utc = datetime.now(timezone.utc).isoformat()
    kernel_input = runtime["meta"]["kernel_input"]
    base_va_hex = runtime["meta"]["base_va_hex"]
    runtime_patch_rows = sum(m["patch_count"] for m in runtime["methods"])
    if ida_status == "ok" and len(ida_rows) != runtime_patch_rows:
        ida_status = "stale_or_partial"
        ida_status_detail = (
            f"IDA rows ({len(ida_rows)}) do not match runtime rows ({runtime_patch_rows}); "
            "runtime evidence is authoritative for this pass."
        )
    artifacts_line_1 = "- Artifacts: `research/kernel_patch_jb/runtime_verification/runtime_verification_report.json`"
    artifacts_line_2 = "- Artifacts: `research/kernel_patch_jb/runtime_verification/ida_runtime_patch_points.json`"

    for doc in sorted(DOC_DIR.glob("patch_*.md")):
        method = doc.stem
        if method not in methods:
            continue
        m = methods[method]
        rows = ida_by_method.get(method, [])
        with_func = sum(1 for r in rows if r.get("ida_func_name"))
        no_func = len(rows) - with_func
        unique_funcs = sorted({r["ida_func_name"] for r in rows if r.get("ida_func_name")})
        scheduled_flag = method in scheduled
        verdict = verdict_for(method, m["status"], scheduled_flag)
        recommendation = recommendation_for(method, m["status"], scheduled_flag)

        lines: List[str] = []
        lines.append(SECTION_TITLE)
        lines.append("")
        lines.append(f"- Verification timestamp (UTC): `{now_utc}`")
        lines.append(f"- Kernel input: `{kernel_input}`")
        lines.append(f"- Base VA: `{base_va_hex}`")
        lines.append(
            f"- Runtime status: `{m['status']}` ({m['patch_count']} patch writes, method_return={m['method_return']})"
        )
        lines.append(f"- Included in `KernelJBPatcher.find_all()`: `{scheduled_flag}`")
        lines.append(
            f"- IDA mapping: `{with_func}/{len(rows)}` points in recognized functions; `{no_func}` points are code-cave/data-table writes."
        )
        lines.append(f"- IDA mapping status: `{ida_status}` ({ida_status_detail})")
        if unique_funcs:
            lines.append(
                "- IDA function sample: " + ", ".join(f"`{name}`" for name in unique_funcs[:6])
            )
        lines.append(f"- Verdict: `{verdict}`")
        lines.append(f"- Recommendation: {recommendation}")
        if method in HIGH_RISK_METHODS:
            lines.append(
                "- Risk note: broad policy bypass / syscall or hook redirection; regression blast radius is high."
            )
        lines.append("- Key verified points:")
        key_points = format_key_points(m, rows)
        if key_points:
            lines.extend(key_points)
        else:
            lines.append("- none (no dynamic hit points on this kernel)")
        lines.append(artifacts_line_1)
        lines.append(artifacts_line_2)
        lines.append(SECTION_END)

        section = "\n".join(lines)
        content = doc.read_text(encoding="utf-8")
        doc.write_text(upsert_section(content, section), encoding="utf-8")

    # Update cross-variant comparison document with this pass summary.
    comp = PATCH_COMPARISON.read_text(encoding="utf-8")
    summary_title = "## JB Runtime + IDA Verification Pass (2026-03-05)"
    summary_end = "<!-- END_JB_RUNTIME_IDA_VERIFICATION_2026_03_05 -->"
    status_counts = {}
    for item in runtime["methods"]:
        status_counts[item["status"]] = status_counts.get(item["status"], 0) + 1
    unscheduled = runtime["scheduler_coverage"]["doc_methods_unscheduled"]
    nohit = [m["method"] for m in runtime["methods"] if m["status"] != "hit"]

    sum_lines = [
        summary_title,
        "",
        f"- Timestamp (UTC): `{now_utc}`",
        f"- Kernel input: `{kernel_input}`",
        f"- Runtime status counts: `{status_counts}`",
        f"- IDA mapping status: `{ida_status}` ({ida_status_detail})",
        f"- Doc patch methods not in `find_all()`: `{len(unscheduled)}`",
        "- Unscheduled methods: " + ", ".join(f"`{m}`" for m in unscheduled),
        f"- Non-hit methods on this kernel: `{', '.join(nohit)}`",
        "- Recommended immediate action: keep `patch_post_validation_additional` and `patch_syscallmask_apply_to_proc` disabled until matcher refresh.",
        "- Recommended immediate action: treat `patch_hook_cred_label_update_execve`, `patch_kcall10`, and `patch_sandbox_hooks_extended` as high-risk, feature-gated patches.",
        "- Scheduler hardening in `scripts/patchers/kernel_jb.py`: safe default plan with env-gated optional/high-risk methods.",
        "- Operator entrypoints: `make jb_verify_runtime KERNEL_PATH=... WORKERS=8`, `make jb_update_runtime_docs`.",
        artifacts_line_1,
        artifacts_line_2,
        summary_end,
    ]
    summary_block = "\n".join(sum_lines)

    if summary_title in comp and summary_end in comp:
        s = comp.index(summary_title)
        e = comp.index(summary_end) + len(summary_end)
        comp = comp[:s].rstrip() + "\n\n" + summary_block + "\n" + comp[e:].lstrip("\n")
    else:
        comp = comp.rstrip() + "\n\n" + summary_block + "\n"
    PATCH_COMPARISON.write_text(comp, encoding="utf-8")


if __name__ == "__main__":
    main()
