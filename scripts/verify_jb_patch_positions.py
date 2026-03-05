#!/usr/bin/env python3
"""
verify_jb_patch_positions.py

Run per-method JB kernel patch verification in 8 parallel workstreams.
Outputs structured runtime evidence for each patch method:
- patch hit offsets (FOFF/VA)
- before/after bytes
- before/after instruction text (best effort)
- execution status (hit/nohit/error)

Pipeline model:
1) Load provided kernel (raw Mach-O or IM4P) using fw_patch.load_firmware.
2) Apply base kernel patches (KernelPatcher) once to build the "JB input" image.
3) For each JB method, run method on a fresh copy of base-patched bytes.
4) Save artifacts as JSON and Markdown summary.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import time
import traceback
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Tuple

from fw_patch import load_firmware
from patchers.kernel import KernelPatcher
from patchers.kernel_jb import KernelJBPatcher


AGENT_GROUPS: Dict[str, List[str]] = {
    "agent_1": [
        "patch_amfi_cdhash_in_trustcache",
        "patch_amfi_execve_kill_path",
        "patch_cred_label_update_execve",
    ],
    "agent_2": [
        "patch_bsd_init_auth",
        "patch_convert_port_to_map",
        "patch_dounmount",
    ],
    "agent_3": [
        "patch_hook_cred_label_update_execve",
        "patch_io_secure_bsd_root",
        "patch_kcall10",
    ],
    "agent_4": [
        "patch_load_dylinker",
        "patch_mac_mount",
        "patch_nvram_verify_permission",
    ],
    "agent_5": [
        "patch_post_validation_additional",
        "patch_proc_pidinfo",
        "patch_proc_security_policy",
    ],
    "agent_6": [
        "patch_sandbox_hooks_extended",
        "patch_shared_region_map",
        "patch_spawn_validate_persona",
    ],
    "agent_7": [
        "patch_syscallmask_apply_to_proc",
        "patch_task_conversion_eval_internal",
        "patch_task_for_pid",
    ],
    "agent_8": [
        "patch_thid_should_crash",
        "patch_vm_fault_enter_prepare",
        "patch_vm_map_protect",
    ],
}


def _hex(data: bytes) -> str:
    return data.hex()


def _safe_disasm_lines(patcher: KernelJBPatcher, buf: bytes, off: int, count: int) -> List[str]:
    if count <= 0:
        count = 1
    insns = patcher._disas_n(buf, off, count)  # internal helper
    lines: List[str] = []
    for insn in insns:
        lines.append(f"0x{insn.address:08X}: {insn.mnemonic} {insn.op_str}".rstrip())
    return lines


def _verify_method(base_bytes: bytes, method_name: str) -> dict:
    start = time.perf_counter()
    data = bytearray(base_bytes)
    patcher = KernelJBPatcher(data, verbose=False)
    before_image = bytes(data)
    method = getattr(patcher, method_name)

    error = None
    method_return = None
    try:
        method_return = method()
    except Exception:
        error = traceback.format_exc()

    patches = sorted(patcher.patches, key=lambda x: x[0])
    patch_items = []
    for off, patch_bytes, desc in patches:
        patch_len = len(patch_bytes)
        before_bytes = before_image[off : off + patch_len]
        insn_count = max(1, patch_len // 4)
        func_start = patcher.find_function_start(off)
        patch_items.append(
            {
                "foff": off,
                "foff_hex": f"0x{off:08X}",
                "va": patcher._va(off),
                "va_hex": f"0x{patcher._va(off):016X}",
                "size": patch_len,
                "description": desc,
                "function_start_foff": func_start if func_start >= 0 else None,
                "function_start_foff_hex": f"0x{func_start:08X}" if func_start >= 0 else None,
                "function_start_va": patcher._va(func_start) if func_start >= 0 else None,
                "function_start_va_hex": (
                    f"0x{patcher._va(func_start):016X}" if func_start >= 0 else None
                ),
                "before_bytes_hex": _hex(before_bytes),
                "after_bytes_hex": _hex(bytes(patch_bytes)),
                "before_insns": _safe_disasm_lines(patcher, before_image, off, insn_count),
                "after_insns": _safe_disasm_lines(patcher, bytes(patch_bytes), off, insn_count),
            }
        )

    dt = time.perf_counter() - start
    if error:
        status = "error"
    elif not patch_items:
        status = "nohit"
    else:
        status = "hit"

    return {
        "method": method_name,
        "status": status,
        "method_return": method_return,
        "patch_count": len(patch_items),
        "duration_sec": round(dt, 4),
        "error": error,
        "patches": patch_items,
    }


@dataclass
class WorkerResult:
    agent: str
    methods: List[str]
    results: List[dict]


def _run_agent(agent: str, methods: List[str], base_raw_path: str) -> WorkerResult:
    base_bytes = Path(base_raw_path).read_bytes()
    results = [_verify_method(base_bytes, method) for method in methods]
    return WorkerResult(agent=agent, methods=methods, results=results)


def _write_markdown_summary(path: Path, report: dict) -> None:
    lines: List[str] = []
    lines.append("# JB Runtime Patch Verification Summary")
    lines.append("")
    lines.append(f"- generated_at_utc: `{report['meta']['generated_at_utc']}`")
    lines.append(f"- kernel_input: `{report['meta']['kernel_input']}`")
    lines.append(f"- kernel_format: `{report['meta']['kernel_format']}`")
    lines.append(f"- base_va: `{report['meta']['base_va_hex']}`")
    lines.append(f"- base_patch_count: `{report['meta']['base_patch_count']}`")
    lines.append("")
    lines.append("## Scheduler Coverage")
    lines.append("")
    lines.append(
        f"- methods_defined: `{report['scheduler_coverage']['methods_defined_count']}`"
    )
    lines.append(
        f"- methods_in_find_all: `{report['scheduler_coverage']['methods_scheduled_count']}`"
    )
    lines.append(
        f"- doc_methods_unscheduled: `{len(report['scheduler_coverage']['doc_methods_unscheduled'])}`"
    )
    if report["scheduler_coverage"]["doc_methods_unscheduled"]:
        for m in report["scheduler_coverage"]["doc_methods_unscheduled"]:
            lines.append(f"  - `{m}`")
    lines.append("")
    lines.append("## Method Results")
    lines.append("")
    lines.append("| Method | Status | Patch Count | Duration(s) |")
    lines.append("|---|---:|---:|---:|")
    for item in report["methods"]:
        lines.append(
            f"| `{item['method']}` | `{item['status']}` | {item['patch_count']} | {item['duration_sec']:.4f} |"
        )
    lines.append("")
    lines.append("## Patch Hits")
    lines.append("")
    for item in report["methods"]:
        if item["patch_count"] == 0:
            continue
        lines.append(f"### `{item['method']}`")
        for p in item["patches"]:
            lines.append(
                f"- `{p['foff_hex']}` / `{p['va_hex']}` / {p['description']} / bytes `{p['before_bytes_hex']} -> {p['after_bytes_hex']}`"
            )
        lines.append("")

    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description="Verify JB kernel patch hit locations")
    parser.add_argument("kernel_path", help="Path to kernelcache file (raw or IM4P)")
    parser.add_argument(
        "--out-dir",
        default="research/kernel_patch_jb/runtime_verification",
        help="Output directory for artifacts",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=8,
        help="Parallel worker count (default: 8)",
    )
    parser.add_argument(
        "--keep-base-raw",
        action="store_true",
        help="Keep temporary base-patched raw kernel image in output directory",
    )
    args = parser.parse_args()

    out_dir = Path(args.out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    # 1) Load kernel
    im4p, data, was_im4p, _original_raw = load_firmware(args.kernel_path)
    _ = im4p
    kernel_format = "IM4P" if was_im4p else "raw"

    # 2) Build base-patched image
    base_data = bytearray(data)
    base_patcher = KernelPatcher(base_data, verbose=False)
    base_patch_count = base_patcher.apply()
    base_raw_path = out_dir / "kernelcache.base_patched.raw"
    base_raw_path.write_bytes(bytes(base_data))

    # 3) Parallel JB method verification
    methods_defined = sorted(
        m
        for m in dir(KernelJBPatcher)
        if m.startswith("patch_") and callable(getattr(KernelJBPatcher, m))
    )
    plan_probe = KernelJBPatcher(bytearray(base_data), verbose=False)
    scheduled_methods = list(plan_probe._build_method_plan())
    legacy_scheduled_methods = list(
        KernelJBPatcher._GROUP_AB_METHODS + KernelJBPatcher._GROUP_C_METHODS
    )
    doc_methods = [m for group in AGENT_GROUPS.values() for m in group]

    run_workers = min(max(args.workers, 1), len(AGENT_GROUPS))
    futures = []
    results_by_agent: Dict[str, WorkerResult] = {}
    with concurrent.futures.ProcessPoolExecutor(max_workers=run_workers) as ex:
        for agent, methods in AGENT_GROUPS.items():
            futures.append(ex.submit(_run_agent, agent, methods, str(base_raw_path)))
        for fut in concurrent.futures.as_completed(futures):
            wr = fut.result()
            results_by_agent[wr.agent] = wr

    if not args.keep_base_raw and base_raw_path.exists():
        base_raw_path.unlink()

    method_results: List[dict] = []
    for agent in sorted(results_by_agent.keys()):
        for item in results_by_agent[agent].results:
            item["agent"] = agent
            method_results.append(item)
    method_results.sort(key=lambda x: x["method"])

    report = {
        "meta": {
            "generated_at_utc": datetime.now(timezone.utc).isoformat(),
            "kernel_input": os.path.abspath(args.kernel_path),
            "kernel_format": kernel_format,
            "kernel_size_unpacked": len(data),
            "base_va": base_patcher.base_va,
            "base_va_hex": f"0x{base_patcher.base_va:016X}",
            "base_patch_count": base_patch_count,
            "workers": run_workers,
            "agent_groups": AGENT_GROUPS,
        },
        "scheduler_coverage": {
            "methods_defined_count": len(methods_defined),
            "methods_scheduled_count": len(scheduled_methods),
            "methods_defined": methods_defined,
            "methods_scheduled": scheduled_methods,
            "legacy_methods_scheduled_count": len(legacy_scheduled_methods),
            "legacy_methods_scheduled": legacy_scheduled_methods,
            "doc_methods": doc_methods,
            "doc_methods_unscheduled": sorted(m for m in doc_methods if m not in scheduled_methods),
        },
        "methods": method_results,
    }

    json_path = out_dir / "runtime_verification_report.json"
    md_path = out_dir / "runtime_verification_summary.md"
    json_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    _write_markdown_summary(md_path, report)

    # Convenience file for IDA batch address lookup.
    ida_addrs = sorted(
        {
            p["va_hex"]
            for item in method_results
            for p in item["patches"]
        }
    )
    (out_dir / "runtime_patch_va_list.txt").write_text("\n".join(ida_addrs) + "\n", encoding="utf-8")

    print(f"[+] Wrote JSON: {json_path}")
    print(f"[+] Wrote MD:   {md_path}")
    print(f"[+] Wrote VAs:  {out_dir / 'runtime_patch_va_list.txt'}")
    if args.keep_base_raw:
        print(f"[+] Kept base raw: {base_raw_path}")


if __name__ == "__main__":
    main()
