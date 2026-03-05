# B17 `patch_shared_region_map`

## Re-validated from static analysis (IDA MCP)

All checks below were redone from disassembly/decompilation; old assumptions were not trusted.

### 1) Real call chain (why this path executes)

`shared_region_map_and_slide_2_np` syscall path:

1. Syscall entry points to `0xfffffe0008075560`
   (`jb17_supplement_shared_region_map_and_slide_2_np_syscall`).
2. It calls `0xfffffe0008075F98`
   (`jb17_supplement_shared_region_map_and_slide_locked`).
3. That calls `0xfffffe0008076260`
   (`jb17_patched_fn_shared_region_map_and_slide_setup`), the function containing the patch site.

This is the shared-region map+slide setup path used during dyld shared cache mapping for process startup.

### 2) The exact guard being bypassed

Inside `jb17_patched_fn_shared_region_map_and_slide_setup`:

- First mount check:
  - `0xfffffe00080769CC` (`jb17_supplement_patchpoint_cmp_mount_vs_process_root`)
  - `cmp x8, x16 ; b.eq ...`
- If that fails, it enters fallback:
  - lookup `"/private/preboot/Cryptexes"` at `0xfffffe00080769DC`
  - if lookup fails: `cbnz w0, 0xfffffe0008076D84`
- Second mount check (the patched one):
  - `0xfffffe0008076A88` (`jb17_patched_fn_patchpoint_cmp_mount_vs_preboot_mount`)
  - original: `cmp x8, x16`
  - followed by `b.ne 0xfffffe0008076D84`

Fail target:

- `0xfffffe0008076D84` (`jb17_supplement_patchpoint_fail_not_root_or_preboot`)
- reaches `mov w25, #1` (EPERM) and exits through cleanup.

So this guard is specifically "shared cache vnode mount must match either process root mount or preboot Cryptex mount".

### 3) What the patch changes

At `0xfffffe0008076A88`:

- before: `cmp x8, x16`
- after:  `cmp x0, x0`

Effect:

- The following `b.ne` is never taken.
- If preboot lookup succeeded, the "mount mismatch vs preboot Cryptex" rejection is neutralized.
- The lookup-failure branch at `0xfffffe00080769F4` is unchanged.

## Why this is needed for unsigned binaries / launchd dylib flow

In this jailbreak flow, process startup still needs successful shared-region map+slide. If this mount policy returns EPERM, dyld shared cache setup fails before normal userland execution continues. That blocks practical launch of unsigned/injected workflows (including launchd dylib-injection scenarios that depend on early process bring-up).

So B17 is not "generic code-sign bypass"; it is a targeted bypass of a mount-origin policy in shared-region setup that otherwise rejects the map request.

## IDA rename markers added

Two groups requested were applied in IDA:

- `supplement` group:
  - `jb17_supplement_shared_region_map_and_slide_2_np_syscall`
  - `jb17_supplement_shared_region_map_and_slide_locked`
  - `jb17_supplement_patchpoint_cmp_mount_vs_process_root`
  - `jb17_supplement_patchpoint_preboot_lookup_begin`
  - `jb17_supplement_patchpoint_fail_not_root_or_preboot`
- `patched function` group:
  - `jb17_patched_fn_shared_region_map_and_slide_setup`
  - `jb17_patched_fn_patchpoint_cmp_mount_vs_preboot_mount`
  - `jb17_patched_fn_patchpoint_bne_fail_preboot_mount`

## Risk

This weakens a kernel policy that constrains shared-cache mapping source mounts, so it broadens accepted mapping contexts and may reduce expected filesystem trust boundaries.

## Symbol Consistency Audit (2026-03-05)
- Status: `partial`
- Recovered symbols include `_shared_region_map_and_slide` family, but not every internal setup helper name used in this doc.
- Path-level conclusions remain based on disassembly/xref consistency.

## Patch Metadata
- Patch document: `patch_shared_region_map.md` (B17).
- Primary patcher module: `scripts/patchers/kernel_jb_patch_shared_region.py`.
- Analysis mode: static binary analysis (IDA-MCP + disassembly + recovered symbols), no runtime patch execution.

## Patch Goal
Neutralize a shared-region mount-origin comparison guard that returns EPERM in map-and-slide setup.

## Target Function(s) and Binary Location
- Primary target: shared-region setup at `0xfffffe0008076260` (analyst label).
- Patchpoint: `0xfffffe0008076a88` (`cmp x8,x16` -> `cmp x0,x0`).

## Kernel Source File Location
- Expected XNU source: `osfmk/vm/vm_shared_region.c` (shared region map-and-slide setup path).
- Confidence: `high`.

## Function Call Stack
- Upstream and downstream call-paths are validated in the existing call-trace sections in this document.
- Entry -> policy dispatch -> patched target -> return-path semantics are covered with concrete addresses/xrefs.

## Patch Hit Points
- Exact hit points (VA/file offset/bytes/asm before->after) are documented in the existing patch-site section(s).
- This patch uses strict in-function context matching before byte replacement to avoid cross-function false hits.

## Current Patch Search Logic
- Implemented in `scripts/patchers/kernel_jb_patch_shared_region.py`.
- Uses string anchors + instruction-pattern constraints + structural filters (for example callsite shape, branch form, register/imm checks).
- Ambiguous matches are rejected; patch only proceeds when a unique semantically-correct site is found.

## Pseudocode (Before)
```c
if (mount != proc_root_mount && mount != preboot_mount) {
    return EPERM;
}
```

## Pseudocode (After)
```c
if (mount != mount) {
    return EPERM;
}
```

## Validation (Static Evidence)
- Verified with IDA-MCP disassembly/decompilation, xrefs, and callgraph context for the selected site.
- Cross-checked against recovered symbols in `research/kernel_info/json/kernelcache.research.vphone600.bin.symbols.json`.
- Address-level evidence in this document is consistent with patcher matcher intent.

## Expected Failure/Panic if Unpatched
- Shared-region setup returns EPERM on mount-origin mismatch; dyld shared cache mapping for startup can fail.

## Risk / Side Effects
- This patch weakens a kernel policy gate by design and can broaden behavior beyond stock security assumptions.
- Potential side effects include reduced diagnostics fidelity and wider privileged surface for patched workflows.

## Symbol Consistency Check
- Recovered-symbol status in `kernelcache.research.vphone600.bin.symbols.json`: `partial`.
- Canonical symbol hit(s): none (alias-based static matching used).
- Where canonical names are absent, this document relies on address-level control-flow and instruction evidence; analyst aliases are explicitly marked as aliases.

## Open Questions and Confidence
- Open questions: unresolved naming gaps may remain where recovered symbols are incomplete for this firmware build.
- Overall confidence for this patch analysis: `medium`.

## Evidence Appendix
- Detailed addresses, xrefs, and rationale are preserved in the existing analysis sections above.
- For byte-for-byte patch details, refer to the patch-site and call-trace subsections in this file.
