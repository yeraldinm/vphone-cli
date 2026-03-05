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
