# B18 `patch_nvram_verify_permission`

## Patch Goal
Bypass a permission gate in NVRAM verifyPermission flow by NOP-ing a bit-test branch.

## Binary Targets (IDA + Recovered Symbols)
- Recovered symbol: `__ZL16verifyPermission16IONVRAMOperationPKhPKcbb` at `0xfffffe0008240ad8`.
- Entitlement anchor string:
  - `"com.apple.private.iokit.nvram-write-access"` at `0xfffffe00070a28b4`
  - xref in target function at `0xfffffe0008240cfc`.

## Call-Stack Analysis
- Representative callers of verifyPermission function:
  - `sub_FFFFFE0008240104`
  - `sub_FFFFFE0008240970`
  - `sub_FFFFFE0008241614`
  - `sub_FFFFFE0008243850`
  - `sub_FFFFFE000824756C`
- The function is reused across multiple NVRAM operation flows.

## Patch-Site / Byte-Level Change
- Patch site: `0xfffffe0008240b80`
- Before:
  - bytes: `88 02 00 36`
  - asm: `TBZ W8, #0, loc_FFFFFE0008240BD0`
- After:
  - bytes: `1F 20 03 D5`
  - asm: `NOP`

## Pseudocode (Before)
```c
if ((perm_flags & BIT0) == 0) {
    goto deny_path;
}
```

## Pseudocode (After)
```c
// branch removed
// fall through to permit-path logic
```

## Symbol Consistency
- Recovered symbol name and entitlement-string context are consistent.
