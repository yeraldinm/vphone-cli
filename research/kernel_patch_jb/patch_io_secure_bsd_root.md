# B19 `patch_io_secure_bsd_root`

## Patch Goal
Bypass secure-root enforcement branch so the checked path does not block execution.

## Binary Targets (IDA + Recovered Symbols)
- Recovered symbol: `IOSecureBSDRoot` at `0xfffffe0008297fd8`.
- Additional fallback function observed by string+context matching:
  - `sub_FFFFFE000836E168` (AppleARMPE call path with `SecureRoot` / `SecureRootName` references)
- Strict branch candidate used by current fallback-style logic:
  - `0xfffffe000836e1f0` (`CBZ W0, ...`) after `BLRAA`

## Call-Stack Analysis
- `IOSecureBSDRoot` is the named entrypoint for secure-root handling.
- `sub_FFFFFE000836E168` is reached through platform-dispatch data refs (vtable-style), not direct BL callers.

## Patch-Site / Byte-Level Change
- Candidate patch site: `0xfffffe000836e1f0`
- Before:
  - bytes: `20 0D 00 34`
  - asm: `CBZ W0, loc_FFFFFE000836E394`
- After:
  - bytes: `69 00 00 14`
  - asm: `B #0x1A4`

## Pseudocode (Before)
```c
status = callback(...);
if (status == 0) {
    goto secure_root_pass_path;
}
// fail / alternate handling
```

## Pseudocode (After)
```c
goto secure_root_pass_path;   // unconditional
```

## Symbol Consistency
- `IOSecureBSDRoot` symbol is recovered and trustworthy as the primary semantic target.
- Current fallback patch site is in a related dispatch function; this is semantically plausible but should be treated as lower confidence than a direct in-symbol site.
