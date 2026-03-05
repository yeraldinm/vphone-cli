# A4 `patch_sandbox_hooks_extended`

## Patch Goal
Bulk-stub extended sandbox MAC hooks to success-return stubs (`mov x0,#0 ; ret`).

## Binary Targets (IDA + Recovered Symbols)
- Seatbelt policy config region:
  - `mpc_name` -> `"Sandbox"`
  - `mpc_fullname` -> `"Seatbelt sandbox policy"`
  - `mpc_ops` table at `0xfffffe0007a66d20`
- Extended indices patched: 26 total (245, 249, 250, ..., 316).
- Example resolved entries:
  - idx245 -> `0xfffffe00093b9110`
  - idx258 -> `0xfffffe00093b68ec`
  - idx316 -> `0xfffffe00093b3b18`

## Call-Stack Analysis
- These are data-dispatch hooks in `mac_policy_ops`.
- Runtime path is indirect:
  - MAC check site -> policy dispatch -> `ops[index]` hook target.
- Direct BL callers are not expected for most entries.

## Patch-Site / Byte-Level Change
For each resolved hook entry `H`:
- `H + 0x0`:
  - before: usually `PACIBSP`
  - after bytes: `00 00 80 D2` (`mov x0, #0`)
- `H + 0x4`:
  - before: original prologue instruction
  - after bytes: `C0 03 5F D6` (`ret`)

## Pseudocode (Before)
```c
int hook_X(args...) {
    // full sandbox policy logic
    return policy_result;
}
```

## Pseudocode (After)
```c
int hook_X(args...) {
    return 0;
}
```

## Symbol Consistency
- `mac_policy_ops` structural recovery is consistent.
- Individual hook names are index-mapped from patcher policy list, not fully recovered symbol names for every entry.
