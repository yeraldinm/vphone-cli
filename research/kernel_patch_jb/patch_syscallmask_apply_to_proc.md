# C22 `patch_syscallmask_apply_to_proc`

## Patch Goal
Inject a shellcode detour into legacy `_syscallmask_apply_to_proc`-shape logic to install custom syscall filter mask handling.

## Binary Targets (IDA + Recovered Symbols)
- String anchors:
  - `"syscallmask.c"` at `0xfffffe0007609236`
  - `"sandbox.syscallmasks"` at `0xfffffe000760933c`
- Related recovered functions in the cluster:
  - `_profile_syscallmask_destroy` at `0xfffffe00093ae6a4`
  - `_sandbox_syscallmask_destroy` at `0xfffffe00093ae984`
  - `_sandbox_syscallmask_create` at `0xfffffe00093aea34`
  - `_hook_policy_init` at `0xfffffe00093c1a54`

## Call-Stack Analysis
- Current firmware exposes syscallmask create/destroy/hook-policy flows.
- Legacy apply-to-proc prologue shape required by C22 shellcode was not found in anchor-near candidates.

## Patch-Site / Byte-Level Change
- Required legacy signature (strict):
  - `cbz x2` and `mov x19,x0 ; mov x20,x1 ; mov x21,x2 ; mov x22,x3` in early prologue.
- Validation result on current image: no valid candidate.
- Therefore expected behavior is fail-closed:
  - no cave writes
  - no branch redirection emitted.

## Pseudocode (Before)
```c
// current firmware path differs from legacy apply_to_proc shape
apply_or_policy_update(...);
```

## Pseudocode (After)
```c
// no patch emitted on this build (fail-closed)
apply_or_policy_update(...);
```

## Symbol Consistency
- Recovered symbols exist for syscallmask create/destroy helpers.
- `_syscallmask_apply_to_proc` symbol is not recovered and legacy signature does not match current binary layout.
