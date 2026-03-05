# B15 `patch_task_for_pid`

## Patch Goal
Suppress one `proc_ro` security-state copy in task-for-pid flow by NOP-ing the second `ldr w?, [x?, #0x490]` pair.

## Binary Targets (IDA + Recovered Symbols)
- Recovered symbol related to API path:
  - `task_for_pid_trap` at `0xfffffe0007fd12dc`
- Heuristic-resolved patch function (unique under strict matcher):
  - `0xfffffe000800cffc`
- Patch site:
  - `0xfffffe000800d120` (`LDR W8, [X20,#0x490]`)
- Data-table reference to this function:
  - `0xfffffe00077424a8` (indirect dispatch/table-style use)

## Call-Stack Analysis
- This path is mostly table/dispatch-driven, with sparse direct BL callers.
- The selected function uniquely matched:
  - >=2 `ldr #0x490 + str #0xc` pairs
  - >=2 `ldadda`
  - `movk ..., #0xc8a2`
  - high-caller BL target profile

## Patch-Site / Byte-Level Change
- Patch site: `0xfffffe000800d120`
- Before:
  - bytes: `88 92 44 B9`
  - asm: `LDR W8, [X20,#0x490]`
- After:
  - bytes: `1F 20 03 D5`
  - asm: `NOP`

## Pseudocode (Before)
```c
dst->security = src->proc_ro_security;   // second copy point
```

## Pseudocode (After)
```c
// second security copy removed
```

## Symbol Consistency
- `task_for_pid_trap` symbol exists, but strict patch-site matcher resolves a different helper routine.
- This mismatch is explicitly tracked and should remain under verification.
