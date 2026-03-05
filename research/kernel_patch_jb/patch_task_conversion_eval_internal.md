# A3 `patch_task_conversion_eval_internal`

## Patch Goal
Neutralize a task-conversion compare guard by replacing `cmp Xn, x0` with `cmp xzr, xzr` at the validated guard site.

## Binary Targets (IDA + Recovered Symbols)
- High-confidence control function (IPC/task conversion cluster):
  - `sub_FFFFFE0007B10334` (contains `ipc_tt.c` + pineapple assertion path)
- Validated compare site:
  - `0xfffffe0007b10400`: `CMP X9, X0`

## Call-Stack Analysis
Representative callers of `sub_FFFFFE0007B10334`:
- `sub_FFFFFE0007B10118`
- `sub_FFFFFE0007B109C0`
- `sub_FFFFFE0007B10E70`
- `sub_FFFFFE0007B11B1C`
- `sub_FFFFFE0007B12200`

Local control motif at patch site:
- `LDR X9, [...]`
- `CMP X9, X0`
- `B.EQ ...`
- `CMP X9, X1`
- `B.EQ ...`
- downstream call + `CBZ/CBNZ W0`

## Patch-Site / Byte-Level Change
- Patch site: `0xfffffe0007b10400`
- Before:
  - bytes: `3F 01 00 EB`
  - asm: `CMP X9, X0`
- After:
  - bytes: `FF 03 1F EB`
  - asm: `CMP XZR, XZR`

## Pseudocode (Before)
```c
if (ref == task0) goto allow;
if (ref == task1) goto allow_alt;
```

## Pseudocode (After)
```c
if (true) goto allow;   // compare neutralized
```

## Symbol Consistency
- Exact symbol name `task_conversion_eval_internal` is not recovered.
- Function behavior and string context (`ipc_tt.c` / task-thread assertion text) are consistent with task-conversion guard semantics.
