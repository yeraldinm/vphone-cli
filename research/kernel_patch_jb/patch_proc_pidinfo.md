# B7 `patch_proc_pidinfo`

## Patch Goal
NOP early pid/proc guard branches in proc-info handling to avoid early rejection.

## Binary Targets (IDA + Recovered Symbols)
- Recovered symbols:
  - `proc_info` at `0xfffffe000806d4dc`
  - `proc_info_internal` at `0xfffffe000806d520`
- Pattern anchor candidate (switch-like prologue shape) resolved in:
  - function region starting near `0xfffffe000806ded8` (inside `proc_info_internal`).
- First two early guards selected:
  - `0xfffffe000806df38`: `CBZ X0, ...`
  - `0xfffffe000806df40`: `CBZ W20, ...`

## Call-Stack Analysis
- Caller into anchored proc-info internal path:
  - `sub_FFFFFE000806D520`/internal wrapper chain (`xrefs_to` includes `sub_FFFFFE000806D520` region via `0xfffffe000806d754`).
- Both guards are in early prologue validation gates.

## Patch-Site / Byte-Level Change
- Site A `0xfffffe000806df38`:
  - before bytes: `E0 40 00 B4` (`CBZ X0, ...`)
  - after bytes:  `1F 20 03 D5` (`NOP`)
- Site B `0xfffffe000806df40`:
  - before bytes: `34 41 00 34` (`CBZ W20, ...`)
  - after bytes:  `1F 20 03 D5` (`NOP`)

## Pseudocode (Before)
```c
if (proc_ptr == NULL) return EINVAL;
if (pid_or_flavor_guard == 0) return EINVAL;
```

## Pseudocode (After)
```c
// both early guards removed
// continue into proc_info processing path
```

## Symbol Consistency
- `proc_info` / `proc_info_internal` recovered names align with the located anchor context.
- Exact `proc_pidinfo` symbol itself is not recovered, but behavior-level matching is consistent.
