# B9 `patch_vm_fault_enter_prepare`

## Patch Goal
NOP a strict state/permission check site in `vm_fault_enter_prepare` identified by the `BL -> LDRB [..,#0x2c] -> TBZ/TBNZ` fingerprint.

## Binary Targets (IDA + Recovered Symbols)
- Recovered symbol: `vm_fault_enter_prepare` at `0xfffffe0007bb8818`.
- Anchor string: `"vm_fault_enter_prepare"` at `0xfffffe0007048ec8`.
- String xrefs in this function: `0xfffffe0007bb88c4`, `0xfffffe0007bb944c`.

## Call-Stack Analysis
Representative static callers:
- `vm_fault_internal` (`0xfffffe0007bb6ef0`) -> calls `vm_fault_enter_prepare`.
- `sub_FFFFFE0007BB8294` (`0xfffffe0007bb8350`) -> calls `vm_fault_enter_prepare`.

This confirms B9 is in the central page-fault preparation path.

## Patch-Site / Byte-Level Change
Unique strict matcher hit in `vm_fault_enter_prepare`:
- `0xfffffe0007bb898c`: `BL sub_FFFFFE0007C4B7DC`
- `0xfffffe0007bb8990`: `LDRB W8, [X20,#0x2C]`
- `0xfffffe0007bb8994`: `TBZ W8, #5, loc_FFFFFE0007BB89C4`

Patch operation:
- NOP the BL at `0xfffffe0007bb898c`.

Bytes:
- before: `94 4B 02 94` (`BL ...`)
- after:  `1F 20 03 D5` (`NOP`)

## Pseudocode (Before)
```c
state_check();
flag = map->state_byte;
if ((flag & BIT5) == 0) {
    goto fast_path;
}
```

## Pseudocode (After)
```c
// state_check() skipped
flag = map->state_byte;
if ((flag & BIT5) == 0) {
    goto fast_path;
}
```

## Why This Matters
`vm_fault_enter_prepare` is part of runtime page-fault handling, so this patch affects execution-time memory validation behavior, not just execve-time checks.

## Symbol Consistency Audit (2026-03-05)
- Status: `match`
- Recovered symbol, anchor strings, and strict patch fingerprint all align on the same function.
