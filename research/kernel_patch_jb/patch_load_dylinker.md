# B16 `patch_load_dylinker`

## Patch Goal
Bypass the strict `LC_LOAD_DYLINKER` path string gate so the loader does not reject when the dyld path check fails.

## Binary Targets (IDA + Recovered Symbols)
- Recovered symbol: `load_dylinker` at `0xfffffe000805fe44`.
- Dyld path anchor string: `"/usr/lib/dyld"` at `0xfffffe0007089e2c`.
- String xref in target function: `0xfffffe000805fec4`.

## Call-Stack Analysis
- Static caller of `load_dylinker`:
  - `sub_FFFFFE000805DF38` (xref at `0xfffffe000805ebec`).
- This function is in the Mach-O load command handling pipeline and is reached from parse/load stages before later AMFI checks.

## Patch-Site / Byte-Level Change
Validated gate in `load_dylinker`:
- `0xfffffe000805fec4`: `ADRL X1, "/usr/lib/dyld"`
- `0xfffffe000805fecc`: `MOV X0, X20`
- `0xfffffe000805fed0`: `BL sub_FFFFFE0007C2A218`
- `0xfffffe000805fed4`: `CBZ W0, loc_FFFFFE000805FF14`
- `0xfffffe000805fed8`: `MOV W0, #2`

Patch operation:
- Replace `BL` at `0xfffffe000805fed0` with unconditional branch to allow target `0xfffffe000805ff14`.

Bytes:
- before (`BL`): `D2 28 EF 97`
- after  (`B #0x44`): `11 00 00 14`

## Pseudocode (Before)
```c
ok = dyld_path_check(candidate_path, "/usr/lib/dyld");
if (ok == 0) {
    goto allow;
}
return 2;
```

## Pseudocode (After)
```c
goto allow;
```

## Why This Matters
This gate executes early in image loading. Without bypassing it, binaries can fail before downstream jailbreak-oriented relaxations are even relevant.

## Symbol Consistency Audit (2026-03-05)
- Status: `match`
- Function symbol, string anchor, and patch-site control-flow all agree on `load_dylinker`.
