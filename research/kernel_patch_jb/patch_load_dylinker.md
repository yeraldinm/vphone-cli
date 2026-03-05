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
/* dyld string verification call is skipped */
ok = 0;
if (ok == 0) {
    goto allow;
}
```

## Why This Matters
This gate executes early in image loading. Without bypassing it, binaries can fail before downstream jailbreak-oriented relaxations are even relevant.

## Symbol Consistency Audit (2026-03-05)
- Status: `match`
- Function symbol, string anchor, and patch-site control-flow all agree on `load_dylinker`.

## Patch Metadata
- Patch document: `patch_load_dylinker.md` (B16).
- Primary patcher module: `scripts/patchers/kernel_jb_patch_load_dylinker.py`.
- Analysis mode: static binary analysis (IDA-MCP + disassembly + recovered symbols), no runtime patch execution.

## Target Function(s) and Binary Location
- Primary target: recovered symbol `load_dylinker` and strict dylinker-string enforcement branch.
- Patchpoint: conditional check rewritten to branch-over deny path.

## Kernel Source File Location
- Expected XNU source: `bsd/kern/mach_loader.c` (`load_dylinker` path).
- Confidence: `high`.

## Function Call Stack
- Upstream and downstream call-paths are validated in the existing call-trace sections in this document.
- Entry -> policy dispatch -> patched target -> return-path semantics are covered with concrete addresses/xrefs.

## Patch Hit Points
- Exact hit points (VA/file offset/bytes/asm before->after) are documented in the existing patch-site section(s).
- This patch uses strict in-function context matching before byte replacement to avoid cross-function false hits.

## Current Patch Search Logic
- Implemented in `scripts/patchers/kernel_jb_patch_load_dylinker.py`.
- Uses string anchors + instruction-pattern constraints + structural filters (for example callsite shape, branch form, register/imm checks).
- Ambiguous matches are rejected; patch only proceeds when a unique semantically-correct site is found.

## Validation (Static Evidence)
- Verified with IDA-MCP disassembly/decompilation, xrefs, and callgraph context for the selected site.
- Cross-checked against recovered symbols in `research/kernel_info/json/kernelcache.research.vphone600.bin.symbols.json`.
- Address-level evidence in this document is consistent with patcher matcher intent.

## Expected Failure/Panic if Unpatched
- Strict `LC_LOAD_DYLINKER == /usr/lib/dyld` gate can reject modified loader scenarios used in jailbreak bring-up.

## Risk / Side Effects
- This patch weakens a kernel policy gate by design and can broaden behavior beyond stock security assumptions.
- Potential side effects include reduced diagnostics fidelity and wider privileged surface for patched workflows.

## Symbol Consistency Check
- Recovered-symbol status in `kernelcache.research.vphone600.bin.symbols.json`: `match`.
- Canonical symbol hit(s): `load_dylinker`.
- Where canonical names are absent, this document relies on address-level control-flow and instruction evidence; analyst aliases are explicitly marked as aliases.

## Open Questions and Confidence
- Open questions: unresolved naming gaps may remain where recovered symbols are incomplete for this firmware build.
- Overall confidence for this patch analysis: `high`.

## Evidence Appendix
- Detailed addresses, xrefs, and rationale are preserved in the existing analysis sections above.
- For byte-for-byte patch details, refer to the patch-site and call-trace subsections in this file.
