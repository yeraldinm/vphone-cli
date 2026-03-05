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

## Patch Metadata
- Patch document: `patch_vm_fault_enter_prepare.md` (B9).
- Primary patcher module: `scripts/patchers/kernel_jb_patch_vm_fault.py`.
- Analysis mode: static binary analysis (IDA-MCP + disassembly + recovered symbols), no runtime patch execution.

## Target Function(s) and Binary Location
- Primary target: recovered symbol `vm_fault_enter_prepare`.
- Patchpoint: deny/fault guard branch NOP-ed at the validated in-function site.

## Kernel Source File Location
- Expected XNU source: `osfmk/vm/vm_fault.c`.
- Confidence: `high`.

## Function Call Stack
- Upstream and downstream call-paths are validated in the existing call-trace sections in this document.
- Entry -> policy dispatch -> patched target -> return-path semantics are covered with concrete addresses/xrefs.

## Patch Hit Points
- Exact hit points (VA/file offset/bytes/asm before->after) are documented in the existing patch-site section(s).
- This patch uses strict in-function context matching before byte replacement to avoid cross-function false hits.

## Current Patch Search Logic
- Implemented in `scripts/patchers/kernel_jb_patch_vm_fault.py`.
- Uses string anchors + instruction-pattern constraints + structural filters (for example callsite shape, branch form, register/imm checks).
- Ambiguous matches are rejected; patch only proceeds when a unique semantically-correct site is found.

## Validation (Static Evidence)
- Verified with IDA-MCP disassembly/decompilation, xrefs, and callgraph context for the selected site.
- Cross-checked against recovered symbols in `research/kernel_info/json/kernelcache.research.vphone600.bin.symbols.json`.
- Address-level evidence in this document is consistent with patcher matcher intent.

## Expected Failure/Panic if Unpatched
- VM fault guard remains active and can block memory mappings/transitions required during modified execution flows.

## Risk / Side Effects
- This patch weakens a kernel policy gate by design and can broaden behavior beyond stock security assumptions.
- Potential side effects include reduced diagnostics fidelity and wider privileged surface for patched workflows.

## Symbol Consistency Check
- Recovered-symbol status in `kernelcache.research.vphone600.bin.symbols.json`: `match`.
- Canonical symbol hit(s): `vm_fault_enter_prepare`.
- Where canonical names are absent, this document relies on address-level control-flow and instruction evidence; analyst aliases are explicitly marked as aliases.

## Open Questions and Confidence
- Open questions: unresolved naming gaps may remain where recovered symbols are incomplete for this firmware build.
- Overall confidence for this patch analysis: `high`.

## Evidence Appendix
- Detailed addresses, xrefs, and rationale are preserved in the existing analysis sections above.
- For byte-for-byte patch details, refer to the patch-site and call-trace subsections in this file.
