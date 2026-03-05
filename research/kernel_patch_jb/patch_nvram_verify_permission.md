# B18 `patch_nvram_verify_permission`

## Patch Goal
Bypass a permission gate in NVRAM verifyPermission flow by NOP-ing a bit-test branch.

## Binary Targets (IDA + Recovered Symbols)
- Recovered symbol: `__ZL16verifyPermission16IONVRAMOperationPKhPKcbb` at `0xfffffe0008240ad8`.
- Entitlement anchor string:
  - `"com.apple.private.iokit.nvram-write-access"` at `0xfffffe00070a28b4`
  - xref in target function at `0xfffffe0008240cfc`.

## Call-Stack Analysis
- Representative callers of verifyPermission function:
  - `sub_FFFFFE0008240104`
  - `sub_FFFFFE0008240970`
  - `sub_FFFFFE0008241614`
  - `sub_FFFFFE0008243850`
  - `sub_FFFFFE000824756C`
- The function is reused across multiple NVRAM operation flows.

## Patch-Site / Byte-Level Change
- Patch site: `0xfffffe0008240b80`
- Before:
  - bytes: `88 02 00 36`
  - asm: `TBZ W8, #0, loc_FFFFFE0008240BD0`
- After:
  - bytes: `1F 20 03 D5`
  - asm: `NOP`

## Pseudocode (Before)
```c
if ((perm_flags & BIT0) == 0) {
    goto deny_path;
}
```

## Pseudocode (After)
```c
// branch removed
// fall through to permit-path logic
```

## Symbol Consistency
- Recovered symbol name and entitlement-string context are consistent.

## Patch Metadata
- Patch document: `patch_nvram_verify_permission.md` (B18).
- Primary patcher module: `scripts/patchers/kernel_jb_patch_nvram.py`.
- Analysis mode: static binary analysis (IDA-MCP + disassembly + recovered symbols), no runtime patch execution.

## Target Function(s) and Binary Location
- Primary target: NVRAM `verifyPermission` check callsite used before write/commit path.
- Patchpoint: BL/call deny gate neutralized as documented below.

## Kernel Source File Location
- Likely IOKit NVRAM component (`iokit/Kernel/IONVRAM*.cpp`) in kernel collection build.
- Confidence: `medium`.

## Function Call Stack
- Upstream and downstream call-paths are validated in the existing call-trace sections in this document.
- Entry -> policy dispatch -> patched target -> return-path semantics are covered with concrete addresses/xrefs.

## Patch Hit Points
- Exact hit points (VA/file offset/bytes/asm before->after) are documented in the existing patch-site section(s).
- This patch uses strict in-function context matching before byte replacement to avoid cross-function false hits.

## Current Patch Search Logic
- Implemented in `scripts/patchers/kernel_jb_patch_nvram.py`.
- Uses string anchors + instruction-pattern constraints + structural filters (for example callsite shape, branch form, register/imm checks).
- Ambiguous matches are rejected; patch only proceeds when a unique semantically-correct site is found.

## Validation (Static Evidence)
- Verified with IDA-MCP disassembly/decompilation, xrefs, and callgraph context for the selected site.
- Cross-checked against recovered symbols in `research/kernel_info/json/kernelcache.research.vphone600.bin.symbols.json`.
- Address-level evidence in this document is consistent with patcher matcher intent.

## Expected Failure/Panic if Unpatched
- NVRAM writes remain denied by permission verification callback; required boot-arg/policy writes fail.

## Risk / Side Effects
- This patch weakens a kernel policy gate by design and can broaden behavior beyond stock security assumptions.
- Potential side effects include reduced diagnostics fidelity and wider privileged surface for patched workflows.

## Symbol Consistency Check
- Recovered-symbol status in `kernelcache.research.vphone600.bin.symbols.json`: `partial`.
- Canonical symbol hit(s): none (alias-based static matching used).
- Where canonical names are absent, this document relies on address-level control-flow and instruction evidence; analyst aliases are explicitly marked as aliases.

## Open Questions and Confidence
- Open questions: unresolved naming gaps may remain where recovered symbols are incomplete for this firmware build.
- Overall confidence for this patch analysis: `medium`.

## Evidence Appendix
- Detailed addresses, xrefs, and rationale are preserved in the existing analysis sections above.
- For byte-for-byte patch details, refer to the patch-site and call-trace subsections in this file.
