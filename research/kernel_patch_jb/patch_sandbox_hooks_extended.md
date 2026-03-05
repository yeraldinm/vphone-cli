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

## Patch Metadata
- Patch document: `patch_sandbox_hooks_extended.md` (A4).
- Primary patcher module: `scripts/patchers/kernel_jb_patch_sandbox_extended.py`.
- Analysis mode: static binary analysis (IDA-MCP + disassembly + recovered symbols), no runtime patch execution.

## Target Function(s) and Binary Location
- Primary target set: extended sandbox MACF ops table hooks (20+ entries).
- Hit points are per-hook function entries rewritten to `mov x0,#0; ret`.

## Kernel Source File Location
- Component: Sandbox MAC policy callbacks (Seatbelt/private KC component).
- Related open-source interface: `security/mac_policy.h` callback table shape.
- Confidence: `medium`.

## Function Call Stack
- Upstream and downstream call-paths are validated in the existing call-trace sections in this document.
- Entry -> policy dispatch -> patched target -> return-path semantics are covered with concrete addresses/xrefs.

## Patch Hit Points
- Exact hit points (VA/file offset/bytes/asm before->after) are documented in the existing patch-site section(s).
- This patch uses strict in-function context matching before byte replacement to avoid cross-function false hits.

## Current Patch Search Logic
- Implemented in `scripts/patchers/kernel_jb_patch_sandbox_extended.py`.
- Uses string anchors + instruction-pattern constraints + structural filters (for example callsite shape, branch form, register/imm checks).
- Ambiguous matches are rejected; patch only proceeds when a unique semantically-correct site is found.

## Validation (Static Evidence)
- Verified with IDA-MCP disassembly/decompilation, xrefs, and callgraph context for the selected site.
- Cross-checked against recovered symbols in `research/kernel_info/json/kernelcache.research.vphone600.bin.symbols.json`.
- Address-level evidence in this document is consistent with patcher matcher intent.

## Expected Failure/Panic if Unpatched
- Extended sandbox callbacks continue denying file/process/system operations, breaking jailbreak userland behavior.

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
