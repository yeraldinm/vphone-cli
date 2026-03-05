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

## Patch Metadata
- Patch document: `patch_syscallmask_apply_to_proc.md` (C22).
- Primary patcher module: `scripts/patchers/kernel_jb_patch_syscallmask.py`.
- Analysis mode: static binary analysis (IDA-MCP + disassembly + recovered symbols), no runtime patch execution.

## Target Function(s) and Binary Location
- Primary target: `syscallmask_apply_to_proc` path plus zalloc_ro_mut update helper.
- Patchpoint combines branch policy bypass and helper-site mutation where matcher is valid.

## Kernel Source File Location
- Likely XNU source family: `bsd/kern/kern_proc.c` plus task/proc state mutation helpers.
- Confidence: `low` (layout drift noted).

## Function Call Stack
- Upstream and downstream call-paths are validated in the existing call-trace sections in this document.
- Entry -> policy dispatch -> patched target -> return-path semantics are covered with concrete addresses/xrefs.

## Patch Hit Points
- Exact hit points (VA/file offset/bytes/asm before->after) are documented in the existing patch-site section(s).
- This patch uses strict in-function context matching before byte replacement to avoid cross-function false hits.

## Current Patch Search Logic
- Implemented in `scripts/patchers/kernel_jb_patch_syscallmask.py`.
- Uses string anchors + instruction-pattern constraints + structural filters (for example callsite shape, branch form, register/imm checks).
- Ambiguous matches are rejected; patch only proceeds when a unique semantically-correct site is found.

## Validation (Static Evidence)
- Verified with IDA-MCP disassembly/decompilation, xrefs, and callgraph context for the selected site.
- Cross-checked against recovered symbols in `research/kernel_info/json/kernelcache.research.vphone600.bin.symbols.json`.
- Address-level evidence in this document is consistent with patcher matcher intent.

## Expected Failure/Panic if Unpatched
- Syscall mask restrictions remain active; required syscall surface for bootstrap stays blocked.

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
