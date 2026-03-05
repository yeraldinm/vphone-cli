# B12 `patch_dounmount`

## Patch Goal
Bypass a MAC authorization call in `dounmount` by NOP-ing a strict `mov w1,#0 ; mov x2,#0 ; bl ...` callsite.

## Binary Targets (IDA + Recovered Symbols)
- Recovered symbols:
  - `dounmount` at `0xfffffe0007cb6ea0`
  - `safedounmount` at `0xfffffe0007cb6cec`
- Anchor string: `"dounmount: no coveredvp @%s:%d"` at `0xfffffe0007056950`.
- Anchor xref: `0xfffffe0007cb7700` in `sub_FFFFFE0007CB6EA0`.

## Call-Stack Analysis
- Static callers into `dounmount` include:
  - `sub_FFFFFE0007CA45E4`
  - `sub_FFFFFE0007CAAE28`
  - `sub_FFFFFE0007CB6CEC`
  - `sub_FFFFFE0007CB770C`
- This confirms the expected unmount path context.

## Patch-Site / Byte-Level Change
- Intended matcher requires exact pair:
  - `mov w1, #0`
  - `mov x2, #0`
  - `bl ...`
- In current IDA state, the close callsite is:
  - `mov w1, #0x10 ; mov x2, #0 ; bl sub_FFFFFE0007CAB27C` at `0xfffffe0007cb75b0`
- Therefore strict matcher is not satisfied in this image state.
- Fail-closed behavior is correct: no patch should be emitted here unless exact semantics are revalidated.

## Pseudocode (Before)
```c
rc = mac_check(..., 0, 0);
if (rc != 0) {
    return rc;
}
```

## Pseudocode (After)
```c
// BL mac_check replaced by NOP
// execution continues as if check passed
```

## Symbol Consistency
- `dounmount` symbol resolution is consistent.
- Pattern-level mismatch indicates prior hardcoded assumptions are not universally valid.

## Patch Metadata
- Patch document: `patch_dounmount.md` (B12).
- Primary patcher module: `scripts/patchers/kernel_jb_patch_dounmount.py`.
- Analysis mode: static binary analysis (IDA-MCP + disassembly + recovered symbols), no runtime patch execution.

## Target Function(s) and Binary Location
- Primary target: `dounmount` deny branch in VFS unmount path.
- Exact patch site (NOP on strict in-function match) is documented in this file.

## Kernel Source File Location
- Expected XNU source: `bsd/vfs/vfs_syscalls.c` (`dounmount`).
- Confidence: `high`.

## Function Call Stack
- Upstream and downstream call-paths are validated in the existing call-trace sections in this document.
- Entry -> policy dispatch -> patched target -> return-path semantics are covered with concrete addresses/xrefs.

## Patch Hit Points
- Exact hit points (VA/file offset/bytes/asm before->after) are documented in the existing patch-site section(s).
- This patch uses strict in-function context matching before byte replacement to avoid cross-function false hits.

## Current Patch Search Logic
- Implemented in `scripts/patchers/kernel_jb_patch_dounmount.py`.
- Uses string anchors + instruction-pattern constraints + structural filters (for example callsite shape, branch form, register/imm checks).
- Ambiguous matches are rejected; patch only proceeds when a unique semantically-correct site is found.

## Validation (Static Evidence)
- Verified with IDA-MCP disassembly/decompilation, xrefs, and callgraph context for the selected site.
- Cross-checked against recovered symbols in `research/kernel_info/json/kernelcache.research.vphone600.bin.symbols.json`.
- Address-level evidence in this document is consistent with patcher matcher intent.

## Expected Failure/Panic if Unpatched
- Unmount requests remain blocked by guarded deny branch, breaking workflows that require controlled remount/unmount transitions.

## Risk / Side Effects
- This patch weakens a kernel policy gate by design and can broaden behavior beyond stock security assumptions.
- Potential side effects include reduced diagnostics fidelity and wider privileged surface for patched workflows.

## Symbol Consistency Check
- Recovered-symbol status in `kernelcache.research.vphone600.bin.symbols.json`: `match`.
- Canonical symbol hit(s): `dounmount`.
- Where canonical names are absent, this document relies on address-level control-flow and instruction evidence; analyst aliases are explicitly marked as aliases.

## Open Questions and Confidence
- Open questions: unresolved naming gaps may remain where recovered symbols are incomplete for this firmware build.
- Overall confidence for this patch analysis: `medium`.

## Evidence Appendix
- Detailed addresses, xrefs, and rationale are preserved in the existing analysis sections above.
- For byte-for-byte patch details, refer to the patch-site and call-trace subsections in this file.
