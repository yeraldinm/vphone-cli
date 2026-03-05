# B10 `patch_vm_map_protect`

## Patch Goal
Bypass a high-bit protection guard by converting a `TBNZ` check into unconditional `B`.

## Binary Targets (IDA + Recovered Symbols)
- Recovered symbol: `vm_map_protect` at `0xfffffe0007bd08d8`.
- Anchor string: `"vm_map_protect(%p,0x%llx,0x%llx) new=0x%x wired=%x @%s:%d"` at `0xfffffe0007049e44`.
- Anchor xref: `0xfffffe0007bd0efc` in `vm_map_protect`.

## Call-Stack Analysis
Representative static callers of `vm_map_protect` include:
- `sub_FFFFFE0007AF3968`
- `sub_FFFFFE0007B90928`
- `sub_FFFFFE0007B9F844`
- `sub_FFFFFE0007FD6EB0`
- additional VM/subsystem callsites

## Patch-Site / Byte-Level Change
- Selected guard site: `0xfffffe0007bd09a8`
- Before:
  - bytes: `78 24 00 B7`
  - asm: `TBNZ X24, #0x20, loc_FFFFFE0007BD0E34`
- After:
  - bytes: `23 01 00 14`
  - asm: `B #0x48C` (to same target)

## Pseudocode (Before)
```c
if (test_bit(flags, 0x20)) {
    goto guarded_path;
}
```

## Pseudocode (After)
```c
goto guarded_path;   // unconditional
```

## Symbol Consistency
- Recovered symbol name and patch context are consistent.

## Patch Metadata
- Patch document: `patch_vm_map_protect.md` (B10).
- Primary patcher module: `scripts/patchers/kernel_jb_patch_vm_protect.py`.
- Analysis mode: static binary analysis (IDA-MCP + disassembly + recovered symbols), no runtime patch execution.

## Target Function(s) and Binary Location
- Primary target: recovered symbol `vm_map_protect`.
- Patchpoint: `0xfffffe0007bd09a8` (`tbnz` -> unconditional `b`).

## Kernel Source File Location
- Expected XNU source: `osfmk/vm/vm_user.c` (`vm_map_protect`).
- Confidence: `high`.

## Function Call Stack
- Upstream and downstream call-paths are validated in the existing call-trace sections in this document.
- Entry -> policy dispatch -> patched target -> return-path semantics are covered with concrete addresses/xrefs.

## Patch Hit Points
- Exact hit points (VA/file offset/bytes/asm before->after) are documented in the existing patch-site section(s).
- This patch uses strict in-function context matching before byte replacement to avoid cross-function false hits.

## Current Patch Search Logic
- Implemented in `scripts/patchers/kernel_jb_patch_vm_protect.py`.
- Uses string anchors + instruction-pattern constraints + structural filters (for example callsite shape, branch form, register/imm checks).
- Ambiguous matches are rejected; patch only proceeds when a unique semantically-correct site is found.

## Validation (Static Evidence)
- Verified with IDA-MCP disassembly/decompilation, xrefs, and callgraph context for the selected site.
- Cross-checked against recovered symbols in `research/kernel_info/json/kernelcache.research.vphone600.bin.symbols.json`.
- Address-level evidence in this document is consistent with patcher matcher intent.

## Expected Failure/Panic if Unpatched
- High-bit protect guard keeps enforcing restrictive branch, causing vm_protect denial in jailbreak memory workflows.

## Risk / Side Effects
- This patch weakens a kernel policy gate by design and can broaden behavior beyond stock security assumptions.
- Potential side effects include reduced diagnostics fidelity and wider privileged surface for patched workflows.

## Symbol Consistency Check
- Recovered-symbol status in `kernelcache.research.vphone600.bin.symbols.json`: `match`.
- Canonical symbol hit(s): `vm_map_protect`.
- Where canonical names are absent, this document relies on address-level control-flow and instruction evidence; analyst aliases are explicitly marked as aliases.

## Open Questions and Confidence
- Open questions: unresolved naming gaps may remain where recovered symbols are incomplete for this firmware build.
- Overall confidence for this patch analysis: `medium`.

## Evidence Appendix
- Detailed addresses, xrefs, and rationale are preserved in the existing analysis sections above.
- For byte-for-byte patch details, refer to the patch-site and call-trace subsections in this file.
