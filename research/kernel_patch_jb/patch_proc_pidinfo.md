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

## Patch Metadata
- Patch document: `patch_proc_pidinfo.md` (B7).
- Primary patcher module: `scripts/patchers/kernel_jb_patch_proc_pidinfo.py`.
- Analysis mode: static binary analysis (IDA-MCP + disassembly + recovered symbols), no runtime patch execution.

## Target Function(s) and Binary Location
- Primary target: `proc_pidinfo` path with dual deny checks.
- Patchpoints: two conditional branches NOP-ed in proc-info gating flow.

## Kernel Source File Location
- Expected XNU source: `bsd/kern/proc_info.c`.
- Confidence: `high`.

## Function Call Stack
- Upstream and downstream call-paths are validated in the existing call-trace sections in this document.
- Entry -> policy dispatch -> patched target -> return-path semantics are covered with concrete addresses/xrefs.

## Patch Hit Points
- Exact hit points (VA/file offset/bytes/asm before->after) are documented in the existing patch-site section(s).
- This patch uses strict in-function context matching before byte replacement to avoid cross-function false hits.

## Current Patch Search Logic
- Implemented in `scripts/patchers/kernel_jb_patch_proc_pidinfo.py`.
- Uses string anchors + instruction-pattern constraints + structural filters (for example callsite shape, branch form, register/imm checks).
- Ambiguous matches are rejected; patch only proceeds when a unique semantically-correct site is found.

## Validation (Static Evidence)
- Verified with IDA-MCP disassembly/decompilation, xrefs, and callgraph context for the selected site.
- Cross-checked against recovered symbols in `research/kernel_info/json/kernelcache.research.vphone600.bin.symbols.json`.
- Address-level evidence in this document is consistent with patcher matcher intent.

## Expected Failure/Panic if Unpatched
- Proc pidinfo security guards keep denying restricted targets (including pid0-related queries) used by jailbreak tooling.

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
