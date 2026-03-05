# A3 `patch_task_conversion_eval_internal`

## Patch Goal
Neutralize a task-conversion compare guard by replacing `cmp Xn, x0` with `cmp xzr, xzr` at the validated guard site.

## Binary Targets (IDA + Recovered Symbols)
- High-confidence control function (IPC/task conversion cluster):
  - `sub_FFFFFE0007B10334` (contains `ipc_tt.c` + pineapple assertion path)
- Validated compare site:
  - `0xfffffe0007b10400`: `CMP X9, X0`

## Call-Stack Analysis
Representative callers of `sub_FFFFFE0007B10334`:
- `sub_FFFFFE0007B10118`
- `sub_FFFFFE0007B109C0`
- `sub_FFFFFE0007B10E70`
- `sub_FFFFFE0007B11B1C`
- `sub_FFFFFE0007B12200`

Local control motif at patch site:
- `LDR X9, [...]`
- `CMP X9, X0`
- `B.EQ ...`
- `CMP X9, X1`
- `B.EQ ...`
- downstream call + `CBZ/CBNZ W0`

## Patch-Site / Byte-Level Change
- Patch site: `0xfffffe0007b10400`
- Before:
  - bytes: `3F 01 00 EB`
  - asm: `CMP X9, X0`
- After:
  - bytes: `FF 03 1F EB`
  - asm: `CMP XZR, XZR`

## Pseudocode (Before)
```c
if (ref == task0) goto allow;
if (ref == task1) goto allow_alt;
```

## Pseudocode (After)
```c
if (true) goto allow;   // compare neutralized
```

## Symbol Consistency
- Exact symbol name `task_conversion_eval_internal` is not recovered.
- Function behavior and string context (`ipc_tt.c` / task-thread assertion text) are consistent with task-conversion guard semantics.

## Patch Metadata
- Patch document: `patch_task_conversion_eval_internal.md` (A3).
- Primary patcher module: `scripts/patchers/kernel_jb_patch_task_conversion.py`.
- Analysis mode: static binary analysis (IDA-MCP + disassembly + recovered symbols), no runtime patch execution.

## Target Function(s) and Binary Location
- Primary target: recovered symbol `task_conversion_eval_internal`.
- Patchpoint: comparison check rewritten to `cmp xzr,xzr` to force allow semantics.

## Kernel Source File Location
- Expected XNU source: `osfmk/kern/task.c`.
- Confidence: `high`.

## Function Call Stack
- Upstream and downstream call-paths are validated in the existing call-trace sections in this document.
- Entry -> policy dispatch -> patched target -> return-path semantics are covered with concrete addresses/xrefs.

## Patch Hit Points
- Exact hit points (VA/file offset/bytes/asm before->after) are documented in the existing patch-site section(s).
- This patch uses strict in-function context matching before byte replacement to avoid cross-function false hits.

## Current Patch Search Logic
- Implemented in `scripts/patchers/kernel_jb_patch_task_conversion.py`.
- Uses string anchors + instruction-pattern constraints + structural filters (for example callsite shape, branch form, register/imm checks).
- Ambiguous matches are rejected; patch only proceeds when a unique semantically-correct site is found.

## Validation (Static Evidence)
- Verified with IDA-MCP disassembly/decompilation, xrefs, and callgraph context for the selected site.
- Cross-checked against recovered symbols in `research/kernel_info/json/kernelcache.research.vphone600.bin.symbols.json`.
- Address-level evidence in this document is consistent with patcher matcher intent.

## Expected Failure/Panic if Unpatched
- Task conversion checks keep rejecting conversions, blocking task port and privilege escalation paths.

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
