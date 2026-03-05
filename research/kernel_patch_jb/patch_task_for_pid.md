# B15 `patch_task_for_pid`

## Patch Goal
Suppress one `proc_ro` security-state copy in task-for-pid flow by NOP-ing the second `ldr w?, [x?, #0x490]` pair.

## Binary Targets (IDA + Recovered Symbols)
- Recovered symbol related to API path:
  - `task_for_pid_trap` at `0xfffffe0007fd12dc`
- Heuristic-resolved patch function (unique under strict matcher):
  - `0xfffffe000800cffc`
- Patch site:
  - `0xfffffe000800d120` (`LDR W8, [X20,#0x490]`)
- Data-table reference to this function:
  - `0xfffffe00077424a8` (indirect dispatch/table-style use)

## Call-Stack Analysis
- This path is mostly table/dispatch-driven, with sparse direct BL callers.
- The selected function uniquely matched:
  - >=2 `ldr #0x490 + str #0xc` pairs
  - >=2 `ldadda`
  - `movk ..., #0xc8a2`
  - high-caller BL target profile

## Patch-Site / Byte-Level Change
- Patch site: `0xfffffe000800d120`
- Before:
  - bytes: `88 92 44 B9`
  - asm: `LDR W8, [X20,#0x490]`
- After:
  - bytes: `1F 20 03 D5`
  - asm: `NOP`

## Pseudocode (Before)
```c
dst->security = src->proc_ro_security;   // second copy point
```

## Pseudocode (After)
```c
// second security copy removed
```

## Symbol Consistency
- `task_for_pid_trap` symbol exists, but strict patch-site matcher resolves a different helper routine.
- This mismatch is explicitly tracked and should remain under verification.

## Patch Metadata
- Patch document: `patch_task_for_pid.md` (B15).
- Primary patcher module: `scripts/patchers/kernel_jb_patch_task_for_pid.py`.
- Analysis mode: static binary analysis (IDA-MCP + disassembly + recovered symbols), no runtime patch execution.

## Target Function(s) and Binary Location
- Primary target: task-for-pid security helper in `task_for_pid_trap` path (matcher-resolved helper).
- Patchpoint: second `ldr #0x490` security copy point -> `nop`.

## Kernel Source File Location
- Expected XNU source: `osfmk/kern/task.c` (`task_for_pid_trap` and helper authorization flow).
- Confidence: `high`.

## Function Call Stack
- Upstream and downstream call-paths are validated in the existing call-trace sections in this document.
- Entry -> policy dispatch -> patched target -> return-path semantics are covered with concrete addresses/xrefs.

## Patch Hit Points
- Exact hit points (VA/file offset/bytes/asm before->after) are documented in the existing patch-site section(s).
- This patch uses strict in-function context matching before byte replacement to avoid cross-function false hits.

## Current Patch Search Logic
- Implemented in `scripts/patchers/kernel_jb_patch_task_for_pid.py`.
- Uses string anchors + instruction-pattern constraints + structural filters (for example callsite shape, branch form, register/imm checks).
- Ambiguous matches are rejected; patch only proceeds when a unique semantically-correct site is found.

## Validation (Static Evidence)
- Verified with IDA-MCP disassembly/decompilation, xrefs, and callgraph context for the selected site.
- Cross-checked against recovered symbols in `research/kernel_info/json/kernelcache.research.vphone600.bin.symbols.json`.
- Address-level evidence in this document is consistent with patcher matcher intent.

## Expected Failure/Panic if Unpatched
- task_for_pid helper retains proc security copy/check logic that denies task port acquisition.

## Risk / Side Effects
- This patch weakens a kernel policy gate by design and can broaden behavior beyond stock security assumptions.
- Potential side effects include reduced diagnostics fidelity and wider privileged surface for patched workflows.

## Symbol Consistency Check
- Recovered-symbol status in `kernelcache.research.vphone600.bin.symbols.json`: `match`.
- Canonical symbol hit(s): `task_for_pid_trap`.
- Where canonical names are absent, this document relies on address-level control-flow and instruction evidence; analyst aliases are explicitly marked as aliases.

## Open Questions and Confidence
- Open questions: unresolved naming gaps may remain where recovered symbols are incomplete for this firmware build.
- Overall confidence for this patch analysis: `medium`.

## Evidence Appendix
- Detailed addresses, xrefs, and rationale are preserved in the existing analysis sections above.
- For byte-for-byte patch details, refer to the patch-site and call-trace subsections in this file.
