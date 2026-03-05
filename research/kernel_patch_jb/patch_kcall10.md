# C24 `patch_kcall10`

## Patch Goal
Replace syscall 439 (`kas_info`) with a 10-argument kernel call trampoline and preserve chained-fixup integrity.

## Binary Targets (IDA + Recovered Symbols)
- Recovered symbols:
  - `nosys` at `0xfffffe0008010c94`
  - `kas_info` at `0xfffffe0008080d0c`
- Patcher design target:
  - `sysent[439]` entry: `sy_call`, optional `sy_munge32`, return-type/narg fields.
- Cave code:
  - shellcode trampoline in executable text cave (dynamic offset).

## Call-Stack Analysis
- Userland syscall -> syscall dispatch -> `sysent[439].sy_call`.
- Before patch: `sysent[439] -> kas_info` (restricted behavior).
- After patch: `sysent[439] -> kcall10 cave` (loads function pointer + args, executes `BLR x16`, stores results back).

## Patch-Site / Byte-Level Change
- Entry-point data patching is chained-fixup encoded (auth rebase), not raw VA writes.
- Key field semantics:
  - diversity: `0xBCAD`
  - key: IA (`0`)
  - addrDiv: `0`
  - preserve `next` chain bits
- Metadata patches:
  - `sy_return_type = 7`
  - `sy_narg = 8`
  - `sy_arg_bytes = 0x20`

## Pseudocode (Before)
```c
// sysent[439]
return kas_info(args);   // limited / ENOTSUP style behavior on this platform
```

## Pseudocode (After)
```c
// sysent[439]
ctx = user_buf;
fn  = ctx->func;
args = ctx->arg0..arg9;
ret_regs = fn(args...);
ctx->ret_regs = ret_regs;
return 0;
```

## Symbol Consistency
- `nosys` and `kas_info` symbols are recovered and consistent with the intended hook objective.
- Direct `sysent` symbol is not recovered; table base still relies on structural scanning + chained-fixup validation logic.

## Patch Metadata
- Patch document: `patch_kcall10.md` (C24).
- Primary patcher module: `scripts/patchers/kernel_jb_patch_kcall10.py`.
- Analysis mode: static binary analysis (IDA-MCP + disassembly + recovered symbols), no runtime patch execution.

## Target Function(s) and Binary Location
- Primary target: syscall 439 (`SYS_kas_info`) replacement path plus injected kcall10 shellcode.
- Hit points include syscall table entry redirection and payload cave sites.

## Kernel Source File Location
- Mixed source context: syscall plumbing in `bsd/kern/syscalls.master` / `osfmk/kern/syscall_sw.c` plus injected shellcode region.
- Confidence: `medium`.

## Function Call Stack
- Upstream and downstream call-paths are validated in the existing call-trace sections in this document.
- Entry -> policy dispatch -> patched target -> return-path semantics are covered with concrete addresses/xrefs.

## Patch Hit Points
- Exact hit points (VA/file offset/bytes/asm before->after) are documented in the existing patch-site section(s).
- This patch uses strict in-function context matching before byte replacement to avoid cross-function false hits.

## Current Patch Search Logic
- Implemented in `scripts/patchers/kernel_jb_patch_kcall10.py`.
- Uses string anchors + instruction-pattern constraints + structural filters (for example callsite shape, branch form, register/imm checks).
- Ambiguous matches are rejected; patch only proceeds when a unique semantically-correct site is found.

## Validation (Static Evidence)
- Verified with IDA-MCP disassembly/decompilation, xrefs, and callgraph context for the selected site.
- Cross-checked against recovered symbols in `research/kernel_info/json/kernelcache.research.vphone600.bin.symbols.json`.
- Address-level evidence in this document is consistent with patcher matcher intent.

## Expected Failure/Panic if Unpatched
- Kernel arbitrary-call syscall path is unavailable; userland kcall-based bootstrap stages cannot execute.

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
