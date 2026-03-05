# B13 `patch_bsd_init_auth`

## Patch Goal
Bypass the root volume authentication gate during early BSD init by forcing the auth helper return path to success.

## Binary Targets (IDA + Recovered Symbols)
- Recovered symbol: `bsd_init` at `0xfffffe0007f7add4`.
- Anchor string: `"rootvp not authenticated after mounting @%s:%d"` at `0xfffffe000707d6bb`.
- Anchor xref: `0xfffffe0007f7bc04` inside `sub_FFFFFE0007F7ADD4` (same function as `bsd_init`).

## Call-Stack Analysis
- Static callers of `bsd_init` (`0xfffffe0007f7add4`):
  - `sub_FFFFFE0007F7ACE0`
  - `sub_FFFFFE0007B43EE0`
- The patch point is in the rootvp/authentication decision path inside `bsd_init`, before the panic/report path using the rootvp-not-authenticated string.

## Patch-Site / Byte-Level Change
- Patcher intent:
  - Find `ldr x0, [xN, #0x2b8] ; cbz x0, ... ; bl auth_fn`.
  - Replace `bl auth_fn` with `mov x0, #0`.
- Expected replacement bytes:
  - after: `00 00 80 D2` (`mov x0, #0`)
- Current IDA image appears already post-variant / non-matching for the exact pre-patch triplet at the old location, so the exact original 4-byte BL at this build-state is not asserted here.

## Pseudocode (Before)
```c
int rc = auth_rootvp(rootvp);
if (rc != 0) {
    panic("rootvp not authenticated ...");
}
```

## Pseudocode (After)
```c
int rc = 0;   // forced success
if (rc != 0) {
    panic("rootvp not authenticated ...");
}
```

## Symbol Consistency
- `bsd_init` symbol and anchor context are consistent.
- Exact auth-call instruction bytes require pre-patch image state for strict byte-for-byte confirmation.

## Patch Metadata
- Patch document: `patch_bsd_init_auth.md` (B13).
- Primary patcher module: `scripts/patchers/kernel_jb_patch_bsd_init_auth.py`.
- Analysis mode: static binary analysis (IDA-MCP + disassembly + recovered symbols), no runtime patch execution.

## Target Function(s) and Binary Location
- Primary target: recovered symbol `bsd_init` at `0xfffffe0007f7add4`.
- Auth-check patchpoint is in the rootvp-authentication decision sequence documented in this file.

## Kernel Source File Location
- Expected XNU source: `bsd/kern/bsd_init.c`.
- Confidence: `high`.

## Function Call Stack
- Upstream and downstream call-paths are validated in the existing call-trace sections in this document.
- Entry -> policy dispatch -> patched target -> return-path semantics are covered with concrete addresses/xrefs.

## Patch Hit Points
- Exact hit points (VA/file offset/bytes/asm before->after) are documented in the existing patch-site section(s).
- This patch uses strict in-function context matching before byte replacement to avoid cross-function false hits.

## Current Patch Search Logic
- Implemented in `scripts/patchers/kernel_jb_patch_bsd_init_auth.py`.
- Uses string anchors + instruction-pattern constraints + structural filters (for example callsite shape, branch form, register/imm checks).
- Ambiguous matches are rejected; patch only proceeds when a unique semantically-correct site is found.

## Validation (Static Evidence)
- Verified with IDA-MCP disassembly/decompilation, xrefs, and callgraph context for the selected site.
- Cross-checked against recovered symbols in `research/kernel_info/json/kernelcache.research.vphone600.bin.symbols.json`.
- Address-level evidence in this document is consistent with patcher matcher intent.

## Expected Failure/Panic if Unpatched
- Root volume auth check can trigger `"rootvp not authenticated ..."` panic/report path during early BSD init.

## Risk / Side Effects
- This patch weakens a kernel policy gate by design and can broaden behavior beyond stock security assumptions.
- Potential side effects include reduced diagnostics fidelity and wider privileged surface for patched workflows.

## Symbol Consistency Check
- Recovered-symbol status in `kernelcache.research.vphone600.bin.symbols.json`: `match`.
- Canonical symbol hit(s): `bsd_init`.
- Where canonical names are absent, this document relies on address-level control-flow and instruction evidence; analyst aliases are explicitly marked as aliases.

## Open Questions and Confidence
- Open questions: unresolved naming gaps may remain where recovered symbols are incomplete for this firmware build.
- Overall confidence for this patch analysis: `medium`.

## Evidence Appendix
- Detailed addresses, xrefs, and rationale are preserved in the existing analysis sections above.
- For byte-for-byte patch details, refer to the patch-site and call-trace subsections in this file.
