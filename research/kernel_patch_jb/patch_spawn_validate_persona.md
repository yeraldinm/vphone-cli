# B14 `patch_spawn_validate_persona`

## Revalidated target (static, IDA MCP)
- Kernel analyzed: `/Users/qaq/Desktop/kernelcache.research.vphone600.macho` (stripped symbols).
- Patcher (`scripts/patchers/kernel_jb_patch_spawn_persona.py`) resolves the newer-layout gate and emits:
  - file offset `0x00FA694C` -> `b #0x130`
- In IDA VA space, the same site is:
  - function `jb_b16_b14_patch_spawn_validate_persona_entry` @ `0xFFFFFE0007FA898C`
  - patch point `0xFFFFFE0007FAA94C`
  - original: `TBZ W8, #1, loc_FFFFFE0007FAAA7C`
  - patched: unconditional `B loc_FFFFFE0007FAAA7C`

## What this bypass actually skips
At `0xFFFFFE0007FAA94C`, bit1 of local spawn-persona state (`[SP+var_2E0]`) gates an inner validation block.

When the block executes (unpatched path), it performs:
1. `BL jb_b14_patch_persona_check_core` @ `0xFFFFFE0007FCA14C`
2. Optional follow-up `BL jb_b14_patch_persona_check_followup` @ `0xFFFFFE0007FC9F98` (when bit `0x400` is set)
3. On nonzero return, immediate error path:
   - sets error (`W28 = 1`)
   - jumps to `sub_FFFFFE000806C338(9, 19)` path (spawn failure report)

So B14 does not "relax everything"; it specifically removes this persona-precheck gate branch so execution continues from `0xFFFFFE0007FAAA7C`.

## Why this matters for unsigned binary launch and launchd dylib flow
`jb_b16_b14_patch_spawn_validate_persona_entry` is in the exec/spawn image-activation path (it references:
- `com.apple.private.spawn-panic-crash-behavior`
- `com.apple.private.spawn-subsystem-root`
- hardened-process entitlements
).

Static caller trace (backward xrefs) shows it is reached from multiple MAC policy dispatch paths used during spawn:
- `jb_b16_supp_mac_proc_check_launch_constraints` (`0xFFFFFE00082D66B8`) -> patched function
- `jb_b14_supp_spawn_policy_slot_0x30_dispatch` (`0xFFFFFE00082DA058`) -> patched function
- `jbA2_supp_mac_policy_dispatch_ops90_execve` (`0xFFFFFE00082D9D0C`) -> patched function
- `jb_a4_supp_mac_policy_vnode_check_exec` (`0xFFFFFE00082DBB18`) -> patched function

And the higher spawn/exec chain includes:
- `jbA2_supp_exec_activate_image` -> `jbA2_supp_imgact_exec_driver` -> `jbA2_supp_imgact_validate_and_activate` -> these policy dispatchers -> patched function.

### Practical implication
For unsigned/modified launch scenarios (including launchd with injected dylib), process creation still traverses this persona gate before later userland hooks are useful. If persona validation returns nonzero here, spawn aborts early; daemons/binaries never get to the stage where unsigned payload behavior is desired.  
B14 prevents that early rejection by forcing the skip branch.

## IDA naming and patch-point markings done
### Patched-function group
- `0xFFFFFE0007FA898C` -> `jb_b16_b14_patch_spawn_validate_persona_entry`
- `0xFFFFFE0007FCA14C` -> `jb_b14_patch_persona_check_core`
- `0xFFFFFE0007FC9F98` -> `jb_b14_patch_persona_check_followup`
- Comments added at:
  - `0xFFFFFE0007FAA94C` (B14 patch site)
  - `0xFFFFFE0007FAAA7C` (forced-branch target)
  - `0xFFFFFE0007FAAA84` (follow-up check call site)

### Supplement group
- `0xFFFFFE00082DA058` -> `jb_b14_supp_spawn_policy_slot_0x30_dispatch`
- `0xFFFFFE00082D9D0C` -> `jbA2_supp_mac_policy_dispatch_ops90_execve`
- `0xFFFFFE00082D66B8` -> `jb_b16_supp_mac_proc_check_launch_constraints`
- `0xFFFFFE00082DBB18` -> `jb_a4_supp_mac_policy_vnode_check_exec`
- `0xFFFFFE0007FA6858` -> `patched_b13_exec_policy_stage_from_load_machfile`
- `0xFFFFFE0007F81F00` -> `jbA2_supp_execve_mac_policy_bridge`

## Risk
- This bypass weakens spawn persona enforcement and can allow launches that kernel policy normally rejects.

## Symbol Consistency Audit (2026-03-05)
- Status: `partial`
- Direct recovered symbol `spawn_validate_persona` is not present in current `kernel_info` JSON.
- Upstream policy-path symbols are recovered and consistent with the traced context (for example `mac_proc_check_launch_constraints` at `0xfffffe00082df194`, `mac_vnode_check_signature` at `0xfffffe00082e4624`, and `exec_activate_image` at `0xfffffe0007fb5474`).
- Current naming at the exact patch function remains analyst labeling of validated address paths.
