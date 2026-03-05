# B20 `patch_thid_should_crash`

## Revalidated patch target (IDA static, rebuilt from scratch)
- Patch mixin: `scripts/patchers/kernel_jb_patch_thid_crash.py` → `KernelJBPatchThidCrashMixin.patch_thid_should_crash`.
- Real patch point is global byte `jb20_patchpoint_thid_should_crash`:
  - VA: `0xfffffe0007682b50`
  - file offset: `0x67EB50`
  - default bytes: `01 00 00 00 ...` (flag enabled by default).
- Sysctl metadata linkage:
  - name string: `jb20_supp_str_thid_should_crash` at `0xfffffe0009790bc0`
  - sysctl oid/name ptr: `jb20_supp_sysctl_oid_thid_should_crash_name` at `0xfffffe0009790bd8`
  - sysctl data ptr: `jb20_supp_sysctl_oid_thid_should_crash_ptr` at `0xfffffe0009790be0` → points to `0xfffffe0007682b50`.

## Patched function semantics (actual gate logic)
- Patched function: `jb20_patch_target_set_exception_thid_gate` (`0xfffffe0007b08178`).
- Key logic:
  1. Load `jb20_patchpoint_thid_should_crash` byte.
  2. If bit0 is set, call `jb20_supp_debug_exception_enqueue` (`0xfffffe0007b53fcc`) with tag `0x2000000600000000`.
  3. Always emit `"com.apple.xnu.set_exception"` event payload.
  4. Return `1 & ~thid_should_crash` (`BIC W0, W19, W8`).
- Therefore:
  - flag `1` => return `0`
  - flag `0` => return `1`.

## Why this blocks unsigned bootstrap / launchd-dylib flow
- Common gate function `jb20_supp_set_exception_ports_common` (`0xfffffe0007b07ed4`) calls the patched function at `0xfffffe0007b08094`.
- Immediate mapping in caller:
  - gate return `0` => returns `53` (`KERN_NOT_SUPPORTED`)
  - gate return non-zero => returns `0` (`KERN_SUCCESS`).
- Because default flag is `1`, this path rejects set-exception-port operations through this shared code path.
- This shared gate is reached from host/task/thread exception-port APIs (see trace below), so bootstrap code that depends on successful exception-port registration (including launchd-side exception wiring used during unsigned bring-up) will fail until this flag is forced to `0`.
- The patch is therefore not just "disable crash"; it flips a global policy gate from "reject + enqueue debug exception" to "allow".

## Full static trace (entry points -> common gate -> patch point)
- Host path:
  - `jb20_supp_mig_host_set_exception_ports` -> `jb20_supp_host_set_exception_ports_core`
  - `jb20_supp_mig_host_swap_exception_ports` -> `jb20_supp_host_swap_exception_ports_core`
  - both enter `jb20_supp_set_exception_ports_common`.
- Task path:
  - `jb20_supp_mig_task_set_exception_ports` -> `jb20_supp_task_set_exception_ports_core`
  - enters `jb20_supp_set_exception_ports_common`.
- Thread path:
  - `jb20_supp_mig_thread_set_exception_ports` -> `jb20_supp_thread_set_exception_ports_core`
  - `jb20_supp_mig_thread_set_exception_alt` -> `jb20_supp_thread_set_exception_alt_core`
  - both enter `jb20_supp_set_exception_ports_common`.
- Final gate:
  - `jb20_supp_set_exception_ports_common` -> `jb20_patch_target_set_exception_thid_gate` -> `jb20_patchpoint_thid_should_crash`.

## IDA-MCP renaming done for this analysis
- `patched_function` group:
  - `jb20_patch_target_set_exception_thid_gate`
  - `jb20_patchpoint_thid_should_crash`
- `supplement` group:
  - `jb20_supp_set_exception_ports_common`
  - `jb20_supp_debug_exception_enqueue`
  - `jb20_supp_host_set_exception_ports_core`
  - `jb20_supp_host_swap_exception_ports_core`
  - `jb20_supp_task_set_exception_ports_core`
  - `jb20_supp_thread_set_exception_ports_core`
  - `jb20_supp_thread_set_exception_alt_core`
  - `jb20_supp_mig_host_set_exception_ports`
  - `jb20_supp_mig_host_swap_exception_ports`
  - `jb20_supp_mig_task_set_exception_ports`
  - `jb20_supp_mig_thread_set_exception_ports`
  - `jb20_supp_mig_thread_set_exception_alt`

## Risk
- This patch globally changes exception-port policy behavior, not only crash side effects.
- It may hide intended kernel diagnostics and alter failure semantics expected by stock userspace.

## Symbol Consistency Audit (2026-03-05)
- Status: `partial`
- Direct recovered symbol `thid_should_crash` is not present in current `kernel_info` JSON.
- However, related exception-port entry symbols are recovered (`_Xhost_set_exception_ports`, `_Xtask_set_exception_ports`, `_Xthread_set_exception_ports`), and they are consistent with the static call-path analyzed here.
- Sysctl-string and data-pointer analysis remain valid; target-node naming is still analyst-derived.
