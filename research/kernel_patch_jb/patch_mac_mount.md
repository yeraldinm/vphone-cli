# B11 `patch_mac_mount` (full static re-validation, 2026-03-05)

## Scope and method
- Re-done from scratch with static analysis only (IDA MCP), treating prior notes as untrusted.
- Verified function flow, callers, syscall-entry reachability, and patch-site semantics on the current kernel image in IDA.

## Patched function and exact gate
- Patched function (`patched` group):
  - `patch_mac_mount__patched_fn_mount_gate` @ `0xFFFFFE0007CA8E08`
- Critical sequence:
  - `0xFFFFFE0007CA8EA8`: `BL patch_mac_mount__supp_mount_ctx_prepare`
  - `0xFFFFFE0007CA8EAC`: `CBNZ W0, 0xFFFFFE0007CA8EC8`  **(patch target)**
  - `0xFFFFFE0007CA8EC8`: `MOV W0, #1` (deny/error return path)
- Meaning:
  - This gate consumes return code from the context/policy-prep call and forces immediate failure (`W0=1`) on non-zero.
  - `patch_mac_mount` must neutralize the deny branch, not the BL call.

## Why this function is called (full trace from mount entry paths)
- IDA-marked `supplement` functions:
  - `patch_mac_mount__supp_sys_mount_adapter` @ `0xFFFFFE0007CA9AF8`
  - `patch_mac_mount__supp_sys_mount_core` @ `0xFFFFFE0007CA9B38`
  - `patch_mac_mount__supp_sys_fmount` @ `0xFFFFFE0007CAA924`
  - `patch_mac_mount__supp_sys_fs_snapshot` @ `0xFFFFFE0007CBE51C`
  - `patch_mac_mount__supp_snapshot_mount_core` @ `0xFFFFFE0007CBED28`
  - `patch_mac_mount__supp_mount_common` @ `0xFFFFFE0007CA7868`
  - `patch_mac_mount__supp_mount_ctx_prepare` @ `0xFFFFFE0007CCD1B4`
- Syscall-table-backed handlers (data pointers observed in `__const`):
  - `0xFFFFFE0007740800` -> `patch_mac_mount__supp_sys_mount_adapter`
  - `0xFFFFFE0007742018` -> `patch_mac_mount__supp_sys_mount_core`
  - `0xFFFFFE00077429A8` -> `patch_mac_mount__supp_sys_fmount`
  - `0xFFFFFE00077428E8` -> `patch_mac_mount__supp_sys_fs_snapshot`
- Reachability into patched gate:
  - `patch_mac_mount__supp_mount_common` calls patched gate at `0xFFFFFE0007CA79F4`
  - `patch_mac_mount__supp_sys_mount_core` also directly calls patched gate at `0xFFFFFE0007CAA03C`
  - `patch_mac_mount__supp_sys_fmount` enters via `mount_common` (`0xFFFFFE0007CAAA3C`)
  - `patch_mac_mount__supp_snapshot_mount_core` enters via `mount_common` (`0xFFFFFE0007CBEF5C`)

## Purpose of the patch (why required for unsigned payload + launchd hook workflow)
- This gate is in the mount authorization/preflight path; deny branch returns early before normal mount completion path.
- Downstream mount path is only reached if this gate does not abort (e.g., later call to `sub_FFFFFE00082E11E4` in the patched function).
- Project install/runtime dependency on successful mounts is explicit:
  - `scripts/cfw_install.sh` and `scripts/cfw_install_jb.sh` require `mount_apfs` success and hard-fail on mount failure.
  - JB flow writes unsigned payload binaries under mounted rootfs paths and deploys hook dylibs under `/mnt1/cores/...`.
  - JB-1 modifies launchd to load `/cores/launchdhook.dylib`; if mount path is blocked, required filesystem state/artifacts are not reliably available.
- Therefore this patch is a mount-authorization bypass needed to keep the mount pipeline alive for:
  1. installing/using unsigned payload binaries, and
  2. making launchd dylib injection path viable.

## Correctness note on patch style
- Correct implementation: patch deny branch (`CBNZ W0`) to `NOP`.
- Incorrect/old style: NOP the preceding `BL` can leave stale `W0` and spuriously force deny.
- Current code path is aligned with correct style (branch patch).

## IDA markings applied (requested two groups)
- `patched` group:
  - `patch_mac_mount__patched_fn_mount_gate`
  - patch-point comment at `0xFFFFFE0007CA8EAC`
- `supplement` group:
  - `patch_mac_mount__supp_*` functions listed above
  - patch context comments at `0xFFFFFE0007CA8EA8` and `0xFFFFFE0007CA8EC8`

## Security impact
- This bypass weakens MAC enforcement in mount flow and expands what mount operations can proceed.
- It is functional for JB bring-up but should be treated as a high-impact policy bypass.

## Symbol Consistency Audit (2026-03-05)
- Status: `partial`
- Recovered symbol `__mac_mount` exists at `0xfffffe0007cb4eec`.
- This document traces a deeper mount-policy path and uses analyst labels for internal helpers; those names are only partially represented in recovered symbol JSON.
