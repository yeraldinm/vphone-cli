# C21 `patch_cred_label_update_execve`

## Scope (revalidated with static analysis)
- Target patch method: `KernelJBPatchCredLabelMixin.patch_cred_label_update_execve` in `scripts/patchers/kernel_jb_patch_cred_label.py`.
- Target function in kernel: `jb_c21_patch_target_amfi_cred_label_update_execve` (`0xFFFFFE000863FC6C`).
- Patch-point label (inside function): `jb_c21_patchpoint_retab_redirect` (`0xFFFFFE000864011C`, original `RETAB` site).

## Verified call/dispatch trace (no trust in old notes)
1. Exec pipeline enters `jb_c21_supp_exec_handle_image` (`0xFFFFFE0007FA4A58`).
2. It calls `jb_c21_supp_exec_policy_stage` (`0xFFFFFE0007FA6858`).
3. That stage schedules `jb_c21_supp_exec_policy_wrapper` (`0xFFFFFE0007F81F00`).
4. Wrapper calls `jb_c21_supp_mac_policy_dispatch_ops90_execve` (`0xFFFFFE00082D9D0C`).
5. Dispatcher loads callback from `policy->ops + 0x90` at `jb_c21_supp_dispatch_load_ops_off90` (`0xFFFFFE00082D9DBC`) and calls it at `jb_c21_supp_dispatch_call_ops_off90` (`0xFFFFFE00082D9FCC`, `BLRAA ... X17=#0xEC79`).

This `+0x90` slot is the shared execve cred-label hook slot used by both AMFI and Sandbox hooks.

## How AMFI wires this callback
- `jb_c21_supp_amfi_init_register_policy_ops` (`0xFFFFFE0008640718`) builds AMFI `mac_policy_ops` and writes `jb_c21_patch_target_amfi_cred_label_update_execve` into offset `+0x90` (store at `0xFFFFFE0008640AA0`).
- Then it registers the policy descriptor via `sub_FFFFFE00082CDDB0` (mac policy register path).

## What the unpatched function enforces
Inside `jb_c21_patch_target_amfi_cred_label_update_execve`:
- Multiple explicit kill paths return failure (`W0=1`) for unsigned/forbidden exec cases.
- A key branch logs and kills with:
  - `"dyld signature cannot be verified... or ... unsigned application outside of a supported development configuration"`
- It conditionally mutates `*a10` (`cs_flags`) and later checks validity bits before honoring entitlements.
- If validity path is not satisfied, it logs `"not CS_VALID, not honoring entitlements"` and skips entitlement-driven flag propagation.

## Why C21 is required (full picture)
C21 is not just another allow-return patch; it is a **state-fix patch** for `cs_flags` at execve policy time.

Patch shellcode behavior (from patcher implementation):
- Load `cs_flags` pointer from stack (`arg9` path).
- `ORR` with `0x04000000` and `0x0000000F`.
- `AND` with `0xFFFFC0FF` (clears bits in `0x00003F00`).
- Store back and return success (`X0=0`).

Practical effect:
- Unsigned binaries avoid AMFI execve kill outcomes **and** get permissive execution flags instead of failing later due bad flag state.
- For launchd dylib injection (`/cores/launchdhook.dylib`), this patch is critical because the unpatched path can still fail on dyld-signature / restrictive-flag checks even if a generic kill-return patch exists elsewhere.
- Clearing the `0x3F00` cluster and forcing low/upper bits ensures launch context is treated permissively enough for injected non-Apple-signed payload flow.

## Relationship with Sandbox hook (important)
- Sandbox also has a cred-label execve hook in the same ops slot (`+0x90`):
  - `jb_c21_supp_sandbox_hook_cred_label_update_execve` (`0xFFFFFE00093BDB64`)
- That Sandbox hook contains policy such as `"only launchd is allowed to spawn untrusted binaries"`.

So launchd-dylib viability depends on **combined behavior**:
- Sandbox hook policy acceptance for launch context, and
- AMFI C21 flag/state coercion so dyld/code-signing state does not re-kill or strip required capability.

## IDA labels added in this verification pass
- **patched-function group**:
  - `jb_c21_patch_target_amfi_cred_label_update_execve` @ `0xFFFFFE000863FC6C`
  - `jb_c21_patchpoint_retab_redirect` @ `0xFFFFFE000864011C`
  - `jb_c21_ref_shared_kill_return` @ `0xFFFFFE00086400FC`
- **supplement group**:
  - `jb_c21_supp_exec_handle_image` @ `0xFFFFFE0007FA4A58`
  - `jb_c21_supp_exec_policy_stage` @ `0xFFFFFE0007FA6858`
  - `jb_c21_supp_exec_policy_wrapper` @ `0xFFFFFE0007F81F00`
  - `jb_c21_supp_mac_policy_dispatch_ops90_execve` @ `0xFFFFFE00082D9D0C`
  - `jb_c21_supp_dispatch_load_ops_off90` @ `0xFFFFFE00082D9DBC`
  - `jb_c21_supp_dispatch_call_ops_off90` @ `0xFFFFFE00082D9FCC`
  - `jb_c21_supp_amfi_start` @ `0xFFFFFE0008640624`
  - `jb_c21_supp_amfi_init_register_policy_ops` @ `0xFFFFFE0008640718`
  - `jb_c21_supp_sandbox_hook_cred_label_update_execve` @ `0xFFFFFE00093BDB64`
  - `jb_c21_supp_sandbox_execve_context_gate` @ `0xFFFFFE00093BC054`

## Symbol Consistency Audit (2026-03-05)
- Status: `partial`
- Recovered symbol `_hook_cred_label_update_execve` is present and consistent.
- Many `jb_*` helper names in this file are analyst aliases and do not all appear in recovered symbol JSON.
