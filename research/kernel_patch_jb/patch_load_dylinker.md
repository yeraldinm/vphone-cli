# B16 `patch_load_dylinker`

## Re-validated result (fresh static analysis)

This note replaces prior assumptions with IDA-driven re-derivation.

- Kernel function: `0xfffffe000805699c` (`jb_b16_patch_load_dylinker`)
- Patch site: `0xfffffe0008056a28` (`jb_b16_patch_site_skip_dyld_path_cmp`)
- Original instructions:
  - `ADRL X1, "/usr/lib/dyld"`
  - `MOV X0, X20`
  - `BL jb_b16_supp_strcmp`
  - `CBZ W0, allow`
  - `MOV W0, #2` (deny/return error)
- Patched instruction: replace `BL` with `B allow` (equivalent to unconditional success at this gate)

## What this function does

`jb_b16_patch_load_dylinker` is the `LC_LOAD_DYLINKER` handler in the Mach-O exec path.

Validated control flow:
1. `jb_b16_supp_parse_load_commands` parses load commands and records `LC_LOAD_DYLINKER` (`cmd == 0xE`) at `0xfffffe00080551b8`.
2. At the end of parsing it calls this handler at `0xfffffe0008055744`.
3. The handler validates command bounds and then enforces exact dylinker path match against `"/usr/lib/dyld"`.
4. Mismatch returns `2`, which propagates as exec image load failure.

## Why this patch matters (unsigned binaries + launchd dylib path)

### Direct effect (proven)
- The patch removes the exact string-equality gate for `LC_LOAD_DYLINKER`.
- Any non-canonical/modified dylinker string no longer hard-fails at this early parser stage.

### System impact (inference from traced pipeline)
- This gate runs **before** later AMFI post-parse handling in the exec flow.
- Without B16, binaries that fail this strict dylinker check never reach downstream signature/flag bypass logic.
- For jailbreak flows (including launchd binary modification for hook loading), this prevents early `exec` rejection due to dylinker-command strictness.

### Relation to AMFI dyld kill path
- AMFI exec hook function: `0xfffffe000863fc6c` (`jb_b16_supp_amfi_execve_cred_label`), installed from `jb_b16_supp_amfi_init_hooks` at `0xfffffe0008640aa0`.
- AMFI has a separate dyld-signature kill gate near `0xfffffe000863fec4`.
- Therefore B16 is not a full AMFI replacement; it is a **pre-AMFI loader gate bypass** that keeps the pipeline alive so later jailbreak patches can take effect.

## Call trace to patched function (validated)

- `jb_b16_supp_mac_proc_check_launch_constraints` (`0xfffffe00082d66b8`)
  -> image-activation path (`0xfffffe0007fa898c`)
  -> `jb_b16_supp_exec_activate_image` (`0xfffffe0007fad47c`)
  -> `jb_b16_supp_exec_handle_macho` (`0xfffffe0007fab530`)
  -> `jb_b16_supp_load_machfile` (`0xfffffe0007fa4a58`)
  -> `jb_b16_supp_parse_machfile` (`0xfffffe00080545a8`)
  -> `jb_b16_supp_parse_load_commands` (`0xfffffe0008054a90`)
  -> `jb_b16_patch_load_dylinker` (`0xfffffe000805699c`)

## IDA rename markers applied

### `patched-function` group
- `jb_b16_patch_load_dylinker` @ `0xfffffe000805699c`
- `jb_b16_patch_site_skip_dyld_path_cmp` @ `0xfffffe0008056a28`
- `jb_b16_patch_site_allow_after_cmp` @ `0xfffffe0008056a6c`

### `supplement` group
- `jb_b16_supp_parse_load_commands` @ `0xfffffe0008054a90`
- `jb_b16_supp_parse_machfile` @ `0xfffffe00080545a8`
- `jb_b16_supp_load_machfile` @ `0xfffffe0007fa4a58`
- `jb_b16_supp_exec_handle_macho` @ `0xfffffe0007fab530`
- `jb_b16_supp_exec_activate_image` @ `0xfffffe0007fad47c`
- `jb_b16_supp_amfi_execve_cred_label` @ `0xfffffe000863fc6c`
- `jb_b16_supp_amfi_init_hooks` @ `0xfffffe0008640718`
- `jb_b16_supp_strcmp` @ `0xfffffe0007c1ef50`
- Supplement callsite labels/comments:
  - `jb_b16_supp_site_call_load_dylinker` @ `0xfffffe0008055748`
  - `jb_b16_supp_site_call_load_machfile` @ `0xfffffe0007faba64`
  - `jb_b16_supp_site_amfi_dyld_sig_gate_call` @ `0xfffffe000863fec4`
  - `jb_b16_supp_site_install_amfi_execve_hook` @ `0xfffffe0008640aa0`

## Risk

Bypassing this check widens executable loader acceptance (non-canonical dylinker paths are no longer rejected here), so it should remain jailbreak-only.

## Symbol Consistency Audit (2026-03-05)
- Status: `mismatch`
- Recovered symbol `load_dylinker` exists at `0xfffffe000805fe44`.
- This document's previously labeled patch function address (`0xfffffe000805699c`) is likely a related helper path, not the exact recovered `load_dylinker` symbol entry.
- Retargeting notes were preserved but should be treated as requiring follow-up reconciliation.
