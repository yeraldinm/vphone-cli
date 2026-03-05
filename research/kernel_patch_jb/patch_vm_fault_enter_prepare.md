# B9 `patch_vm_fault_enter_prepare` (re-validated with static analysis)

## Trust model

This document was rebuilt from IDA MCP static analysis only.
Older notes (including prior B9 hit mappings) were treated as unreliable.

## What `vm_fault_enter_prepare` is doing in this kernel

- Verified function:
  - `0xfffffe0007bada3c` -> renamed to `patched_vm_fault_enter_prepare`
  - anchored by string `0xfffffe0007048b3f` (`"vm_fault_enter_prepare"`)
- This function is on the page-fault preparation path and contains explicit code-signing rejection logic:
  - it logs: `CODE SIGNING: process ... rejecting invalid page ... in file ...`
  - then returns error `50` from the reject path

This is exactly the fault-time gate that still runs even after `execve`-time bypasses.

## Full trace: why this function is called

### 1) User fault path (relevant to unsigned binaries / injected dylibs)

- `supplement_sleh_handle_user_data_abort` (`0xfffffe0007c53310`)
  - calls `supplement_vm_fault_internal` at `0xfffffe0007c534cc`
- `supplement_vm_fault_internal` (`0xfffffe0007baa2a8`)
  - calls `patched_vm_fault_enter_prepare` at `0xfffffe0007bac194`
  - if return != 0 (`CBNZ W0` at `0xfffffe0007bac19c`), enters error handling path

So user-mode instruction/data faults for mapped executable pages flow through this function.

### 2) Fault/page-in path variant

- `supplement_vm_fault_pagein_loop` (`0xfffffe0007bb2a48`)
  - calls `supplement_vm_fault_finalize_and_enter_prepare` at `0xfffffe0007bb2ed8`
- `supplement_vm_fault_finalize_and_enter_prepare` (`0xfffffe0007bad4b8`)
  - calls `patched_vm_fault_enter_prepare` at `0xfffffe0007bad578`

This confirms the function is central to both direct fault handling and page-in assisted flows.

## Why this matters for unsigned binaries and launchd dylib injection

- `execve`-stage AMFI bypass alone is not enough.
- Unsigned executable/dylib pages are still validated at fault-time when pages are actually touched.
- In this function, failed validation hits the reject path (invalid page log + return `50`), which blocks continued mapping/execution.
- Therefore, unsigned binary runtime and launchd dylib runtime both depend on suppressing or reworking this fault-time rejection behavior.

Inference from static evidence: this is a major reason launchd-side injected dylibs can still fail even if earlier launch checks are bypassed.

## What the current B9 patch implementation actually patches

Patcher: `scripts/patchers/kernel_jb_patch_vm_fault.py`

Current strict matcher (`BL -> LDRB [..,#0x2c] -> TBZ/TBNZ`) resolves to:

- patch site: `0xfffffe0007badbb0`
  - `BL supplement_vm_fault_state_lock_enter`
  - followed by `LDRB W8, [X20,#0x2C]`
  - followed by `TBZ W8, #5, ...`
- paired unlock remains at `0xfffffe0007badbec`:
  - `BL supplement_vm_fault_state_lock_leave`

So this B9 NOP currently removes a lock-enter call in a state-bit block, not the explicit code-sign reject return site itself.

## Corrected purpose statement

- Intended JB purpose (conceptually): reduce fault-time code-sign enforcement so unsigned runtime pages are not rejected.
- Current concrete implementation in this tree: NOP of a lock-enter helper call selected by a structural heuristic.
- This mismatch explains why B9 can be high-risk/unstable and why previous B9 offset equivalence assumptions were unsafe.

## IDA MCP renaming markers added

### patched group

- `0xfffffe0007bada3c` -> `patched_vm_fault_enter_prepare`
- patchpoint comment at `0xfffffe0007badbb0` (`[PATCHED/B9]`)

### supplement group

- `0xfffffe0007baa2a8` -> `supplement_vm_fault_internal`
- `0xfffffe0007bad4b8` -> `supplement_vm_fault_finalize_and_enter_prepare`
- `0xfffffe0007bb2a48` -> `supplement_vm_fault_pagein_loop`
- `0xfffffe0007bb31b8` -> `supplement_vm_fault_unwire_range`
- `0xfffffe0007baf150` -> `supplement_vm_fault_page_core`
- `0xfffffe0007c53310` -> `supplement_sleh_handle_user_data_abort`
- `0xfffffe0007c53bc0` -> `supplement_sleh_handle_kernel_data_abort`
- `0xfffffe0007c4007c` -> `supplement_vm_fault_state_lock_enter`
- `0xfffffe0007c40244` -> `supplement_vm_fault_state_lock_leave`
- wrapper/context names:
  - `supplement_vm_fault_entry_wrapper`
  - `supplement_vm_fault_fastpath_current_map`
  - `supplement_vm_fault_fastpath_current_thread_map`
  - `supplement_vm_fault_external_with_access_check`

## Symbol Consistency Audit (2026-03-05)
- Status: `mismatch`
- Recovered symbol `vm_fault_enter_prepare` exists at `0xfffffe0007bb8818`.
- This document's previously labeled patched function address (`0xfffffe0007bada3c`) likely refers to a related/internal fault path function and should be reconciled in a later pass.
