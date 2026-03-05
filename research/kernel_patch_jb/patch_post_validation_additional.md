# B5 `patch_post_validation_additional` (re-derived with static analysis)

## 1) Scope and result
- This patch is not a generic "postValidation nop"; it removes a specific SHA256-only reject gate inside AMFI's vnode signature callback flow.
- Why it matters: without this bypass, AMFI can reject otherwise-accepted code objects when hash type is not `2` (SHA256), which breaks unsigned/re-signed execution paths and dynamic loader paths used by launchd-loaded dylibs.

## 2) Re-validated artifacts
- IDA target DB: `/Users/qaq/Desktop/kernelcache.research.vphone600.macho` (already contains patched bytes at the B5 site).
- Raw unpatched cross-check (same firmware family, static patcher run): `vm/iPhone17,3_26.1_23B85_Restore/kernelcache.release.vphone600`
  - unique B5 hit found by patcher:
    - VA `0xfffffe00085bee8c`
    - original `0x7100081f` (`cmp w0, #2`)
    - patched `0x6b00001f` (`cmp w0, w0`)
- Patcher logic confirmed in `scripts/patchers/kernel_jb_patch_post_validation.py`:
  - anchor: `"AMFI: code signature validation failed"`
  - resolve caller, walk BL callees, patch `cmp w0,#imm` + `b.ne` pattern near prior BL.

## 3) IDA call trace (full picture)
- `jb_b5_supp_amfi_policy_init` at `0xfffffe0008640718` installs AMFI policy ops and writes callback pointer:
  - `0xfffffe0008640ac8`: store callback into `jb_b5_supp_ops_vnode_check_signature_ptr` (`0xfffffe0007851e40`).
  - `0xfffffe0008640c48`: register policy via `sub_FFFFFE00082CDDB0` (registration function).
- Registered callback is `jb_b5_supp_vnode_check_signature` at `0xfffffe0008641924`.
- This callback calls `jb_b5_patched_oop_jit_hash_gate` (`0xfffffe0008644564`) from 3 validation lanes:
  - trust-cache lane: `0xfffffe0008641e78`
  - can-execute-cdhash lane: `0xfffffe00086421b8`
  - dynamic/amfid lane: `0xfffffe00086428e4`

## 4) The exact reject gate that B5 neutralizes
- In `jb_b5_patched_oop_jit_hash_gate`:
  - `0xfffffe00086445a0`: `tbz w2,#0x1a,...` (gate only when bit 26 is set in flags argument)
  - `0xfffffe00086445a8`: `bl jb_b5_supp_get_cdhash_type`
  - `0xfffffe00086445ac`: **patch point** (`jb_b5_patchpt_cmp_hash_type`)
    - original logic: `cmp w0,#2`
    - patched logic: `cmp w0,w0`
  - `0xfffffe00086445b0`: `b.ne jb_b5_patchpt_hash_type_reject`
- Reject branch (`0xfffffe000864466c`) logs:
  - `"%s: Hash type is not SHA256 (%u) but %u"`
  - then returns `0` (failure path).

## 5) Why this blocks unsigned binaries and launchd dylib flow
- In `jb_b5_supp_vnode_check_signature`, trust-cache success sets bit 26 before calling this gate:
  - `0xfffffe0008641df8`: `orr w8,w8,#0x4000000`
- After each gate call, return value is inverted into failure state:
  - `v27 = gate_ret ^ 1` (decompiler view in all 3 lanes).
  - failure path emits `"AMFI: code signature validation failed.\n"` and marks image untrusted.
- Therefore, unpatched behavior is:
  - non-SHA256 hash type + bit26-set context -> forced reject.
- Why this hits jailbreak userland:
  - unsigned/re-signed binaries and injected dylibs depend on trustcache/dynamic AMFI acceptance lanes;
  - this extra SHA256-only gate can still kill them after earlier acceptance.
  - the same gate is reached from the dynamic lane, so launchd-loaded dylib validation can be blocked there as well.

## 6) IDA labels added (requested grouping)
- `supplement` group:
  - `0xfffffe0008640718` -> `jb_b5_supp_amfi_policy_init`
  - `0xfffffe0008641924` -> `jb_b5_supp_vnode_check_signature`
  - `0xfffffe0007f828f4` -> `jb_b5_supp_get_cdhash_type`
  - `0xfffffe0007851e40` -> `jb_b5_supp_ops_vnode_check_signature_ptr`
  - `0xfffffe0008638190` -> `jb_b5_supp_slot_hash_size_from_type`
  - `0xfffffe00071fe1a0` -> `jb_b5_supp_hash_type_size_table`
- `patched function` group:
  - `0xfffffe0008644564` -> `jb_b5_patched_oop_jit_hash_gate`
  - `0xfffffe00086445ac` -> `jb_b5_patchpt_cmp_hash_type`
  - `0xfffffe000864466c` -> `jb_b5_patchpt_hash_type_reject`

## 7) Net effect and risk
- Effect: B5 specifically disables the SHA256-type reject edge while keeping surrounding OOP-JIT entitlement checks in place.
- Risk: hash-type strictness in this lane is removed, so non-SHA256 code objects can pass this post-acceptance gate.
- Assessment: patch is required in this JB flow because it removes a late AMFI reject condition that otherwise defeats unsigned/re-signed binary and dynamic dylib execution paths.

## Symbol Consistency Audit (2026-03-05)
- Status: `partial`
- AMFI-related symbols are only partially recovered for this call chain.
- Patch-point semantics in this doc are primarily instruction/path validated, not fully symbol-resolved.
