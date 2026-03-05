# C23 `patch_hook_cred_label_update_execve`

## Patch Goal
Install an inline trampoline on the sandbox cred-label execve hook, inject ownership-propagation shellcode, and resume original hook flow safely.

## Binary Targets (IDA + Recovered Symbols)
- Sandbox policy strings/data:
  - `"Sandbox"` pointer at `0xfffffe0007a66cc0`
  - `"Seatbelt sandbox policy"` pointer at `0xfffffe0007a66cc8`
  - `mpc_ops` table at `0xfffffe0007a66d20`
- Dynamic hook selection (ops[0..29], max size):
  - selected entry: `ops[18] = 0xfffffe00093d2ce4` (size `0x1070`)
- Recovered hook symbol (callee in this path):
  - `_hook_cred_label_update_execve` at `0xfffffe00093d0d0c`
- `vnode_getattr` resolution by string-near-BL method:
  - string `%s: vnode_getattr: %d` xref at `0xfffffe00084caa18`
  - nearest preceding BL target: `0xfffffe0007cd84f8`

## Call-Stack Analysis
- MAC framework dispatch -> `mac_policy_ops[18]` (`0xfffffe00093d2ce4`) -> internal call to `_hook_cred_label_update_execve` (`0xfffffe00093d0d0c`).
- No direct code xrefs to `ops[18]` function (expected: data-driven dispatch table call path).

## Patch-Site / Byte-Level Change
- Trampoline site: `0xfffffe00093d2ce4`
- Before:
  - bytes: `7F 23 03 D5`
  - asm: `PACIBSP`
- After:
  - asm: `B cave` (PC-relative, target depends on allocated cave offset)
- Cave semantics:
  - slot 0: relocated `PACIBSP`
  - slot 18: `BL vnode_getattr_target`
  - tail: restore regs + `B hook+4`

## Pseudocode (Before)
```c
int hook_cred_label_update_execve(args...) {
    // original sandbox hook logic
    ...
}
```

## Pseudocode (After)
```c
int hook_entry(args...) {
    branch_to_cave();
}

int cave(args...) {
    pacibsp();
    if (vp != NULL) {
        vnode_getattr(vp, &vap, &ctx);
        propagate_uid_gid_if_needed(new_cred, vap, proc);
    }
    branch_to_hook_plus_4();
}
```

## Symbol Consistency
- `_hook_cred_label_update_execve` symbol is present and aligned with call-path evidence.
- `ops[18]` wrapper itself has no recovered explicit symbol name; behavior is consistent with sandbox MAC dispatch wrapper.
