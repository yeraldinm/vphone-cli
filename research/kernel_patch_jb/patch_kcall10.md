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
