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
