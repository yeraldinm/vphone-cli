# B12 `patch_dounmount`

## Patch Goal
Bypass a MAC authorization call in `dounmount` by NOP-ing a strict `mov w1,#0 ; mov x2,#0 ; bl ...` callsite.

## Binary Targets (IDA + Recovered Symbols)
- Recovered symbols:
  - `dounmount` at `0xfffffe0007cb6ea0`
  - `safedounmount` at `0xfffffe0007cb6cec`
- Anchor string: `"dounmount: no coveredvp @%s:%d"` at `0xfffffe0007056950`.
- Anchor xref: `0xfffffe0007cb7700` in `sub_FFFFFE0007CB6EA0`.

## Call-Stack Analysis
- Static callers into `dounmount` include:
  - `sub_FFFFFE0007CA45E4`
  - `sub_FFFFFE0007CAAE28`
  - `sub_FFFFFE0007CB6CEC`
  - `sub_FFFFFE0007CB770C`
- This confirms the expected unmount path context.

## Patch-Site / Byte-Level Change
- Intended matcher requires exact pair:
  - `mov w1, #0`
  - `mov x2, #0`
  - `bl ...`
- In current IDA state, the close callsite is:
  - `mov w1, #0x10 ; mov x2, #0 ; bl sub_FFFFFE0007CAB27C` at `0xfffffe0007cb75b0`
- Therefore strict matcher is not satisfied in this image state.
- Fail-closed behavior is correct: no patch should be emitted here unless exact semantics are revalidated.

## Pseudocode (Before)
```c
rc = mac_check(..., 0, 0);
if (rc != 0) {
    return rc;
}
```

## Pseudocode (After)
```c
// BL mac_check replaced by NOP
// execution continues as if check passed
```

## Symbol Consistency
- `dounmount` symbol resolution is consistent.
- Pattern-level mismatch indicates prior hardcoded assumptions are not universally valid.
