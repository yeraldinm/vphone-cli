# B10 `patch_vm_map_protect`

## Patch Goal
Bypass a high-bit protection guard by converting a `TBNZ` check into unconditional `B`.

## Binary Targets (IDA + Recovered Symbols)
- Recovered symbol: `vm_map_protect` at `0xfffffe0007bd08d8`.
- Anchor string: `"vm_map_protect(%p,0x%llx,0x%llx) new=0x%x wired=%x @%s:%d"` at `0xfffffe0007049e44`.
- Anchor xref: `0xfffffe0007bd0efc` in `vm_map_protect`.

## Call-Stack Analysis
Representative static callers of `vm_map_protect` include:
- `sub_FFFFFE0007AF3968`
- `sub_FFFFFE0007B90928`
- `sub_FFFFFE0007B9F844`
- `sub_FFFFFE0007FD6EB0`
- additional VM/subsystem callsites

## Patch-Site / Byte-Level Change
- Selected guard site: `0xfffffe0007bd09a8`
- Before:
  - bytes: `78 24 00 B7`
  - asm: `TBNZ X24, #0x20, loc_FFFFFE0007BD0E34`
- After:
  - bytes: `23 01 00 14`
  - asm: `B #0x48C` (to same target)

## Pseudocode (Before)
```c
if (test_bit(flags, 0x20)) {
    goto guarded_path;
}
```

## Pseudocode (After)
```c
goto guarded_path;   // unconditional
```

## Symbol Consistency
- Recovered symbol name and patch context are consistent.
