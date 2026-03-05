# B8 `patch_convert_port_to_map`

## Patch Goal
Disable the panic path when userspace-controlled conversion reaches `kernel_map`, by forcing execution into the normal non-panic branch.

## Binary Targets (IDA + Recovered Symbols)
- Recovered symbol: `convert_port_to_map_with_flavor` at `0xfffffe0007b12024`.
- Panic string: `"userspace has control access to a kernel map %p through task %p @%s:%d"` at `0xfffffe0007040a32`.
- String xref: `0xfffffe0007b12118` in `sub_FFFFFE0007B12024`.

## Call-Stack Analysis
- Representative static callers of `convert_port_to_map_with_flavor`:
  - `sub_FFFFFE0007B89228`
  - `sub_FFFFFE0007B89F5C`
  - `sub_FFFFFE0007B8F2D0`
  - plus many IPC/task-port callsites
- In-function control flow:
  - map pointer PAC/auth checks
  - compare against `kernel_map`
  - conditional branch to safe path vs panic formatting + `_panic`.

## Patch-Site / Byte-Level Change
- Patch site: `0xfffffe0007b12100`
- Before:
  - bytes: `A1 02 00 54`
  - asm: `B.NE loc_FFFFFE0007B12154`
- After:
  - bytes: `09 00 00 14`
  - asm: `B #0x24` (to same safe target)

## Pseudocode (Before)
```c
if (map != kernel_map) {
    goto normal_path;
}
panic("userspace has control access to a kernel map ...");
```

## Pseudocode (After)
```c
goto normal_path;   // unconditional branch
```

## Symbol Consistency
- Recovered symbol name and disassembly semantics are consistent.
