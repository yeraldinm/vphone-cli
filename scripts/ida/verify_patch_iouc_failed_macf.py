import json
import ida_auto
import ida_bytes
import ida_funcs
import ida_idaapi
import ida_ida
import ida_name
import ida_search
import ida_ua
import ida_xref
import ida_lines
import idc


def ea_hex(ea):
    return f"0x{ea:016X}" if ea != idc.BADADDR else "BADADDR"


def read_cstr(ea, max_len=512):
    out = bytearray()
    for i in range(max_len):
        b = ida_bytes.get_byte(ea + i)
        if b < 0 or b == 0:
            break
        out.append(b)
    try:
        return out.decode("utf-8", errors="replace")
    except Exception:
        return ""


def find_all_cstrings(needle: bytes):
    seg = ida_idaapi.get_inf_structure()
    start = ida_ida.inf_get_min_ea()
    end = ida_ida.inf_get_max_ea()
    hits = []
    ea = start
    while True:
        ea = ida_search.find_binary(ea, end, needle.hex(" "), 16, ida_search.SEARCH_DOWN)
        if ea == idc.BADADDR:
            break
        # require c-string boundary
        prev = ida_bytes.get_byte(ea - 1) if ea > start else 0
        if prev == 0:
            hits.append(ea)
        ea += 1
    return hits


def disasm_line(ea):
    return idc.generate_disasm_line(ea, 0) or ""


def insn_mnem(ea):
    return idc.print_insn_mnem(ea)


def insn_opnd(ea, n):
    return idc.print_operand(ea, n)


def insn_size(ea):
    return idc.get_item_size(ea) or 4


def walk_range(start_ea, end_ea):
    ea = start_ea
    while ea < end_ea and ea != idc.BADADDR:
        yield ea
        ea += max(insn_size(ea), 4)


def get_call_targets_in_func(func):
    out = []
    for ea in walk_range(func.start_ea, func.end_ea):
        m = insn_mnem(ea)
        if m in ("BL", "BLRAA", "BLRAB", "BLR"):
            op0v = idc.get_operand_value(ea, 0)
            out.append({
                "ea": ea_hex(ea),
                "mnem": m,
                "op0": insn_opnd(ea, 0),
                "target": ea_hex(op0v) if op0v != idc.BADADDR else None,
                "target_name": ida_name.get_name(op0v) if op0v != idc.BADADDR else "",
            })
    return out


def xrefs_to(ea):
    out = []
    xr = ida_xref.get_first_dref_to(ea)
    while xr != idc.BADADDR:
        out.append(xr)
        xr = ida_xref.get_next_dref_to(ea, xr)
    xr = ida_xref.get_first_cref_to(ea)
    while xr != idc.BADADDR:
        out.append(xr)
        xr = ida_xref.get_next_cref_to(ea, xr)
    return sorted(set(out))


def main():
    ida_auto.auto_wait()

    result = {
        "kernel": idc.get_input_file_path(),
        "failed_macf": {},
        "iouc": {},
        "candidate_function": {},
        "checker_candidates": [],
        "ops648_evidence": [],
    }

    failed_hits = find_all_cstrings(b"failed MACF")
    result["failed_macf"]["string_hits"] = [ea_hex(ea) for ea in failed_hits]

    iouc_hits = find_all_cstrings(b"IOUC")
    result["iouc"]["string_hits"] = [ea_hex(ea) for ea in iouc_hits]

    fail_xrefs = []
    for s in failed_hits:
        for xr in xrefs_to(s):
            fail_xrefs.append((s, xr))

    fail_xrefs = sorted(set(fail_xrefs), key=lambda x: x[1])
    result["failed_macf"]["xrefs"] = []

    candidate_fn = None
    for s, xr in fail_xrefs:
        f = ida_funcs.get_func(xr)
        if not f:
            continue
        fn = {
            "string_ea": ea_hex(s),
            "xref_ea": ea_hex(xr),
            "func_start": ea_hex(f.start_ea),
            "func_end": ea_hex(f.end_ea),
            "func_name": ida_name.get_name(f.start_ea),
        }
        result["failed_macf"]["xrefs"].append(fn)
        if candidate_fn is None:
            candidate_fn = f

    if candidate_fn:
        fn = candidate_fn
        cf = {
            "start": ea_hex(fn.start_ea),
            "end": ea_hex(fn.end_ea),
            "name": ida_name.get_name(fn.start_ea),
            "head_disasm": [],
            "near_failed_macf": [],
            "call_targets": get_call_targets_in_func(fn),
            "xrefs_from": [],
            "xrefs_to": [],
        }

        # function head
        for ea in walk_range(fn.start_ea, min(fn.start_ea + 0x40, fn.end_ea)):
            cf["head_disasm"].append({"ea": ea_hex(ea), "line": disasm_line(ea)})

        # windows around failed MACF xrefs in this function
        for item in result["failed_macf"]["xrefs"]:
            xr = int(item["xref_ea"], 16)
            if not (fn.start_ea <= xr < fn.end_ea):
                continue
            win = {"xref": ea_hex(xr), "lines": []}
            start = max(fn.start_ea, xr - 0x40)
            end = min(fn.end_ea, xr + 0x60)
            for ea in walk_range(start, end):
                win["lines"].append({"ea": ea_hex(ea), "line": disasm_line(ea)})
            cf["near_failed_macf"].append(win)

        # xrefs from/to function
        xr = ida_xref.get_first_cref_to(fn.start_ea)
        while xr != idc.BADADDR:
            cf["xrefs_to"].append(ea_hex(xr))
            xr = ida_xref.get_next_cref_to(fn.start_ea, xr)

        xr = ida_xref.get_first_cref_from(fn.start_ea)
        while xr != idc.BADADDR:
            cf["xrefs_from"].append(ea_hex(xr))
            xr = ida_xref.get_next_cref_from(fn.start_ea, xr)

        result["candidate_function"] = cf

    # Find evidence of ops +0x648 callbacks in whole DB
    min_ea = ida_ida.inf_get_min_ea()
    max_ea = ida_ida.inf_get_max_ea()
    for ea in walk_range(min_ea, max_ea):
        m = insn_mnem(ea)
        if m != "LDR":
            continue
        op0 = insn_opnd(ea, 0).replace(" ", "")
        op1 = insn_opnd(ea, 1).replace(" ", "")
        if ",#0x648]" in op1 and op0.startswith("X"):
            f = ida_funcs.get_func(ea)
            result["ops648_evidence"].append({
                "ea": ea_hex(ea),
                "line": disasm_line(ea),
                "func_start": ea_hex(f.start_ea) if f else None,
                "func_name": ida_name.get_name(f.start_ea) if f else "",
            })
            if len(result["ops648_evidence"]) >= 20:
                break

    out_path = idc.ARGV[1] if len(idc.ARGV) > 1 else "/tmp/iouc_ida_verify.json"
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2, ensure_ascii=False)

    print("[IDA] wrote", out_path)
    idc.qexit(0)


if __name__ == "__main__":
    main()
