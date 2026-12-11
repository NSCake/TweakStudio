#
#  ida_helpers.py
#  Tweak Studio
#
#  Created by Tanner Bennett on 2021-06-22
#  Copyright (c) 2021 Tanner Bennett. All rights reserved.
#

import types

import ida_typeinf
from ida_bytes import get_strlit_contents, is_mapped
from ida_funcs import func_t, get_func
from ida_hexrays import (
    MLI_NAME,
    MLI_TYPE,
    RETRIEVE_ALWAYS,
    VDI_TAIL,
    cit_block,
    clear_cached_cfuncs,
    cot_var,
    ctree_item_t,
    decompile,
    lvar_saved_info_t,
    modify_user_lvar_info,
    treeloc_t,
)
from ida_idaapi import BADADDR
from ida_kernwin import str2ea
from ida_lines import COLOR_ADDR, COLOR_ADDR_SIZE, COLOR_OFF, COLOR_ON, tag_remove
from ida_nalt import get_str_type
from ida_name import SN_NOWARN, demangle_name, set_name
from ida_typeinf import PT_SIL, TINFO_DEFINITE, apply_tinfo, tinfo_t
from idautils import Names
from idc import get_func_name, get_name_ea_simple

collections = [dict, list, map, types.GeneratorType]
nonListLists = [map, types.GeneratorType]
excluded = [func_t]


def safe_getattr(obj, key):
    """`getattr()` without crashing."""
    try:
        return getattr(obj, key)
    except Exception:
        return None

def reflect(obj):
    """For debugging only. Reflect an object into a dictionary."""
    if obj is None:
        return None

    cls = type(obj)

    if cls in [str, int, float, bool]:
        return obj

    if cls in collections:
        if isinstance(obj, list):
            return [reflect(e) for e in obj]
        # elif cls in nonListLists:
        #     return [reflect(e) for e in list(obj)]
        elif isinstance(obj, dict):
            return { k: reflect(v) for k, v in obj.items() }
        else:
            return 'collection?'

    keys = [p for p in dir(cls) if isinstance(getattr(cls,p), property)]
    values = [reflect(safe_getattr(obj, key)) for key in keys]
    props = {}
    for pair in zip(keys, values):
        props[pair[0]] = pair[1]

    return props if props != {} else str(cls)


def decomp(addr):
    """Return the `cfunc_t` and its pseudocode as a tuple for a given address"""
    # Decompile this function
    cfunc = decompile(addr) # type: cfuncptr_t
    psc = cfunc.pseudocode # type: strvec_t
    return (cfunc, psc)

def citem_by_pos(psc, lineno, col):
    """
    Return the `citem_t` index corresponding to a zero-based (line, column) position.
    This number is an index into `cfuncptr_t.treeitems`
    """

    if lineno >= psc.size():
        raise Exception("Line index out of bounds for function")

    line = psc[lineno].line

    # Position in the actual string, including color codes
    i = 0
    # Position in the displayed string, no color codes
    c = 0
    last_idx = None
    line_length = len(line)

    if col >= line_length:
        raise Exception("Column index out of bounds for line")

    # lex COLOR_ADDR tokens from the line of text
    while i < line_length:

        # does this character mark the start of a new COLOR_* token?
        if line[i] == COLOR_ON:
            # yes, so move past the COLOR_ON byte
            i += 1

            # is this sequence for a COLOR_ADDR?
            if ord(line[i]) == COLOR_ADDR:
                # yes, so move past the COLOR_ADDR byte
                i += 1

                # A COLOR_ADDR token is followed by either 8, or 16 characters
                # (a hex encoded number) that represents an address/pointer.
                # in this context, it is actually the index number of a citem
                citem_index = int(line[i:i + COLOR_ADDR_SIZE], 16)
                i += COLOR_ADDR_SIZE

                # SANITY CHECK
                # NOTE: this value is arbitrary (although reasonable)
                # FIX: get this from cfunc.treeitems.size()
                if citem_index < 0x1000:
                    # save the extracted citem index
                    last_idx = citem_index

            # skip past the color code
            else:
                i += 1
        # does this character mark the end of a color code tag?
        elif line[i] == COLOR_OFF:
            # skip past COLOR_OFF as well as the color code
            i += 2

        # nothing we care about happened, keep lexing forward
        else:
            # Did we finally reach the given column? Checked at a displayed character,
            # so that a token at that column has its tags lexed first, not the last token's
            if c >= col:
                return last_idx

            i += 1
            c += 1

    # Impossible!
    raise Exception("Fatal error in citem_by_pos(): (c: " + str(c) + ", col: " + str(col) + ")")

def fresh_pseudocode(cfunc):
    # type:(cfuncptr_t) -> strvec_t
    """
    Return the pseudocode of `cfunc` and populate `cfunc.treeitems`, regenerated so that
    its lines match `str(cfunc)`, which the extension shows, even if comments changed since.
    """
    cfunc.refresh_func_ctext()
    return cfunc.get_pseudocode()

def pscLineForAddress(cfunc, addr):
    """
    Return the zero-based line of pseudocode in `cfunc` showing the code at the given address,
    or -1 if there isn't one, like for instructions the decompiler optimized away.
    Prefers the expression at that exact address over the statement containing it.
    """
    fresh_pseudocode(cfunc)
    items = [item for item in cfunc.treeitems if item.ea == addr]
    eamap = cfunc.get_eamap()
    if addr in eamap:
        items += list(eamap[addr])

    for item in items:
        # A block's coordinates are those of its opening brace
        if item.op != cit_block:
            _, y = cfunc.find_item_coords(item)
            if y >= 0:
                return y

    return -1

def pscData(cfunc, addr, line):
    """Return snippet-like data for a given address and the zero-based line of pseudocode showing it."""
    name = get_func_name(cfunc.entry_ea)
    return {
        "address": addr,
        "functionName": demangle(name, 8),
        "functionDecl": demangle(name),
        "functionAddress": cfunc.entry_ea,
        "lineNumber": line + 1,
        "lineContent": tag_remove(cfunc.get_pseudocode()[line].line),
    }

def pscDataForAddress(addr):
    """Return the line number and snippet-like pseudocode data for a given address."""
    func = get_func(addr)
    if func:
        cfunc = decompile(func.start_ea) # type: cfuncptr_t
        line = pscLineForAddress(cfunc, addr)
        if line >= 0:
            return (line + 1, pscData(cfunc, addr, line))

    return (-1, None)

def pscDataForLvarUses(cfunc, idx):
    # type:(cfuncptr_t, int) -> list
    """Return snippet-like pseudocode data for each line using the local variable with the given index."""
    fresh_pseudocode(cfunc)
    uses = {}
    for item in cfunc.treeitems:
        if item.op == cot_var and item.cexpr.v.idx == idx:
            _, line = cfunc.find_item_coords(item)
            if line >= 0 and line not in uses:
                uses[line] = pscData(cfunc, item.ea, line)

    return [uses[line] for line in sorted(uses)]

def demangle(name, disable_mask=0):
    # type:(str, int) -> str
    """Return the demangled form of a name, or the name itself if it isn't mangled."""
    return demangle_name(name, disable_mask) or name

def resolve_address(target):
    # type:(str) -> int
    """
    Resolve a name, address or expression like IDA's "Jump to address" does,
    or a name as pseudocode shows it: demangled, or without the leading underscore
    of a C symbol. Returns BADADDR if it can't be resolved.
    """
    target = target.strip()
    ea = get_name_ea_simple(target)
    if ea == BADADDR:
        ea = str2ea(target)
    # str2ea() turns some names it doesn't know into numbers that aren't addresses, like `main` into 16
    if ea is not None and ea != BADADDR and is_mapped(ea):
        return ea

    for ea, name in Names():
        if name == '_' + target or demangle(name, 8) == target:
            return ea

    return BADADDR

def parse_type(decl):
    # type:(str) -> tinfo_t
    """Parse a C type or declaration, like `char *` or `int __fastcall f(int)`; returns None if invalid."""
    tif = tinfo_t()
    if ida_typeinf.parse_decl(tif, None, decl.strip().rstrip(';') + ';', PT_SIL) is None:
        return None
    return tif

def set_lvar_type(funcAddr, idx, decl):
    # type:(int, int, str) -> bool
    """Set the type of the local variable with the given index from a C declaration."""
    tif = parse_type(decl)
    if tif is None:
        return False

    info = lvar_saved_info_t()
    info.ll = decompile(funcAddr).lvars[idx]
    info.type = tif
    return modify_user_lvar_info(funcAddr, MLI_TYPE, info)

def set_global_type(ea, decl):
    # type:(int, str) -> bool
    """Set the type of a function or global variable from a C declaration."""
    tif = parse_type(decl)
    if tif is None or not apply_tinfo(ea, tif, TINFO_DEFINITE):
        return False

    # Any function using this symbol may decompile differently now
    clear_cached_cfuncs()
    return True

def rename_lvar(funcAddr, idx, name):
    # type:(int, int, str) -> bool
    """Rename the local variable with the given index, or reset it to its default name if `name` is empty."""
    # Hex-Rays accepts any name, even one that isn't a valid identifier
    if name and not name.isidentifier():
        return False

    info = lvar_saved_info_t()
    info.ll = decompile(funcAddr).lvars[idx]
    info.name = name
    return modify_user_lvar_info(funcAddr, MLI_NAME, info)

def rename_symbol(ea, name):
    # type:(int, str) -> bool
    """Rename a function or global variable, or reset it to its default name if `name` is empty."""
    return set_name(ea, name, SN_NOWARN)

# Strings and segments #

def string_at(ea):
    # type:(int) -> str
    """Return the contents of the string literal at the given address."""
    contents = get_strlit_contents(ea, -1, get_str_type(ea)) or b''
    return contents.decode('utf-8', 'backslashreplace')

def escape(text):
    # type:(str) -> str
    """Escape the characters of a string that aren't printable, like newlines, so that it fits on one line."""
    return ''.join(c if c.isprintable() else c.encode('unicode_escape').decode('ascii') for c in text)

def segment_contains(segment, ea):
    # type:(segment_t, int) -> bool
    """Whether the given segment contains the given address; `segment` may be None."""
    return segment is not None and segment.start_ea <= ea < segment.end_ea

# Comments #

def comment_location(cfunc, lineno):
    # type:(cfuncptr_t, int) -> treeloc_t
    """
    Return the location of the comment shown at the end of the given zero-based line of pseudocode,
    or None if the line can't have one, like the function's declaration.
    """
    psc = fresh_pseudocode(cfunc)
    if lineno >= psc.size():
        return None

    # A line's "tail" is where IDA puts a comment added to it, like after the `;` of a
    # statement, the `{` of a block, or an argument of a call spanning several lines.
    # Lines of block comments have no tail, but their "head" is where that block comment is
    head, tail = ctree_item_t(), ctree_item_t()
    cfunc.get_line_item(psc[lineno].line, 0, True, head, None, tail)
    item = tail if tail.citype == VDI_TAIL else head
    if item.citype != VDI_TAIL:
        return None

    # Copy the location, which belongs to the item
    loc = treeloc_t()
    loc.ea, loc.itp = item.loc.ea, item.loc.itp
    return loc

def create_comment(cfunc, lineno, comment):
    # type:(cfuncptr_t, int, str) -> bool
    """Adds or replaces the comment shown at the end of the given zero-based line of pseudocode."""
    loc = comment_location(cfunc, lineno)
    if loc is None:
        return False

    cfunc.set_user_cmt(loc, comment)
    cfunc.save_user_cmts()
    return True

def clear_comment(cfunc, lineno):
    # type:(cfuncptr_t, int) -> bool
    """Deletes the comment shown at the end of the given zero-based line of pseudocode, if any."""
    loc = comment_location(cfunc, lineno)
    if loc is None or not cfunc.get_user_cmt(loc, RETRIEVE_ALWAYS):
        return False

    cfunc.set_user_cmt(loc, "")
    cfunc.save_user_cmts()
    return True
