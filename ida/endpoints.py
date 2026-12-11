#
#  endpoints.py
#  Tweak Studio
#
#  Created by Tanner Bennett on 2021-06-22
#  Copyright (c) 2021 Tanner Bennett. All rights reserved.
#

import idc
from ida_bytes import get_flags, get_item_head, is_strlit
from ida_funcs import get_func
from ida_hexrays import cot_ref, cot_var, decompile, open_pseudocode
from ida_lines import COLOR_ADDR, COLOR_ESC, COLOR_INV, COLOR_OFF, COLOR_ON, tag_remove
from ida_loader import DBFL_KILL, DBFL_TEMP
from ida_name import get_name
from ida_segment import get_segm_by_name
from ida_xref import XREF_FAR
from idautils import DataRefsTo, FuncItems, Functions, Heads, Segments, XrefsTo

import ida_helpers as ida
from globals import EditorAction, triggerShutdown

kEndpoints = []

def Endpoint(cls):
    global kEndpoints
    kEndpoints.append(cls)
    return cls

@Endpoint
class Shutdown:
    PATH = "/shutdown"

    @classmethod
    def run(cls, save):
        triggerShutdown()
        idc.save_database('', 0 if save else DBFL_KILL | DBFL_TEMP)
        return {}

@Endpoint
class Save:
    PATH = "/save"

    @classmethod
    def run(cls, outfile):
        idc.save_database(outfile or '', 0)
        return {}

@Endpoint
class ListSegments:
    PATH = "/segments"

    @classmethod
    def run(cls):
        return [idc.get_segm_name(ea) for ea in Segments()]

@Endpoint
class ListProcedures:
    PATH = "/procedures"

    @classmethod
    def run(cls, segment_name):
        if not segment_name:
            # Map each segment name to a list of procedures
            allProcs = map(cls.procsForSegment, ListSegments.run())
            # Flatten each list
            return sum(allProcs, [])
        else:
            return cls.procsForSegment(segment_name)

    @classmethod
    def procsForSegment(cls, segment_name):
        if not segment_name:
            raise Exception("did not specify a segment name")

        segment = get_segm_by_name(segment_name)
        if not segment:
            raise Exception("no segment named " + segment_name)

        named_procedures = []
        for ea in Functions(segment.start_ea, segment.end_ea):
            name = idc.get_func_name(ea)
            named_procedures.append(
                {
                    "label": ida.demangle(name, 8),
                    "decl": ida.demangle(name),
                    "address": ea,
                    "segment": segment_name,
                    # "obj": reflect(function)
                }
            )

        return named_procedures

@Endpoint
class ListStrings:
    PATH = "/strings"

    @classmethod
    def run(cls, segment_names = []):
        if segment_names:
            return cls.stringsInSegments(segment_names)
        else:
            return cls.cAndCFStrings()

    @classmethod
    def cAndCFStrings(cls):
        cfstrings = get_segm_by_name("__cfstring")
        cstrings = get_segm_by_name("__cstring")
        props = get_segm_by_name('__objc_const')
        ivars = get_segm_by_name('__objc_ivar')

        strings = []
        if not cstrings:
            return strings

        for ea in Heads(cstrings.start_ea, cstrings.end_ea):

            if is_strlit(get_flags(ea)):
                skip = False
                strAddr = ea
                segName = "__cstring"

                for xr in DataRefsTo(ea):
                    if ida.segment_contains(cfstrings, xr):
                        strAddr = xr
                        segName = "__cfstring"

                    # Skip ivars and properties
                    elif ida.segment_contains(ivars, xr) or ida.segment_contains(props, xr):
                        skip = True

                    break

                if not skip:
                    strings.append(
                        {
                            "label": ida.escape(ida.string_at(ea)),
                            "address": strAddr,
                            "segment": segName,
                        }
                    )

        return strings


    @classmethod
    def stringsInSegments(cls, segment_names):
        # type:(list[str]) -> list
        strings = []
        for sname in segment_names:
            seg = get_segm_by_name(sname)
            if not seg:
                continue

            for ea in Heads(seg.start_ea, seg.end_ea):
                if is_strlit(get_flags(ea)):
                    strings.append(
                        {
                            "label": ida.escape(ida.string_at(ea)),
                            "address": ea,
                            "segment": sname,
                        }
                    )

        return strings

@Endpoint
class ListSelectorXRefs:
    PATH = "/sel_xrefs"

    @classmethod
    def run(cls, string_address):
        selrefs = get_segm_by_name('__objc_selrefs')

        # Get the selector at this address
        string_address = get_item_head(string_address)
        selector = ida.string_at(string_address)

        # Enumerate all references to this selector
        for xr in XrefsTo(string_address):
            sel = get_item_head(xr.frm)
            # ... until we find the (first) selref pointing to this selector
            if ida.segment_contains(selrefs, sel):
                # Then, list all references to that selref
                results = {}
                # Loop over each selref ref and find the pseudocode
                for ref in DataRefsTo(sel):
                    lineno, data = ida.pscDataForAddress(ref)
                    # Store only one ref for each line number
                    if data and not lineno in results:
                        # Only store if line content contains the selector
                        lineContent = data['lineContent']
                        if selector in lineContent:
                            results[lineno] = data
                        # TODO: return all matches in another part of the response

                return list(results.values())

        # Probably not a selector, or has no references
        return []

@Endpoint
class ListXrefs:
    PATH = "/xrefs"

    @classmethod
    def run(cls, address):
        # Enumerate all code and data references to this address
        results = {}
        for xref in XrefsTo(address, XREF_FAR):
            lineno, data = ida.pscDataForAddress(xref.frm)
            # Store first ref for each line of each function
            if data and not (data['functionAddress'], lineno) in results:
                results[(data['functionAddress'], lineno)] = data

        return list(results.values())

@Endpoint
class LocateAddress:
    PATH = "/locate"

    @classmethod
    def run(cls, target):
        """Return snippet-like data for the pseudocode at an address or name, or None if not in a function"""
        ea = target if isinstance(target, int) else ida.resolve_address(target)
        func = get_func(ea)
        if not func:
            return None

        _, data = ida.pscDataForAddress(ea)
        # Fall back on the function's first line, like for its entry point
        return data or ida.pscData(decompile(func.start_ea), ea, 0)

@Endpoint
class SymbolForAddress:
    PATH = "/symbolicate"

    @classmethod
    def run(cls, addr):
        return get_name(get_item_head(addr))

@Endpoint
class DecompileProcedure:
    PATH = "/decompile"

    @classmethod
    def run(cls, procedure_address):
        # if not init_hexrays_plugin(PLUGIN_PROC):
        #     raise Exception("Plugin or script not compatible with decompiler")

        if not procedure_address:
            raise Exception("did not specify procedure address")

        if get_func(procedure_address):
            cfunc = decompile(procedure_address) # type: cfuncptr_t
            return str(cfunc)

        raise Exception("Failed to find the specified procedure")

@Endpoint
class ListProcedureCTreeItems:
    PATH = "/ctree_items"

    @classmethod
    def run(cls, addr):

        # Map line numbers to groups of citems per line
        # linesToCItems = {}
        # for lineNumber in range(psc.size()):
        #     lineText = psc[lineNumber].line
        #     # Parse out citem indexes from the line's tags
        #     linesToCItems[lineNumber] = du.lex_citem_indexes(lineText)

        return []

@Endpoint
class ExprTypeUnderCursor:
    PATH = "/expr_at_pos"

    @classmethod
    def run(cls, addr, line, col):
        cfunc, psc = ida.decomp(addr)
        idx = ida.citem_by_pos(psc, line, col)
        if idx:
            expr = cfunc.treeitems[idx].cexpr # type: cexpr_t
            obj_ea = expr.x.obj_ea if expr.op == cot_ref else expr.obj_ea
            lvar = cfunc.lvars[expr.v.idx] if expr.op == cot_var else None
            var = lvar.name if lvar else None
            return {
                'type': expr.op,
                'citem': idx,
                'data': {
                    'name': var if var else SymbolForAddress.run(obj_ea),
                    'lvar': expr.v.idx if var else -1,
                    'obj_ea': obj_ea,
                    'type': lvar.type().dstr() if lvar else (idc.get_type(obj_ea) or expr.type.dstr()),
                }
            }

        # No expr under cursor
        return {'type': -1}

@Endpoint
class DisassembleProcedure:
    PATH = "/disassemble"

    @classmethod
    def run(cls, proc_address):
        if not proc_address:
            raise Exception("did not specify procedure address")

        disassembly = ""

        if get_func(proc_address):
            for ea in FuncItems(proc_address):
                disassembly += idc.generate_disasm_line(ea, 0) + "\n"
        # Maybe this should return a list of instructions, instead of combining them into 1 string?
        return disassembly

@Endpoint
class PerformEditorAction:
    PATH = "/editor_action"

    @classmethod
    def run(cls, action, args):
        if not action:
            return None

        if action == EditorAction.addComment:
            funcAddr = args['funcAddr']
            lineno = args['line']
            comment = args['comment']

            # Cannot comment function itself
            if lineno == 0:
                return False

            cfunc, linesToCItems, _, _ = ida.citemData(funcAddr)

            lineItems = linesToCItems[lineno]
            if len(lineItems) > 0: # Some lines have no tree items
                lastCItemIdx = lineItems.pop()
                lineEA = cfunc.treeitems[lastCItemIdx].ea

                return ida.create_comment(cfunc, lineEA, comment)

            return False

        elif action == EditorAction.renameVar:
            # lineno = args.line
            # col = args.col
            funcAddr = args['funcAddr']
            itemIdx = args['idx']
            name = args['name']
            clear = args['clear']

            window = open_pseudocode(funcAddr, False) # type: vdui_t
            cfunc = decompile(funcAddr) # type: cfuncptr_t
            return window.rename_lvar(cfunc.lvars[itemIdx], name, not clear)

        elif action == EditorAction.clearComment:
            cfunc = decompile(args['funcAddr']) # type: cfuncptr_t
            return ida.clear_comment(cfunc, args['line'])

        elif action == EditorAction.listXrefs:
            # Uses of a local variable; xrefs to symbols come from ListXrefs
            cfunc = decompile(args['funcAddr']) # type: cfuncptr_t
            return ida.pscDataForLvarUses(cfunc, args['idx'])

        elif action == EditorAction.setType:
            if 'address' in args:
                return ida.set_global_type(args['address'], args['type'])
            return ida.set_lvar_type(args['funcAddr'], args['idx'], args['type'])

        else:
            return False

@Endpoint
class dbg_LineData:
    PATH = "/line_data"

    @classmethod
    def run(cls, addr, line):
        cfunc, psc = ida.decomp(addr)
        t = psc[line].line
        return {'line': tag_remove(t), 'bytes': list(t.encode("utf-8")),
            'tags': {
                'COLOR_ON': str(COLOR_ON),
                'COLOR_OFF': str(COLOR_OFF),
                'COLOR_ADDR': str(COLOR_ADDR),
                'COLOR_ESC': str(COLOR_ESC),
                'COLOR_INV': str(COLOR_INV),
            }
        }
