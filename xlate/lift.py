#!/usr/bin/env python3
"""Static binary translator: x86_64 Mach-O image -> C for any 64-bit target.

usage: lift.py <image path> <image id> <out dir>

Every function (LC_FUNCTION_STARTS, plus call and tail-jump targets) becomes
a C function `void F_<id>_<addr>(XLCPU *c)` working on an emulated register
file (general registers in C locals, XMM registers in the CPU struct) and
the emulated stack, which is ordinary memory. Image addresses are the
original ones plus the load slide `S`. Calls to imported functions and the
Objective-C messengers go through the runtime's bridges (xlate/rt), which
convert between the SysV x86_64 convention and the native one.

Also written: the image itself (segments as laid out in memory, image.bin),
its rebases, binds, exports and section offsets (image.c), so the runtime
can load it.
"""

import os
import re
import struct
import sys

import capstone
import lief
from capstone import x86

import eh

GPR = {}
for i, n in enumerate(["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi"]):
    GPR[n] = (i, 64)
    GPR["e" + n[1:]] = (i, 32)
    GPR[n[1:]] = (i, 16)
for i, (lo, hi) in enumerate([("al", "ah"), ("cl", "ch"), ("dl", "dh"), ("bl", "bh")]):
    GPR[lo] = (i, 8)
    GPR[hi] = (i, "h")
GPR.update({"spl": (4, 8), "bpl": (5, 8), "sil": (6, 8), "dil": (7, 8)})
for i in range(8, 16):
    GPR["r%d" % i] = (i, 64)
    GPR["r%dd" % i] = (i, 32)
    GPR["r%dw" % i] = (i, 16)
    GPR["r%db" % i] = (i, 8)

UT = {8: "uint8_t", 16: "uint16_t", 32: "uint32_t", 64: "uint64_t"}
ST = {8: "int8_t", 16: "int16_t", 32: "int32_t", 64: "int64_t"}
MASK = {8: "0xffULL", 16: "0xffffULL", 32: "0xffffffffULL", 64: "0xffffffffffffffffULL"}

CONDS = {
    "o": "COND_O",
    "no": "!COND_O",
    "b": "COND_B",
    "ae": "!COND_B",
    "e": "COND_E",
    "ne": "!COND_E",
    "be": "COND_BE",
    "a": "!COND_BE",
    "s": "COND_S",
    "ns": "!COND_S",
    "p": "COND_P",
    "np": "!COND_P",
    "l": "COND_L",
    "ge": "!COND_L",
    "le": "COND_LE",
    "g": "!COND_LE",
}
CONDS.update(
    {
        "c": CONDS["b"],
        "nc": CONDS["ae"],
        "z": CONDS["e"],
        "nz": CONDS["ne"],
        "nae": CONDS["b"],
        "nb": CONDS["ae"],
        "na": CONDS["be"],
        "nbe": CONDS["a"],
        "nge": CONDS["l"],
        "nl": CONDS["ge"],
        "ng": CONDS["le"],
        "nle": CONDS["g"],
        "pe": CONDS["p"],
        "po": CONDS["np"],
    }
)

MSGSEND = {
    "_objc_msgSend": "XL_MSG_NORMAL",
    "_objc_msgSend_stret": "XL_MSG_STRET",
    "_objc_msgSendSuper2": "XL_MSG_SUPER2",
    "_objc_msgSendSuper2_stret": "XL_MSG_SUPER2_STRET",
    "_objc_msgSend_fpret": "XL_MSG_NORMAL",
    "_objc_msgSendSuper": "XL_MSG_SUPER",
    "_objc_msgSend_fp2ret": "XL_MSG_NORMAL",
}
SPECIAL = {
    "_objc_begin_catch": "xl_begin_catch",
    "_objc_end_catch": "xl_end_catch",
    "__Unwind_Resume": "xl_unwind_resume",
    "___stack_chk_fail": "xl_stack_chk_fail",
    "_objc_exception_throw": "xl_exception_throw",
    "_objc_exception_rethrow": "xl_exception_rethrow",
    # C++ exceptions travel as Objective-C ones wrapping the thrown object (runtime.m)
    "___cxa_throw": "xl_cxa_throw",
    "___cxa_rethrow": "xl_cxa_rethrow",
    "___cxa_begin_catch": "xl_cxa_begin_catch",
    "___cxa_end_catch": "xl_cxa_end_catch",
    "___cxa_allocate_exception": "xl_cxa_allocate_exception",
    "___cxa_free_exception": "xl_cxa_free_exception",
    "___cxa_call_unexpected": "xl_cxa_call_unexpected",
}
THROWERS = {"xl_exception_throw", "xl_exception_rethrow", "xl_unwind_resume", "xl_cxa_throw", "xl_cxa_rethrow"}


class Unsupported(Exception):
    pass


class Image:
    def __init__(self, path, ident, names):
        self.ident = ident
        self.bin = lief.MachO.parse(path).at(0)
        b = self.bin
        self.segs = [s for s in b.segments if s.name not in ("__PAGEZERO", "__LINKEDIT")]
        self.lo = self.segs[0].virtual_address
        self.hi = max(s.virtual_address + s.virtual_size for s in self.segs)
        self.sections = {}
        for s in self.segs:
            for x in s.sections:
                self.sections[(s.name, x.name)] = (x.virtual_address, x.size)
        t = b.get_section("__text")
        self.text = (t.virtual_address, t.virtual_address + t.size)
        self.mem = bytearray(self.hi - self.lo)
        for s in self.segs:
            data = bytes(s.content)
            self.mem[s.virtual_address - self.lo : s.virtual_address - self.lo + len(data)] = data
        # binds: slot -> (symbol, addend)
        self.binds = {}
        for x in b.bindings:
            if x.has_symbol:
                self.binds[x.address] = (x.symbol.name, x.addend)
        self.rebases = sorted(r.address for r in b.relocations)
        self.exports = {}
        for e in b.exported_symbols:
            if e.has_export_info:
                self.exports[e.name] = e.export_info.address + (0 if e.export_info.address >= self.lo else self.lo)
        # stubs: stub address -> lazy pointer slot
        self.stubs = {}
        cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        cs.detail = True
        if ("__TEXT", "__stubs") in self.sections:
            a, n = self.sections[("__TEXT", "__stubs")]
            for i in cs.disasm(self.read(a, n), a):
                if i.mnemonic == "jmp" and i.operands[0].type == x86.X86_OP_MEM:
                    self.stubs[i.address] = i.address + i.size + i.operands[0].mem.disp
        starts = set()
        if b.has_function_starts:
            for f in b.function_starts.functions:
                starts.add(f if f >= self.lo else f + self.lo)
        self.starts = {s for s in starts if self.text[0] <= s < self.text[1]}
        self.names = names

    def read(self, addr, n):
        return bytes(self.mem[addr - self.lo : addr - self.lo + n])

    def u64(self, addr):
        return struct.unpack("<Q", self.read(addr, 8))[0]

    def i32(self, addr):
        return struct.unpack("<i", self.read(addr, 4))[0]

    def in_text(self, a):
        return self.text[0] <= a < self.text[1]

    def in_image(self, a):
        return self.lo <= a < self.hi

    def symbol_at_slot(self, slot):
        return self.binds.get(slot, (None, 0))[0]


class Func:
    def __init__(self, img, start, cs):
        self.img, self.start, self.cs = img, start, cs
        self.insns = {}
        self.leaders = {start}
        self.tables = {}  # jmp insn address -> list of targets
        self.ext_targets = set()  # calls/jumps to addresses outside (new function starts)
        self.sites = []
        if start in LSDA:
            try:
                self.sites = eh.parse_lsda(img, start, LSDA[start])
            except Exception as ex:
                print("bad LSDA for %x: %s" % (start, ex))
        self.decode()

    def decode(self):
        img = self.img
        work = [self.start]
        for site in self.sites:
            self.leaders.add(site[2])
            work.append(site[2])
        last_lea = {}
        while work:
            a = work.pop()
            while a not in self.insns:
                if not img.in_text(a):
                    self.insns[a] = "END"  # after a call that does not return
                    break
                if a != self.start and a in img.starts:
                    # falls into the next function: a tail call to it
                    self.insns[a] = None
                    break
                try:
                    i = next(self.cs.disasm(img.read(a, 16), a, 1))
                except StopIteration:
                    self.insns[a] = "END"  # data after a call that does not return
                    break
                self.insns[a] = i
                m = i.mnemonic
                nxt = a + i.size
                if m == "lea" and i.operands[1].mem.base == x86.X86_REG_RIP:
                    last_lea[i.operands[0].reg] = nxt + i.operands[1].mem.disp
                if m.startswith("j"):
                    op = i.operands[0]
                    if op.type == x86.X86_OP_IMM:
                        tgt = op.imm
                        if self.owns(tgt):
                            self.leaders.add(tgt)
                            work.append(tgt)
                        else:
                            self.ext_targets.add(tgt)
                        if m == "jmp":
                            break
                        self.leaders.add(nxt)
                    else:
                        if m != "jmp":
                            raise Unsupported("indirect jcc")
                        tg = self.jump_table(i, last_lea) if op.type == x86.X86_OP_REG else []
                        if tg:
                            self.tables[a] = tg
                            for t in tg:
                                self.leaders.add(t)
                                work.append(t)
                        break  # without a table: an indirect tail call
                elif m == "call":
                    op = i.operands[0]
                    if op.type == x86.X86_OP_IMM and img.in_text(op.imm):
                        self.ext_targets.add(op.imm)
                    elif op.type == x86.X86_OP_IMM and op.imm in img.stubs:
                        sym = img.symbol_at_slot(img.stubs[op.imm])
                        if sym in SPECIAL and SPECIAL[sym] in THROWERS:
                            # a throw never returns: whatever follows is data
                            self.insns[nxt] = "END"
                            break
                elif m in ("ret", "retf", "ud2", "hlt"):
                    break
                a = nxt

    def owns(self, tgt):
        # decided once per target: img.starts keeps growing while functions
        # are discovered, and emission must agree with what decoding assumed
        m = self.__dict__.setdefault("_owns", {})
        if tgt not in m:
            m[tgt] = self.owns0(tgt)
        return m[tgt]

    def owns0(self, tgt):
        # a jump target inside this function's range (up to the next start)
        img = self.img
        if tgt == self.start:
            return True
        if not img.in_text(tgt) or tgt in img.starts:
            return False
        nxt = min((s for s in img.starts if s > self.start), default=img.text[1])
        return self.start < tgt < nxt

    def jump_table(self, i, last_lea):
        """Targets of `jmp reg` after `lea tbl(%rip),rX; movslq (rX,rY,4),rZ; add rX,rZ`.
        Entries are read while they land inside the function."""
        op = i.operands[0]
        img = self.img
        bases = set(last_lea.values())
        limit = 4096
        prev = sorted(x for x in self.insns if x < i.address and self.insns[x] not in (None, "END"))[-12:]
        for k in range(len(prev) - 1, -1, -1):
            p = self.insns[prev[k]]
            if p.mnemonic == "cmp" and len(p.operands) == 2 and p.operands[1].type == x86.X86_OP_IMM:
                nx = self.insns.get(prev[k] + p.size)
                if nx is not None and nx != "END" and nx.mnemonic in ("ja", "jae", "jg", "jge"):
                    limit = p.operands[1].imm + (1 if nx.mnemonic in ("ja", "jg") else 0)
                break
        # the table the dispatch actually indexes: the base register of the
        # nearest preceding `movslq (base,idx,4)`, loaded by the nearest `lea`
        for k in range(len(prev) - 1, -1, -1):
            p = self.insns[prev[k]]
            if p.mnemonic == "movsxd" and p.operands[1].type == x86.X86_OP_MEM and p.operands[1].mem.scale == 4:
                breg = p.operands[1].mem.base
                for j in range(k - 1, -1, -1):
                    l = self.insns[prev[j]]
                    if l.mnemonic == "lea" and l.operands[0].reg == breg and l.operands[1].mem.base == x86.X86_REG_RIP:
                        bases = {l.address + l.size + l.operands[1].mem.disp}
                        break
                break
        best = []
        for base in bases:
            tg = []
            k = 0
            while True:
                try:
                    v = img.i32(base + 4 * k)
                except struct.error:
                    break
                t = base + v
                if not self.owns(t) or t == self.start:
                    break
                tg.append(t)
                k += 1
                if k >= limit:
                    break
            if len(tg) > len(best):
                best = tg
        return sorted(set(best))


class Emitter:
    def __init__(self, img, func, fidx, imports):
        self.img, self.f, self.fidx, self.imports = img, func, fidx, imports
        self.out = []
        self.ehs = []

    def name(self, addr):
        return "F_%s_%x" % (self.img.ident, addr)

    # ---- operands -------------------------------------------------------
    def reg(self, r):
        n = self.f.cs.reg_name(r)
        if n not in GPR:
            raise Unsupported("register %s" % n)
        return GPR[n]

    def addr(self, i, op):
        m = op.mem
        if m.segment != 0:
            raise Unsupported("segment override")
        if m.base == x86.X86_REG_RIP:
            return "A(0x%x)" % (i.address + i.size + m.disp)
        parts = []
        if m.base:
            parts.append("r%d" % self.reg(m.base)[0])
        if m.index:
            idx = "r%d" % self.reg(m.index)[0]
            parts.append(idx if m.scale == 1 else "%s*%d" % (idx, m.scale))
        if m.disp or not parts:
            parts.append("(uint64_t)%dLL" % m.disp if m.disp < 0 else "0x%xULL" % m.disp)
        return "(uint64_t)(%s)" % " + ".join(parts)

    def rd(self, i, op, size=None):
        size = size or op.size * 8
        if op.type == x86.X86_OP_REG:
            n, s = self.reg(op.reg)
            if s == "h":
                return "((uint8_t)(r%d >> 8))" % n
            if s == 64 and size == 64:
                return "r%d" % n
            return "((%s)r%d)" % (UT[size], n)
        if op.type == x86.X86_OP_IMM:
            return "0x%xULL" % (op.imm & int(MASK[size][:-3], 16))
        return "LD%d(%s)" % (size, self.addr(i, op))

    def wr(self, i, op, val, size=None):
        size = size or op.size * 8
        if op.type == x86.X86_OP_REG:
            n, s = self.reg(op.reg)
            if s == "h":
                return "r%d = (r%d & ~0xff00ULL) | ((uint64_t)(uint8_t)(%s) << 8);" % (n, n, val)
            if s == 64:
                return "r%d = (uint64_t)(%s);" % (n, val)
            if s == 32:
                return "r%d = (uint32_t)(%s);" % (n, val)
            return "r%d = (r%d & ~%s) | (%s)(%s);" % (n, n, MASK[s], UT[s], val)
        if op.type == x86.X86_OP_MEM:
            return "ST%d(%s, %s);" % (size, self.addr(i, op), val)
        raise Unsupported("write to immediate")

    def xr(self, op):
        n = self.f.cs.reg_name(op.reg)
        if not n.startswith("xmm"):
            raise Unsupported("expected xmm, got %s" % n)
        return "c->x[%s]" % n[3:]

    def reg_by_name(self, name):
        return GPR[name][0]

    def wr_reg(self, n, s, val):
        if s == 64:
            return "r%d = (uint64_t)(%s);" % (n, val)
        if s == 32:
            return "r%d = (uint32_t)(%s);" % (n, val)
        return "r%d = (r%d & ~%s) | (%s)(%s);" % (n, n, MASK[s], UT[s], val)

    def is_xmm(self, op):
        return op.type == x86.X86_OP_REG and self.f.cs.reg_name(op.reg).startswith("xmm")

    # ---- flags ----------------------------------------------------------
    def flags(self, kind, size, a, b, r):
        return "fop = FOP_%s%d; fa = %s; fb = %s; fr = %s;" % (kind, size, a, b, r)

    # ---- calls ----------------------------------------------------------
    def sync_call(self, call, tail):
        if tail:
            return "SO; %s; return;" % call
        return "SO; %s; SI;" % call

    def call_symbol(self, sym, slot, tail):
        """A call (or tail jump) to the imported symbol bound at `slot`."""
        if sym in MSGSEND:
            c = "xl_msgsend(c, %s)" % MSGSEND[sym]
        elif sym in SPECIAL:
            c = "%s(c)" % SPECIAL[sym]
        else:
            idx = self.imports.setdefault(sym, len(self.imports))
            c = "xl_ccall(c, &XI[%d], A(0x%x))" % (idx, slot)
        if tail:
            # the callee returns straight to our caller: drop our return
            # address first, so stack arguments sit where it expects them
            return "r4 += 8; SO; %s; return;" % c
        return "SO; %s; SI;" % c

    def site(self, a):
        for st in self.f.sites:
            if st[0] <= a < st[1]:
                return st
        return None

    def eh_desc(self, st):
        n = len(self.ehs)
        name = "EH_%s_%x_%d" % (self.img.ident, self.f.start, n)
        cl = ", ".join("{%d, 0x%x, %d}" % (f, slot, ind) for f, slot, ind in st[3][:8])
        self.ehs.append("static const XLEH %s = {%d, %d, {%s}};" % (name, len(st[3][:8]), 1 if st[4] else 0, cl))
        return name

    def try_wrap(self, i, call, pushed):
        """`call` is 'xl_x(c, args' without the closing parenthesis"""
        st = self.site(i.address)
        if st is None:
            return None
        d = self.eh_desc(st)
        fix = "r4 += 8; " if pushed else ""
        return "SO; if (%s, &%s, S)) { %sr0 = c->r[0]; r2 = c->r[2]; goto L_%x; } SI;" % (call, d, fix, st[2])

    def call_target(self, i, op, tail):
        if not tail:
            t = self.try_call(i, op)
            if t:
                return t
        return self.call_target0(i, op, tail)

    def try_call(self, i, op):
        if not self.f.sites or self.site(i.address) is None:
            return None
        img = self.img
        if op.type == x86.X86_OP_IMM and op.imm in img.stubs:
            slot = img.stubs[op.imm]
        elif op.type == x86.X86_OP_MEM and op.mem.base == x86.X86_REG_RIP and op.mem.index == 0:
            slot = i.address + i.size + op.mem.disp
        else:
            slot = None
        if slot is not None:
            sym = img.symbol_at_slot(slot)
            if sym and not self.translated_export(sym):
                if sym in SPECIAL:
                    if SPECIAL[sym] in THROWERS:
                        # a throw inside this function's own try range lands here
                        return self.try_wrap(i, "xl_try_fn(c, %s" % SPECIAL[sym], False)
                    return None
                if sym in MSGSEND:
                    return self.try_wrap(i, "xl_try_msgsend(c, %s" % MSGSEND[sym], False)
                idx = self.imports.setdefault(sym, len(self.imports))
                return self.try_wrap(i, "xl_try_ccall(c, &XI[%d], A(0x%x)" % (idx, slot), False)
            return self.try_wrap(i, "xl_try_call(c, LD64(A(0x%x))" % slot, False)
        if op.type == x86.X86_OP_IMM and img.in_text(op.imm):
            w = self.try_wrap(i, "xl_try_fn(c, %s" % self.name(op.imm), True)
            return "r4 -= 8; ST64(r4, A(0x%x)); %s" % (i.address + i.size, w)
        return self.try_wrap(i, "xl_try_call(c, %s" % self.rd(i, op, 64), False)

    def call_target0(self, i, op, tail):
        img = self.img
        if op.type == x86.X86_OP_IMM:
            t = op.imm
            if t in img.stubs:
                slot = img.stubs[t]
                sym = img.symbol_at_slot(slot)
                if sym and not self.translated_export(sym):
                    return self.call_symbol(sym, slot, tail)
                return self.indirect("LD64(A(0x%x))" % slot, tail)
            if img.in_text(t):
                if tail:
                    return "SO; %s(c); return;" % self.name(t)
                return "r4 -= 8; ST64(r4, A(0x%x)); SO; %s(c); SI;" % (i.address + i.size, self.name(t))
            raise Unsupported("call to %x" % t)
        if op.type == x86.X86_OP_MEM and op.mem.base == x86.X86_REG_RIP and op.mem.index == 0:
            slot = i.address + i.size + op.mem.disp
            sym = img.symbol_at_slot(slot)
            if sym and not self.translated_export(sym):
                return self.call_symbol(sym, slot, tail)
        return self.indirect(self.rd(i, op, 64), tail)

    def translated_export(self, sym):
        return sym in XEXPORTS

    def indirect(self, target, tail):
        if tail:
            return "SO; xl_jump(c, %s); return;" % target
        return "SO; xl_call(c, %s); SI;" % target

    # ---- one instruction ------------------------------------------------
    def insn(self, i):
        m = i.mnemonic
        ops = i.operands
        o = ops[0] if ops else None
        e = []
        if m.startswith("rep") and m != "rep movsq":
            pass
        if m in ("nop", "cld", "endbr64", "pause") or m.startswith("nop"):
            return []
        if m in ("mov", "movabs"):
            if self.is_xmm(ops[0]) or self.is_xmm(ops[1]):
                raise Unsupported("mov xmm")
            return [self.wr(i, ops[0], self.rd(i, ops[1], ops[0].size * 8))]
        if m == "movzx":
            return [self.wr(i, ops[0], self.rd(i, ops[1]))]
        if m in ("movsx", "movsxd"):
            s = ops[1].size * 8
            return [self.wr(i, ops[0], "(int64_t)(%s)%s" % (ST[s], self.rd(i, ops[1])))]
        if m == "cdqe":
            return ["r0 = (uint64_t)(int64_t)(int32_t)r0;"]
        if m == "cqo":
            return ["r2 = (uint64_t)((int64_t)r0 >> 63);"]
        if m == "cdq":
            return ["r2 = (uint32_t)((int32_t)r0 >> 31);"]
        if m == "lea":
            return [self.wr(i, ops[0], self.lea_value(i, ops[1]))]
        if m == "push":
            return ["{ uint64_t v = %s; r4 -= 8; ST64(r4, v); }" % self.rd(i, o, 64)]
        if m == "pop":
            return ["{ uint64_t v = LD64(r4); r4 += 8; %s }" % self.wr(i, o, "v")]
        if m == "leave":
            return ["r4 = r5; r5 = LD64(r4); r4 += 8;"]
        if m == "xchg":
            s = o.size * 8
            return [
                "{ uint64_t a = %s, b = %s; %s %s }"
                % (self.rd(i, ops[0]), self.rd(i, ops[1]), self.wr(i, ops[0], "b"), self.wr(i, ops[1], "a"))
            ]
        if m in ("add", "sub", "and", "or", "xor", "cmp", "test", "adc", "sbb"):
            s = o.size * 8
            if self.is_xmm(o):
                raise Unsupported("xmm alu")
            a = self.rd(i, ops[0], s)
            b = self.rd(i, ops[1], s)
            if (
                m == "xor"
                and ops[0].type == x86.X86_OP_REG
                and ops[1].type == x86.X86_OP_REG
                and ops[0].reg == ops[1].reg
            ):
                return [self.wr(i, ops[0], "0"), self.flags("LOGIC", s, "0", "0", "0")]
            op = {"add": "+", "sub": "-", "and": "&", "or": "|", "xor": "^", "cmp": "-", "test": "&"}.get(m)
            if m in ("adc", "sbb"):
                return [
                    "{ uint64_t a = %s, b = %s, cf = COND_B; uint64_t r = (a %s b %s cf) & %s; fr = xl_flags_%s(%d, a, b, cf, r); fop = FOP_DIRECT; %s }"
                    % (
                        a,
                        b,
                        "+" if m == "adc" else "-",
                        "+" if m == "adc" else "-",
                        MASK[s],
                        m,
                        s,
                        self.wr(i, ops[0], "r"),
                    )
                ]
            kind = {"add": "ADD", "sub": "SUB", "cmp": "SUB"}.get(m, "LOGIC")
            e.append(
                "{ uint64_t a = %s, b = %s, r = (a %s b) & %s; %s"
                % (a, b, op, MASK[s], self.flags(kind, s, "a", "b", "r"))
            )
            if m not in ("cmp", "test"):
                e.append(self.wr(i, ops[0], "r"))
            e.append("}")
            return [" ".join(e)]
        if m.startswith("lock "):
            # atomic read-modify-write on memory (reference counts, spin locks)
            base, s = m[5:], o.size * 8
            if o.type != x86.X86_OP_MEM:
                raise Unsupported(m)
            p = "(%s *)(uintptr_t)%s" % (UT[s], self.addr(i, o))
            if base in ("inc", "dec"):
                fn = "add" if base == "inc" else "sub"
                return [
                    "{ uint64_t a = __atomic_fetch_%s(%s, 1, __ATOMIC_SEQ_CST), r = (a %s 1) & %s; fcf = COND_B; %s }"
                    % (fn, p, "+" if base == "inc" else "-", MASK[s], self.flags(base.upper(), s, "a", "1", "r"))
                ]
            if base in ("add", "sub", "and", "or", "xor"):
                b = self.rd(i, ops[1], s)
                op = {"add": "+", "sub": "-", "and": "&", "or": "|", "xor": "^"}[base]
                kind = {"add": "ADD", "sub": "SUB"}.get(base, "LOGIC")
                return [
                    "{ uint64_t b = %s, a = __atomic_fetch_%s(%s, (%s)b, __ATOMIC_SEQ_CST), r = (a %s b) & %s; %s }"
                    % (b, base, p, UT[s], op, MASK[s], self.flags(kind, s, "a", "b", "r"))
                ]
            if base == "xadd":
                b = self.rd(i, ops[1], s)
                return [
                    "{ uint64_t b = %s, a = __atomic_fetch_add(%s, (%s)b, __ATOMIC_SEQ_CST), r = (a + b) & %s; %s %s }"
                    % (b, p, UT[s], MASK[s], self.flags("ADD", s, "a", "b", "r"), self.wr(i, ops[1], "a"))
                ]
            if base == "cmpxchg":
                acc = {8: "al", 16: "ax", 32: "eax", 64: "rax"}[s]
                n = self.reg_by_name(acc)
                return [
                    "{ %s exp = (%s)r0, want = (%s)%s; uint64_t a = exp; __atomic_compare_exchange_n(%s, &exp, want, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST); "
                    "uint64_t b = exp, r = (a - b) & %s; %s if (a != b) { %s } }"
                    % (
                        UT[s],
                        UT[s],
                        UT[s],
                        self.rd(i, ops[1], s),
                        p,
                        MASK[s],
                        self.flags("SUB", s, "a", "b", "r"),
                        self.wr_reg(n, s, "b"),
                    )
                ]
            raise Unsupported(m)
        if m == "cwde":
            return ["r0 = (uint32_t)(int32_t)(int16_t)r0;"]
        if m == "cbw":
            return ["r0 = (r0 & ~0xffffULL) | (uint16_t)(int16_t)(int8_t)r0;"]
        if m == "cmc":
            return ["fr = xl_flags_all(fop, fa, fb, fr, fcf) ^ 1; fop = FOP_DIRECT;"]
        if m in ("inc", "dec", "neg", "not"):
            s = o.size * 8
            a = self.rd(i, o, s)
            if m == "not":
                return [self.wr(i, o, "~%s" % a)]
            if m == "neg":
                return [
                    "{ uint64_t b = %s, r = (0 - b) & %s; %s %s }"
                    % (a, MASK[s], self.flags("SUB", s, "0", "b", "r"), self.wr(i, o, "r"))
                ]
            return [
                "{ uint64_t a = %s, r = (a %s 1) & %s; fcf = COND_B; %s %s }"
                % (a, "+" if m == "inc" else "-", MASK[s], self.flags(m.upper(), s, "a", "1", "r"), self.wr(i, o, "r"))
            ]
        if m in ("shrd", "shld") and len(ops) == 3:
            s = o.size * 8
            cnt = self.rd(i, ops[2], 8)
            a = self.rd(i, o, s)
            b = self.rd(i, ops[1], s)
            mk = "63" if s == 64 else "31"
            if m == "shrd":
                r = "((a >> n) | (b << (%d - n)))" % s
            else:
                r = "((a << n) | (b >> (%d - n)))" % s
            kind = "SHR" if m == "shrd" else "SHL"
            return [
                "{ unsigned n = (unsigned)(%s) & %s; uint64_t a = %s, b = %s; if (n && n < %d) { uint64_t r = %s & %s; %s %s } }"
                % (cnt, mk, a, b, s, r, MASK[s], self.flags(kind, s, "a", "n", "r"), self.wr(i, o, "r"))
            ]
        if m in ("shl", "shr", "sar", "sal", "rol", "ror"):
            s = o.size * 8
            cnt = "1" if len(ops) == 1 else self.rd(i, ops[1], 8)
            a = self.rd(i, o, s)
            mk = "63" if s == 64 else "31"
            if m in ("shl", "sal"):
                r = "(a << n)"
            elif m == "shr":
                r = "(a >> n)"
            elif m == "sar":
                r = "(uint64_t)((%s)(%s)a >> n)" % (ST[s], ST[s])
            elif m == "rol":
                r = "((a << (n %% %d)) | (a >> ((%d - n %% %d) %% %d)))" % (s, s, s, s)
            else:
                r = "((a >> (n %% %d)) | (a << ((%d - n %% %d) %% %d)))" % (s, s, s, s)
            kind = {"shl": "SHL", "sal": "SHL", "shr": "SHR", "sar": "SAR", "rol": "ROL", "ror": "ROR"}[m]
            return [
                "{ unsigned n = (unsigned)(%s) & %s; uint64_t a = %s; if (n) { uint64_t r = %s & %s; %s %s } }"
                % (cnt, mk, a, r, MASK[s], self.flags(kind, s, "a", "n", "r"), self.wr(i, o, "r"))
            ]
        if m in ("bt", "btc", "bts", "btr"):
            s = o.size * 8
            if ops[0].type == x86.X86_OP_MEM and ops[1].type == x86.X86_OP_REG:
                raise Unsupported("bt mem,reg")
            a = self.rd(i, o, s)
            n = "(%s & %d)" % (self.rd(i, ops[1], 8 if ops[1].type == x86.X86_OP_IMM else s), s - 1)
            e = [
                "{ uint64_t a = %s; unsigned n = (unsigned)%s; fr = xl_flags_all(fop, fa, fb, fr, fcf) & ~1ULL; fr |= (a >> n) & 1; fop = FOP_DIRECT;"
                % (a, n)
            ]
            if m != "bt":
                v = {"btc": "a ^ (1ULL << n)", "bts": "a | (1ULL << n)", "btr": "a & ~(1ULL << n)"}[m]
                e.append(self.wr(i, o, v))
            e.append("}")
            return [" ".join(e)]
        if m == "bswap":
            s = o.size * 8
            return [self.wr(i, o, "__builtin_bswap%d(%s)" % (s, self.rd(i, o)))]
        if m == "imul":
            if len(ops) == 1:
                s = o.size * 8
                if s == 64:
                    return [
                        "{ __int128 p = (__int128)(int64_t)r0 * (int64_t)%s; r0 = (uint64_t)p; r2 = (uint64_t)(p >> 64); fr = (p != (__int128)(int64_t)r0) ? 0x801 : 0; fop = FOP_DIRECT; }"
                        % self.rd(i, o)
                    ]
                if s == 32:
                    return [
                        "{ int64_t p = (int64_t)(int32_t)r0 * (int32_t)%s; r0 = (uint32_t)p; r2 = (uint32_t)(p >> 32); fr = (p != (int32_t)p) ? 0x801 : 0; fop = FOP_DIRECT; }"
                        % self.rd(i, o)
                    ]
                raise Unsupported("imul size")
            s = o.size * 8
            a = self.rd(i, ops[1] if len(ops) == 3 else ops[0], s)
            b = self.rd(i, ops[2] if len(ops) == 3 else ops[1], s)
            return [
                "{ __int128 p = (__int128)(%s)%s * (%s)%s; %s fr = (p != (__int128)(%s)p) ? 0x801 : 0; fop = FOP_DIRECT; }"
                % (ST[s], a, ST[s], b, self.wr(i, ops[0], "(uint64_t)p"), ST[s])
            ]
        if m == "mul":
            s = o.size * 8
            if s == 64:
                return [
                    "{ unsigned __int128 p = (unsigned __int128)r0 * %s; r0 = (uint64_t)p; r2 = (uint64_t)(p >> 64); fr = r2 ? 0x801 : 0; fop = FOP_DIRECT; }"
                    % self.rd(i, o)
                ]
            if s == 32:
                return [
                    "{ uint64_t p = (uint64_t)(uint32_t)r0 * (uint32_t)%s; r0 = (uint32_t)p; r2 = (uint32_t)(p >> 32); fr = (p >> 32) ? 0x801 : 0; fop = FOP_DIRECT; }"
                    % self.rd(i, o)
                ]
            raise Unsupported("mul size")
        if m in ("div", "idiv"):
            s = o.size * 8
            if s == 64:
                if m == "div":
                    return [
                        "{ unsigned __int128 n = ((unsigned __int128)r2 << 64) | r0; uint64_t d = %s; r0 = (uint64_t)(n / d); r2 = (uint64_t)(n %% d); }"
                        % self.rd(i, o)
                    ]
                return [
                    "{ __int128 n = (__int128)(((unsigned __int128)r2 << 64) | r0); int64_t d = (int64_t)%s; r0 = (uint64_t)(int64_t)(n / d); r2 = (uint64_t)(int64_t)(n %% d); }"
                    % self.rd(i, o)
                ]
            if s == 32:
                if m == "div":
                    return [
                        "{ uint64_t n = ((uint64_t)(uint32_t)r2 << 32) | (uint32_t)r0; uint32_t d = %s; r0 = (uint32_t)(n / d); r2 = (uint32_t)(n %% d); }"
                        % self.rd(i, o)
                    ]
                return [
                    "{ int64_t n = (int64_t)(((uint64_t)(uint32_t)r2 << 32) | (uint32_t)r0); int32_t d = (int32_t)%s; r0 = (uint32_t)(int32_t)(n / d); r2 = (uint32_t)(int32_t)(n %% d); }"
                    % self.rd(i, o)
                ]
            if s == 16:
                # dx:ax / src -> ax quotient, dx remainder (upper register bits kept)
                if m == "div":
                    return [
                        "{ uint32_t n = ((uint32_t)(uint16_t)r2 << 16) | (uint16_t)r0; uint16_t d = %s; r0 = (r0 & ~0xffffULL) | (uint16_t)(n / d); r2 = (r2 & ~0xffffULL) | (uint16_t)(n %% d); }"
                        % self.rd(i, o)
                    ]
                return [
                    "{ int32_t n = (int32_t)(((uint32_t)(uint16_t)r2 << 16) | (uint16_t)r0); int16_t d = (int16_t)%s; r0 = (r0 & ~0xffffULL) | (uint16_t)(int16_t)(n / d); r2 = (r2 & ~0xffffULL) | (uint16_t)(int16_t)(n %% d); }"
                    % self.rd(i, o)
                ]
            if s == 8:
                # ax / src -> al quotient, ah remainder
                if m == "div":
                    return [
                        "{ uint16_t n = (uint16_t)r0; uint8_t d = %s; r0 = (r0 & ~0xffffULL) | ((uint64_t)(uint8_t)(n %% d) << 8) | (uint8_t)(n / d); }"
                        % self.rd(i, o)
                    ]
                return [
                    "{ int16_t n = (int16_t)r0; int8_t d = (int8_t)%s; r0 = (r0 & ~0xffffULL) | ((uint64_t)(uint8_t)(n %% d) << 8) | (uint8_t)(n / d); }"
                    % self.rd(i, o)
                ]
            raise Unsupported("div size")
        if m.startswith("set"):
            return [self.wr(i, o, "(%s) ? 1 : 0" % CONDS[m[3:]])]
        if m.startswith("cmov"):
            s = o.size * 8
            # a 32-bit cmov zero-extends the destination even when not taken
            return [
                "%s"
                % self.wr(i, ops[0], "(%s) ? %s : %s" % (CONDS[m[4:]], self.rd(i, ops[1], s), self.rd(i, ops[0], s)))
            ]
        if m == "stc":
            return ["fr = xl_flags_all(fop, fa, fb, fr, fcf) | 1; fop = FOP_DIRECT;"]
        if m == "clc":
            return ["fr = xl_flags_all(fop, fa, fb, fr, fcf) & ~1ULL; fop = FOP_DIRECT;"]
        if m == "rep movsq" or (m == "movsq" and i.prefix[0] == 0xF3):
            return ["memmove((void *)r7, (void *)r6, r1 * 8); r7 += r1 * 8; r6 += r1 * 8; r1 = 0;"]
        if m in ("rep movsb",):
            return ["memmove((void *)r7, (void *)r6, r1); r7 += r1; r6 += r1; r1 = 0;"]
        if m in ("rep stosq", "rep stosd", "rep stosb"):
            n = {"rep stosq": 8, "rep stosd": 4, "rep stosb": 1}[m]
            return ["for (; r1; r1--, r7 += %d) ST%d(r7, r0);" % (n, n * 8)]
        if m == "ud2" or m == "hlt":
            return ["xl_trap(c, 0x%x);" % i.address]
        x = self.sse(i, m, ops)
        if x is not None:
            return x
        raise Unsupported("%s %s" % (m, i.op_str))

    def lea_value(self, i, op):
        m = op.mem
        if m.base == x86.X86_REG_RIP:
            t = i.address + i.size + m.disp
            img = self.img
            if t in img.stubs:
                return "LD64(A(0x%x))" % img.stubs[t]
            if img.in_text(t) and t in FUNCS:
                return "xl_fp(&XF[%d])" % FUNCS[t]
        return self.addr(i, op)

    # ---- SSE ------------------------------------------------------------
    def xsrc64(self, i, op):
        """low 64 bits of an xmm register or a 64-bit memory operand"""
        if self.is_xmm(op):
            return "%s.q[0]" % self.xr(op)
        return "LD64(%s)" % self.addr(i, op)

    def xsrc32(self, i, op):
        if self.is_xmm(op):
            return "%s.d[0]" % self.xr(op)
        return "LD32(%s)" % self.addr(i, op)

    def xsrc128(self, i, op):
        if self.is_xmm(op):
            return self.xr(op)
        return "LDX(%s)" % self.addr(i, op)

    def sse(self, i, m, ops):
        if not ops:
            return None
        d = ops[0]
        s = ops[1] if len(ops) > 1 else None
        if m in ("movsd", "movss"):
            q = m == "movsd"
            if self.is_xmm(d) and self.is_xmm(s):
                return ["%s.%s = %s.%s;" % (self.xr(d), "q[0]" if q else "d[0]", self.xr(s), "q[0]" if q else "d[0]")]
            if self.is_xmm(d):
                if q:
                    return ["%s.q[0] = LD64(%s); %s.q[1] = 0;" % (self.xr(d), self.addr(i, s), self.xr(d))]
                return ["%s.q[0] = LD32(%s); %s.q[1] = 0;" % (self.xr(d), self.addr(i, s), self.xr(d))]
            return ["ST%d(%s, %s.%s);" % (64 if q else 32, self.addr(i, d), self.xr(s), "q[0]" if q else "d[0]")]
        if m in ("movaps", "movapd", "movups", "movupd", "movdqa", "movdqu"):
            if self.is_xmm(d):
                return ["%s = %s;" % (self.xr(d), self.xsrc128(i, s))]
            return ["STX(%s, %s);" % (self.addr(i, d), self.xr(s))]
        if m in ("movq", "movd"):
            w = 64 if m == "movq" else 32
            if self.is_xmm(d):
                if s.type == x86.X86_OP_REG and not self.is_xmm(s):
                    v = self.rd(i, s, w)
                elif self.is_xmm(s):
                    v = "%s.q[0]" % self.xr(s)
                else:
                    v = "LD%d(%s)" % (w, self.addr(i, s))
                return [
                    "{ uint64_t v = %s; %s.q[0] = v; %s.q[1] = 0; }"
                    % (v if w == 64 else "(uint32_t)(%s)" % v, self.xr(d), self.xr(d))
                ]
            v = "%s.q[0]" % self.xr(s)
            if d.type == x86.X86_OP_REG:
                return [self.wr(i, d, v, w)]
            return ["ST%d(%s, %s);" % (w, self.addr(i, d), v)]
        if m in ("movhpd", "movhps"):
            if self.is_xmm(d):
                return ["%s.q[1] = LD64(%s);" % (self.xr(d), self.addr(i, s))]
            return ["ST64(%s, %s.q[1]);" % (self.addr(i, d), self.xr(s))]
        if m in ("movlpd", "movlps"):
            if self.is_xmm(d):
                return ["%s.q[0] = LD64(%s);" % (self.xr(d), self.addr(i, s))]
            return ["ST64(%s, %s.q[0]);" % (self.addr(i, d), self.xr(s))]
        if m == "movhlps":
            return ["%s.q[0] = %s.q[1];" % (self.xr(d), self.xr(s))]
        if m == "movddup":
            return ["{ uint64_t v = %s; %s.q[0] = v; %s.q[1] = v; }" % (self.xsrc64(i, s), self.xr(d), self.xr(d))]
        X = self.xr(d) if self.is_xmm(d) else None
        if m in (
            "xorps",
            "xorpd",
            "pxor",
            "andps",
            "andpd",
            "pand",
            "orps",
            "orpd",
            "por",
            "andnps",
            "andnpd",
            "pandn",
        ):
            op = {"x": "^", "a": "&", "o": "|", "p": None}
            if m in ("pxor",):
                o = "^"
            elif m in ("pand",):
                o = "&"
            elif m in ("por",):
                o = "|"
            elif m.startswith("andn") or m == "pandn":
                return [
                    "{ XMM b = %s; %s.q[0] = ~%s.q[0] & b.q[0]; %s.q[1] = ~%s.q[1] & b.q[1]; }"
                    % (self.xsrc128(i, s), X, X, X, X)
                ]
            else:
                o = op[m[0]]
            if self.is_xmm(s) and s.reg == d.reg and o == "^":
                return ["%s.q[0] = 0; %s.q[1] = 0;" % (X, X)]
            return ["{ XMM b = %s; %s.q[0] %s= b.q[0]; %s.q[1] %s= b.q[1]; }" % (self.xsrc128(i, s), X, o, X, o)]
        sd = {"addsd": "+", "subsd": "-", "mulsd": "*", "divsd": "/"}
        if m in sd:
            return ["{ double b = BITS2D(%s); %s.f64[0] = %s.f64[0] %s b; }" % (self.xsrc64(i, s), X, X, sd[m])]
        ss = {"addss": "+", "subss": "-", "mulss": "*", "divss": "/"}
        if m in ss:
            return ["{ float b = BITS2F(%s); %s.f32[0] = %s.f32[0] %s b; }" % (self.xsrc32(i, s), X, X, ss[m])]
        pd = {"addpd": "+", "subpd": "-", "mulpd": "*", "divpd": "/"}
        if m in pd:
            return [
                "{ XMM b = %s; %s.f64[0] = %s.f64[0] %s b.f64[0]; %s.f64[1] = %s.f64[1] %s b.f64[1]; }"
                % (self.xsrc128(i, s), X, X, pd[m], X, X, pd[m])
            ]
        if m in ("addps", "subps", "mulps", "divps"):
            o = {"addps": "+", "subps": "-", "mulps": "*", "divps": "/"}[m]
            return [
                "{ XMM b = %s; for (int k = 0; k < 4; k++) %s.f32[k] = %s.f32[k] %s b.f32[k]; }"
                % (self.xsrc128(i, s), X, X, o)
            ]
        if m in ("maxsd", "minsd"):
            cmpop = ">" if m == "maxsd" else "<"
            return [
                "{ double b = BITS2D(%s), a = %s.f64[0]; %s.f64[0] = (a %s b) ? a : b; }"
                % (self.xsrc64(i, s), X, X, cmpop)
            ]
        if m in ("maxss", "minss"):
            cmpop = ">" if m == "maxss" else "<"
            return [
                "{ float b = BITS2F(%s), a = %s.f32[0]; %s.f32[0] = (a %s b) ? a : b; }"
                % (self.xsrc32(i, s), X, X, cmpop)
            ]
        if m in ("maxpd", "minpd"):
            cmpop = ">" if m == "maxpd" else "<"
            return [
                "{ XMM b = %s; for (int k = 0; k < 2; k++) %s.f64[k] = (%s.f64[k] %s b.f64[k]) ? %s.f64[k] : b.f64[k]; }"
                % (self.xsrc128(i, s), X, X, cmpop, X)
            ]
        if m == "sqrtsd":
            return ["%s.f64[0] = sqrt(BITS2D(%s));" % (X, self.xsrc64(i, s))]
        if m == "sqrtss":
            return ["%s.f32[0] = sqrtf(BITS2F(%s));" % (X, self.xsrc32(i, s))]
        if m == "haddps":
            return [
                "{ XMM a = %s, b = %s; %s.f32[0] = a.f32[0] + a.f32[1]; %s.f32[1] = a.f32[2] + a.f32[3]; %s.f32[2] = b.f32[0] + b.f32[1]; %s.f32[3] = b.f32[2] + b.f32[3]; }"
                % (X, self.xsrc128(i, s), X, X, X, X)
            ]
        if m in ("movsldup", "movshdup"):
            k = 0 if m == "movsldup" else 1
            return [
                "{ XMM b = %s; %s.d[0] = b.d[%d]; %s.d[1] = b.d[%d]; %s.d[2] = b.d[%d]; %s.d[3] = b.d[%d]; }"
                % (self.xsrc128(i, s), X, k, X, k, X, k + 2, X, k + 2)
            ]
        if m == "pmovzxwq":
            src = "%s.d[0]" % self.xr(s) if self.is_xmm(s) else "LD32(%s)" % self.addr(i, s)
            return ["{ uint32_t v = %s; %s.q[0] = (uint16_t)v; %s.q[1] = (uint16_t)(v >> 16); }" % (src, X, X)]
        if m == "extractps":
            return [self.wr(i, d, "%s.d[%d]" % (self.xr(s), ops[2].imm & 3), 32)]
        if m == "blendps":
            imm = ops[2].imm
            return [
                "{ XMM b = %s; %s }"
                % (
                    self.xsrc128(i, s),
                    " ".join("%s.d[%d] = b.d[%d];" % (X, k, k) for k in range(4) if imm >> k & 1) or ";",
                )
            ]
        if m == "pinsrd":
            return ["%s.d[%d] = (uint32_t)%s;" % (X, ops[2].imm & 3, self.rd(i, s, 32))]
        if m == "pinsrw":
            v = self.rd(i, s, 16) if s.type == x86.X86_OP_MEM else self.rd(i, s, 32)
            return ["%s.w[%d] = (uint16_t)%s;" % (X, ops[2].imm & 7, v)]
        if m == "pextrw":
            return [self.wr(i, d, "%s.w[%d]" % (self.xr(s), ops[2].imm & 7), 32)]
        pe = {
            "paddb": ("b", 16, "+"),
            "paddw": ("w", 8, "+"),
            "psubw": ("w", 8, "-"),
            "psubb": ("b", 16, "-"),
            "paddd": ("d", 4, "+"),
            "psubd": ("d", 4, "-"),
            "paddq": ("q", 2, "+"),
            "psubq": ("q", 2, "-"),
        }
        if m in pe:
            f, n, o = pe[m]
            return [
                "{ XMM b = %s; for (int k = 0; k < %d; k++) %s.%s[k] %s= b.%s[k]; }"
                % (self.xsrc128(i, s), n, X, f, o, f)
            ]
        if m == "haddpd":
            return [
                "{ XMM b = %s; double lo = %s.f64[0] + %s.f64[1]; %s.f64[1] = b.f64[0] + b.f64[1]; %s.f64[0] = lo; }"
                % (self.xsrc128(i, s), X, X, X, X)
            ]
        if m == "cvtss2sd":
            return ["%s.f64[0] = (double)BITS2F(%s);" % (X, self.xsrc32(i, s))]
        if m == "cvtsd2ss":
            return ["%s.f32[0] = (float)BITS2D(%s);" % (X, self.xsrc64(i, s))]
        if m in ("cvtsi2sd", "cvtsi2ss"):
            w = s.size * 8
            v = "(%s)%s" % (ST[w], self.rd(i, s, w))
            if m == "cvtsi2sd":
                return ["%s.f64[0] = (double)%s;" % (X, v)]
            return ["%s.f32[0] = (float)%s;" % (X, v)]
        if m in ("cvttsd2si", "cvttss2si"):
            w = d.size * 8
            v = "BITS2D(%s)" % self.xsrc64(i, s) if m == "cvttsd2si" else "BITS2F(%s)" % self.xsrc32(i, s)
            return [self.wr(i, d, "xl_cvtt%d(%s)" % (w, v))]
        if m == "cvtsd2si":
            w = d.size * 8
            return [self.wr(i, d, "xl_cvtt%d(nearbyint(BITS2D(%s)))" % (w, self.xsrc64(i, s)))]
        if m in ("cvttpd2dq", "cvtpd2dq"):
            f = "xl_cvtt32" if m == "cvttpd2dq" else "xl_cvtt32_n"
            return [
                "{ XMM b = %s; %s.d[0] = (uint32_t)%s(b.f64[0]); %s.d[1] = (uint32_t)%s(b.f64[1]); %s.q[1] = 0; }"
                % (self.xsrc128(i, s), X, f, X, f, X)
            ]
        if m in ("cvttps2dq", "cvtps2dq"):
            f = "xl_cvtt32" if m == "cvttps2dq" else "xl_cvtt32_n"
            return [
                "{ XMM b = %s; for (int k = 0; k < 4; k++) %s.d[k] = (uint32_t)%s((double)b.f32[k]); }"
                % (self.xsrc128(i, s), X, f)
            ]
        if m == "cvtdq2ps":
            return [
                "{ XMM b = %s; for (int k = 0; k < 4; k++) %s.f32[k] = (float)(int32_t)b.d[k]; }"
                % (self.xsrc128(i, s), X)
            ]
        if m == "cvtdq2pd":
            src = "%s.q[0]" % self.xr(s) if self.is_xmm(s) else "LD64(%s)" % self.addr(i, s)
            return [
                "{ uint64_t v = %s; %s.f64[0] = (double)(int32_t)(uint32_t)v; %s.f64[1] = (double)(int32_t)(uint32_t)(v >> 32); }"
                % (src, X, X)
            ]
        if m in ("pmovzxwd", "pmovsxwd", "pmovzxwq", "pmovsxwq") and m != "pmovzxwq":
            n = 4 if m.endswith("wd") else 2
            ty = "int" if "sx" in m else "uint"
            dst = "d" if m.endswith("wd") else "q"
            src = "%s.q[0]" % self.xr(s) if self.is_xmm(s) else "LD64(%s)" % self.addr(i, s)
            sty = "int16_t" if "sx" in m else "uint16_t"
            cast = "(uint32_t)(int32_t)" if (dst == "d" and "sx" in m) else ("(uint64_t)(int64_t)" if "sx" in m else "")
            return [
                "{ uint64_t v = %s; for (int k = 0; k < %d; k++) %s.%s[k] = %s(%s)(v >> (16 * k)); }"
                % (src, n, X, dst, cast, sty)
            ]
        if m == "pshuflw":
            imm = ops[2].imm
            return [
                "{ XMM b = %s; %s.w[0] = b.w[%d]; %s.w[1] = b.w[%d]; %s.w[2] = b.w[%d]; %s.w[3] = b.w[%d]; %s.q[1] = b.q[1]; }"
                % (self.xsrc128(i, s), X, imm & 3, X, (imm >> 2) & 3, X, (imm >> 4) & 3, X, (imm >> 6) & 3, X)
            ]
        if m == "pcmpeqw":
            return [
                "{ XMM b = %s; for (int k = 0; k < 8; k++) %s.w[k] = (%s.w[k] == b.w[k]) ? 0xffff : 0; }"
                % (self.xsrc128(i, s), X, X)
            ]
        if m == "movmskpd":
            return [
                self.wr(i, d, "(uint32_t)((%s.q[0] >> 63) | ((%s.q[1] >> 63) << 1))" % (self.xr(s), self.xr(s)), 32)
            ]
        if m == "pshufb":
            return [
                "{ XMM a = %s, b = %s; for (int k = 0; k < 16; k++) %s.b[k] = (b.b[k] & 0x80) ? 0 : a.b[b.b[k] & 15]; }"
                % (X, self.xsrc128(i, s), X)
            ]
        if m == "psrld" and ops[1].type == x86.X86_OP_IMM:
            n = ops[1].imm
            if n > 31:
                return ["%s.q[0] = 0; %s.q[1] = 0;" % (X, X)]
            return ["for (int k = 0; k < 4; k++) %s.d[k] >>= %d;" % (X, n)]
        if m == "pminuw":
            return [
                "{ XMM b = %s; for (int k = 0; k < 8; k++) if (b.w[k] < %s.w[k]) %s.w[k] = b.w[k]; }"
                % (self.xsrc128(i, s), X, X)
            ]
        if m == "pextrb":
            return [self.wr(i, d, "%s.b[%d]" % (self.xr(s), ops[2].imm & 15), d.size * 8)]
        if m == "packssdw":
            return [
                "{ XMM a = %s, b = %s; for (int k = 0; k < 8; k++) { int32_t v = (int32_t)(k < 4 ? a.d[k] : b.d[k - 4]); %s.w[k] = (uint16_t)(v > 32767 ? 32767 : v < -32768 ? -32768 : v); } }"
                % (X, self.xsrc128(i, s), X)
            ]
        if m == "cvtps2pd":
            return [
                "{ uint64_t v = %s; float a = BITS2F((uint32_t)v), b = BITS2F((uint32_t)(v >> 32)); %s.f64[0] = a; %s.f64[1] = b; }"
                % (self.xsrc64(i, s), X, X)
            ]
        if m == "cvtpd2ps":
            return [
                "{ XMM b = %s; %s.f32[0] = (float)b.f64[0]; %s.f32[1] = (float)b.f64[1]; %s.q[1] = 0; }"
                % (self.xsrc128(i, s), X, X, X)
            ]
        if m in ("ucomisd", "comisd"):
            return ["fr = xl_ucom(%s.f64[0], BITS2D(%s)); fop = FOP_DIRECT;" % (X, self.xsrc64(i, s))]
        if m in ("ucomiss", "comiss"):
            return ["fr = xl_ucom(%s.f32[0], BITS2F(%s)); fop = FOP_DIRECT;" % (X, self.xsrc32(i, s))]
        cm = re.match(r"cmp(eq|lt|le|unord|neq|nlt|nle|ord)(sd|pd|ss|ps)$", m)
        if cm:
            pred = {
                "eq": "a == b",
                "lt": "a < b",
                "le": "a <= b",
                "unord": "a != a || b != b",
                "neq": "!(a == b)",
                "nlt": "!(a < b)",
                "nle": "!(a <= b)",
                "ord": "a == a && b == b",
            }[cm.group(1)]
            k = cm.group(2)
            if k == "sd":
                return [
                    "{ double a = %s.f64[0], b = BITS2D(%s); %s.q[0] = (%s) ? ~0ULL : 0; }"
                    % (X, self.xsrc64(i, s), X, pred)
                ]
            if k == "pd":
                return [
                    "{ XMM bb = %s; for (int k = 0; k < 2; k++) { double a = %s.f64[k], b = bb.f64[k]; %s.q[k] = (%s) ? ~0ULL : 0; } }"
                    % (self.xsrc128(i, s), X, X, pred)
                ]
            if k == "ss":
                return [
                    "{ float a = %s.f32[0], b = BITS2F(%s); %s.d[0] = (%s) ? ~0U : 0; }"
                    % (X, self.xsrc32(i, s), X, pred)
                ]
            return [
                "{ XMM bb = %s; for (int k = 0; k < 4; k++) { float a = %s.f32[k], b = bb.f32[k]; %s.d[k] = (%s) ? ~0U : 0; } }"
                % (self.xsrc128(i, s), X, X, pred)
            ]
        if m == "unpcklpd" or m == "punpcklqdq":
            return ["{ XMM b = %s; %s.q[1] = b.q[0]; }" % (self.xsrc128(i, s), X)]
        if m == "unpckhpd" or m == "punpckhqdq":
            return ["{ XMM b = %s; %s.q[0] = %s.q[1]; %s.q[1] = b.q[1]; }" % (self.xsrc128(i, s), X, X, X)]
        if m in ("unpcklps", "punpckldq"):
            return [
                "{ XMM b = %s, a = %s; %s.d[0] = a.d[0]; %s.d[1] = b.d[0]; %s.d[2] = a.d[1]; %s.d[3] = b.d[1]; }"
                % (self.xsrc128(i, s), X, X, X, X, X)
            ]
        if m == "pshufd":
            imm = ops[2].imm
            return [
                "{ XMM b = %s; %s.d[0] = b.d[%d]; %s.d[1] = b.d[%d]; %s.d[2] = b.d[%d]; %s.d[3] = b.d[%d]; }"
                % (self.xsrc128(i, s), X, imm & 3, X, (imm >> 2) & 3, X, (imm >> 4) & 3, X, (imm >> 6) & 3)
            ]
        if m == "shufpd":
            imm = ops[2].imm
            return [
                "{ XMM a = %s, b = %s; %s.q[0] = a.q[%d]; %s.q[1] = b.q[%d]; }"
                % (X, self.xsrc128(i, s), X, imm & 1, X, (imm >> 1) & 1)
            ]
        if m == "shufps":
            imm = ops[2].imm
            return [
                "{ XMM a = %s, b = %s; %s.d[0] = a.d[%d]; %s.d[1] = a.d[%d]; %s.d[2] = b.d[%d]; %s.d[3] = b.d[%d]; }"
                % (X, self.xsrc128(i, s), X, imm & 3, X, (imm >> 2) & 3, X, (imm >> 4) & 3, X, (imm >> 6) & 3)
            ]
        if m == "pextrq":
            return [self.wr(i, d, "%s.q[%d]" % (self.xr(s), ops[2].imm & 1), 64)]
        if m == "pextrd":
            return [self.wr(i, d, "%s.d[%d]" % (self.xr(s), ops[2].imm & 3), 32)]
        if m == "insertps":
            imm = ops[2].imm
            src = "%s.d[%d]" % (self.xr(s), (imm >> 6) & 3) if self.is_xmm(s) else "LD32(%s)" % self.addr(i, s)
            zm = imm & 15
            return [
                "{ uint32_t v = %s; %s.d[%d] = v; %s }"
                % (src, X, (imm >> 4) & 3, " ".join("%s.d[%d] = 0;" % (X, k) for k in range(4) if zm >> k & 1))
            ]
        if m == "pblendw":
            imm = ops[2].imm
            return [
                "{ XMM b = %s; %s }"
                % (self.xsrc128(i, s), " ".join("%s.w[%d] = b.w[%d];" % (X, k, k) for k in range(8) if imm >> k & 1))
            ]
        if m in ("blendvpd", "blendvps"):
            if m == "blendvpd":
                return [
                    "{ XMM b = %s; for (int k = 0; k < 2; k++) if (c->x[0].q[k] >> 63) %s.q[k] = b.q[k]; }"
                    % (self.xsrc128(i, s), X)
                ]
            return [
                "{ XMM b = %s; for (int k = 0; k < 4; k++) if (c->x[0].d[k] >> 31) %s.d[k] = b.d[k]; }"
                % (self.xsrc128(i, s), X)
            ]
        if m == "pcmpgtd":
            return [
                "{ XMM b = %s; for (int k = 0; k < 4; k++) %s.d[k] = ((int32_t)%s.d[k] > (int32_t)b.d[k]) ? ~0U : 0; }"
                % (self.xsrc128(i, s), X, X)
            ]
        if m == "pcmpeqd":
            return [
                "{ XMM b = %s; for (int k = 0; k < 4; k++) %s.d[k] = (%s.d[k] == b.d[k]) ? ~0U : 0; }"
                % (self.xsrc128(i, s), X, X)
            ]
        if m in ("psrlq", "psllq") and ops[1].type == x86.X86_OP_IMM:
            n = ops[1].imm
            o = ">>" if m == "psrlq" else "<<"
            if n > 63:
                return ["%s.q[0] = 0; %s.q[1] = 0;" % (X, X)]
            return ["%s.q[0] %s= %d; %s.q[1] %s= %d;" % (X, o, n, X, o, n)]
        if m in ("psrldq", "pslldq") and ops[1].type == x86.X86_OP_IMM:
            n = min(ops[1].imm, 16)
            if m == "psrldq":
                return [
                    "{ XMM a = %s; for (int k = 0; k < 16; k++) %s.b[k] = (k + %d < 16) ? a.b[k + %d] : 0; }"
                    % (X, X, n, n)
                ]
            return [
                "{ XMM a = %s; for (int k = 0; k < 16; k++) %s.b[k] = (k >= %d) ? a.b[k - %d] : 0; }" % (X, X, n, n)
            ]
        if m in ("roundsd", "roundss", "roundpd", "roundps"):
            mode = ops[2].imm & 7
            fn = {0: "nearbyint", 1: "floor", 2: "ceil", 3: "trunc"}.get(mode & 3) if not mode & 4 else "nearbyint"
            if m == "roundsd":
                return ["%s.f64[0] = %s(BITS2D(%s));" % (X, fn, self.xsrc64(i, s))]
            if m == "roundss":
                return ["%s.f32[0] = %sf(BITS2F(%s));" % (X, fn, self.xsrc32(i, s))]
            if m == "roundpd":
                return [
                    "{ XMM b = %s; %s.f64[0] = %s(b.f64[0]); %s.f64[1] = %s(b.f64[1]); }"
                    % (self.xsrc128(i, s), X, fn, X, fn)
                ]
            return [
                "{ XMM b = %s; for (int k = 0; k < 4; k++) %s.f32[k] = %sf(b.f32[k]); }" % (self.xsrc128(i, s), X, fn)
            ]
        return None

    # ---- whole function ---------------------------------------------------
    def emit(self):
        f = self.f
        out = self.out
        out.append("void %s(XLCPU *c)\n{\n\tREGS;\n\tgoto L_%x;" % (self.name(f.start), f.start))
        for a in sorted(f.insns):
            i = f.insns[a]
            if a in f.leaders or a == f.start:
                out.append("L_%x:" % a)
            if i is None:
                out.append("\tSO; %s(c); return;" % self.name(a))
                continue
            if isinstance(i, str):
                out.append("\txl_trap(c, 0x%x);" % a)
                continue
            m = i.mnemonic
            body = None
            if m == "call":
                body = [self.call_target(i, i.operands[0], False)]
            elif m == "jmp":
                op = i.operands[0]
                if op.type == x86.X86_OP_IMM and f.owns(op.imm):
                    body = ["goto L_%x;" % op.imm]
                elif a in f.tables:
                    cases = " ".join("case 0x%x: goto L_%x;" % (t, t) for t in f.tables[a])
                    body = [
                        "switch (%s - S) { %s default: xl_badjump(c, %s); }"
                        % (self.rd(i, op, 64), cases, self.rd(i, op, 64))
                    ]
                else:
                    body = [self.call_target(i, op, True)]
            elif m.startswith("j"):
                cond = CONDS[m[1:]]
                t = i.operands[0].imm
                if f.owns(t):
                    body = ["if (%s) goto L_%x;" % (cond, t)]
                else:
                    body = ["if (%s) { %s }" % (cond, self.call_target(i, i.operands[0], True))]
            elif m == "ret":
                n = i.operands[0].imm if i.operands else 0
                body = ["r4 += %d; SO; return;" % (8 + n)]
            else:
                try:
                    body = self.insn(i)
                except Unsupported as ex:
                    body = ['xl_unsupported(c, 0x%x, "%s");' % (a, str(ex).replace('"', "'"))]
                    UNSUP.append((a, str(ex)))
            out.append("\t/* %x: %s %s */ %s" % (a, m, i.op_str, " ".join(body)))
            nxt = a + i.size
            last = m in ("jmp", "ret", "ud2", "hlt") or (m == "call" and False)
            if not last and nxt not in f.insns:
                # fell off the decoded code: should not happen after decode()
                out.append("\txl_trap(c, 0x%x);" % nxt)
        out.append("}\n")
        return "\n".join(self.ehs + out)


XEXPORTS = set()
LSDA = {}
FUNCS = {}
UNSUP = []


def main():
    path, ident, outdir = sys.argv[1:4]
    others = sys.argv[4:]  # other translated images, for their exports
    for o in others:
        ob = lief.MachO.parse(o).at(0)
        for e in ob.exported_symbols:
            XEXPORTS.add(e.name)
    names = {}
    idx = os.path.join("analysis", "decomp", os.path.basename(path).replace("-x86_64", "") + "-x86_64", "index.tsv")
    if os.path.exists(idx):
        for line in open(idx):
            p = line.rstrip("\n").split("\t")
            if len(p) > 1:
                names[int(p[0], 16)] = p[2] if len(p) > 2 else p[1]
    img = Image(path, ident, names)
    LSDA.update(eh.lsda_map(img))
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    # discover functions: starts plus everything called or tail-jumped to
    funcs = {}
    todo = sorted(img.starts)
    failed = {}
    while todo:
        s = todo.pop()
        if s in funcs or s in failed:
            continue
        try:
            fn = Func(img, s, cs)
        except Unsupported as ex:
            failed[s] = str(ex)
            continue
        funcs[s] = fn
        for t in fn.ext_targets:
            if img.in_text(t) and t not in funcs and t not in img.stubs:
                if t not in img.starts:
                    img.starts.add(t)
                    # functions decoded so far may own this address: they keep
                    # their copy of the code, and the new function gets its own
                todo.append(t)
    order = sorted(funcs)
    for k, a in enumerate(order):
        FUNCS[a] = k
    os.makedirs(outdir, exist_ok=True)
    imports = {}
    hdr = [
        '#include "xlcode.h"',
        "extern uint64_t xl_slide_%s;" % ident,
        "#define S xl_slide_%s" % ident,
        "extern XLFunc xl_funcs_%s[];" % ident,
        "#define XF xl_funcs_%s" % ident,
        "extern XLImport xl_imports_%s[];" % ident,
        "#define XI xl_imports_%s" % ident,
    ]
    hdr += ["void F_%s_%x(XLCPU *c);" % (ident, a) for a in order]
    for s, why in failed.items():
        hdr.append("/* not translated: %x %s */" % (s, why))
    open(os.path.join(outdir, "code.h"), "w").write("\n".join(hdr) + "\n")
    chunk, n, fileno = [], 0, 0

    def flush():
        nonlocal chunk, n, fileno
        if chunk:
            open(os.path.join(outdir, "code%03d.c" % fileno), "w").write('#include "code.h"\n\n' + "\n".join(chunk))
            fileno += 1
        chunk, n = [], 0

    for a in order:
        em = Emitter(img, funcs[a], FUNCS[a], imports)
        chunk.append(em.emit())
        n += len(funcs[a].insns)
        if n > 6000:
            flush()
    flush()
    # tables
    t = ['#include "code.h"', "", "uint64_t xl_slide_%s;" % ident, "XLFunc xl_funcs_%s[] = {" % ident]
    for a in order:
        nm = img.names.get(a, "")
        kind = "XL_FN_BLOCK" if "_block_invoke" in nm else "XL_FN_PLAIN"
        t.append('\t{F_%s_%x, 0x%x, "%s", %s},' % (ident, a, a, nm.replace('"', ""), kind))
    t.append("};")
    t.append("XLImport xl_imports_%s[] = {" % ident)
    for sym, k in sorted(imports.items(), key=lambda x: x[1]):
        t.append('\t{"%s"},' % sym)
    t.append("\t{0}\n};")
    # image description
    open(os.path.join(outdir, "image.bin"), "wb").write(bytes(img.mem))
    secs = img.sections

    def sec(seg, name):
        for (sg, nm), (a, sz) in secs.items():
            if nm == name and (seg is None or sg == seg):
                return "0x%x, 0x%x" % (a, sz)
        return "0, 0"

    entry = 0
    if img.bin.has_main_command:
        entry = img.bin.main_command.entrypoint + img.segs[0].virtual_address
    t.append("static const uint64_t rebases[] = {%s};" % ", ".join("0x%x" % r for r in img.rebases))
    t.append("static const XLBind binds[] = {")
    for slot, (sym, add) in sorted(img.binds.items()):
        t.append('\t{0x%x, "%s", %d},' % (slot, sym, add))
    t.append("};")
    t.append("static const XLExport exports[] = {")
    for nm, a in sorted(img.exports.items()):
        t.append('\t{"%s", 0x%x},' % (nm, a))
    t.append("};")
    t.append("extern const unsigned char xl_blob_%s[];" % ident)
    t.append(
        'XLImage xl_image_%s = {"%s", 0x%x, 0x%x, xl_blob_%s, rebases, %d, binds, %d, exports, %d, xl_funcs_%s, %d, xl_imports_%s, %d, &xl_slide_%s, 0x%x,'
        % (
            ident,
            ident,
            img.lo,
            img.hi - img.lo,
            ident,
            len(img.rebases),
            len(img.binds),
            len(img.exports),
            ident,
            len(order),
            ident,
            len(imports),
            ident,
            entry,
        )
    )
    t.append(
        "\t{%s}, {%s}, {%s}, {%s}, {%s}, {%s}, {%s}, {%s}, {%s}, {%s}, {%s}, {%s}, {%s}};"
        % (
            sec(None, "__text"),
            sec(None, "__objc_classlist"),
            sec(None, "__objc_catlist"),
            sec(None, "__objc_protolist"),
            sec(None, "__objc_selrefs"),
            sec(None, "__objc_protorefs"),
            sec(None, "__objc_nlclslist"),
            sec(None, "__objc_nlcatlist"),
            sec(None, "__mod_init_func"),
            sec(None, "__objc_const"),
            sec(None, "__stubs"),
            sec(None, "__gcc_except_tab"),
            sec(None, "__objc_classrefs"),
        )
    )
    t.append("__attribute__((constructor)) static void load_%s(void) { xl_load_image(&xl_image_%s); }" % (ident, ident))
    open(os.path.join(outdir, "image.c"), "w").write("\n".join(t) + "\n")
    open(os.path.join(outdir, "blob.S"), "w").write(
        '\t.section __DATA,__xlimage\n\t.globl _xl_blob_%s\n\t.p2align 14\n_xl_blob_%s:\n\t.incbin "%s"\n'
        % (ident, ident, os.path.abspath(os.path.join(outdir, "image.bin")))
    )
    print(
        "%s: %d functions (%d failed), %d imports, %d unsupported instructions, %d code files"
        % (ident, len(order), len(failed), len(imports), len(UNSUP), fileno)
    )
    from collections import Counter

    print(Counter(w for _, w in UNSUP).most_common(25))
    for s, why in list(failed.items())[:10]:
        print("failed %x: %s" % (s, why))


if __name__ == "__main__":
    main()
