"""Exception tables of an x86_64 image: function -> LSDA (from __unwind_info),
and each LSDA's call sites with their landing pads and catch clauses."""

import struct


def uleb(b, p):
    r = s = 0
    while True:
        x = b[p]
        p += 1
        r |= (x & 0x7F) << s
        s += 7
        if not x & 0x80:
            return r, p


def sleb(b, p):
    r = s = 0
    while True:
        x = b[p]
        p += 1
        r |= (x & 0x7F) << s
        s += 7
        if not x & 0x80:
            if x & 0x40:
                r -= 1 << s
            return r, p


def lsda_map(img):
    """function address -> LSDA address"""
    if ("__TEXT", "__unwind_info") not in img.sections:
        return {}
    base, size = img.sections[("__TEXT", "__unwind_info")]
    b = img.read(base, size)
    ver, cso, csc, po, pc, io, ic = struct.unpack_from("<7I", b, 0)
    out = {}
    tb = img.segs[0].virtual_address  # function offsets are from the __TEXT segment
    for k in range(ic):
        fo, slo, lo = struct.unpack_from("<3I", b, io + 12 * k)
        if k + 1 < ic:
            _, _, lo_next = struct.unpack_from("<3I", b, io + 12 * (k + 1))
        else:
            lo_next = lo
        for e in range(lo, lo_next, 8):
            f, l = struct.unpack_from("<2I", b, e)
            out[tb + f] = tb + l
    return out


def read_ptr_enc(img, enc, addr):
    """reads a value with DW_EH_PE encoding at addr; returns (value, size)"""
    fmt = enc & 0x0F
    if fmt == 0x0B:  # sdata4
        v = struct.unpack("<i", img.read(addr, 4))[0]
        n = 4
    elif fmt == 0x03:  # udata4
        v = struct.unpack("<I", img.read(addr, 4))[0]
        n = 4
    elif fmt in (0x00, 0x04, 0x0C):
        v = struct.unpack("<Q", img.read(addr, 8))[0]
        n = 8
    else:
        raise ValueError("encoding %x" % enc)
    if enc & 0x70 == 0x10:  # pcrel
        v += addr
    return v & 0xFFFFFFFFFFFFFFFF, n


def parse_lsda(img, func, lsda):
    """-> list of (start, end, landing pad, [(filter, typeinfo slot or 0)], cleanup)"""
    b = img.read(lsda, 4096)
    p = 0
    lpenc = b[p]
    p += 1
    lpstart = func
    if lpenc != 0xFF:
        lpstart, n = read_ptr_enc(img, lpenc, lsda + p)
        p += n
    ttenc = b[p]
    p += 1
    ttbase = None
    if ttenc != 0xFF:
        off, p = uleb(b, p)
        ttbase = lsda + p + off
    csenc = b[p]
    p += 1
    cslen, p = uleb(b, p)
    cs_end = p + cslen
    actions_base = cs_end
    sites = []
    while p < cs_end:
        if csenc == 0x01:
            start, p = uleb(b, p)
            length, p = uleb(b, p)
            lp, p = uleb(b, p)
        else:
            start = struct.unpack_from("<I", b, p)[0]
            length = struct.unpack_from("<I", b, p + 4)[0]
            lp = struct.unpack_from("<I", b, p + 8)[0]
            p += 12
        act, p = uleb(b, p)
        if not lp:
            continue
        clauses = []
        cleanup = act == 0
        a = act
        while a:
            q = actions_base + a - 1
            filt, q2 = sleb(b, q)
            nxt, _ = sleb(b, q2)
            if filt == 0:
                cleanup = True
            elif filt > 0:
                slot = 0
                if ttbase is not None:
                    size = 4 if (ttenc & 0x0F) in (0x03, 0x0B) else 8
                    ta = ttbase - filt * size
                    v, _ = read_ptr_enc(img, ttenc, ta)
                    # indirect: v is the address of a slot holding the typeinfo pointer
                    slot = v if ttenc & 0x80 else ta
                    if not (ttenc & 0x80):
                        slot = ta  # typeinfo stored in the table itself
                clauses.append((filt, slot, bool(ttenc & 0x80)))
            if nxt == 0:
                break
            a = (q2 - actions_base + 1) + nxt
        sites.append((lpstart + start, lpstart + start + length, lpstart + lp, clauses, cleanup))
    return sites
