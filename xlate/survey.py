"""Counts the instruction mnemonics of every function (LC_FUNCTION_STARTS) of x86_64 images."""

import collections, sys
import capstone, lief

cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
total = collections.Counter()
for path in sys.argv[1:]:
    b = lief.MachO.parse(path).at(0)
    t = b.get_section("__text")
    data = bytes(t.content)
    base = t.virtual_address
    starts = sorted(s for s in b.function_starts.functions) if b.has_function_starts else []
    starts = [s + b.imagebase if s < base else s for s in starts]
    starts = [s for s in starts if base <= s < base + len(data)] + [base + len(data)]
    n = bad = 0
    for a, e in zip(starts, starts[1:]):
        end = a
        for i in cs.disasm_lite(data[a - base : e - base], a):
            total[i[2]] += 1
            n += 1
            end = i[0] + i[1]
        if end < e:
            bad += 1
    print(path, len(starts) - 1, "functions", n, "instructions", bad, "stopped early")
print(len(total), "mnemonics")
print("  ".join(f"{m}:{c}" for m, c in total.most_common()))
