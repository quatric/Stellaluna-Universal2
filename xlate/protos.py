"""Writes build/x/sigs.m: for every imported function (xlate/imports.txt) its
return and parameter type encodings (@encode of the SDK prototype, found in
clang's AST dump build/x/fdecls.txt), so calls to it can be bridged.
Names without a prototype are data symbols or functions gone from the SDK;
the latter take a prototype from xlate/extra_protos.txt ('name|ret (args)')."""

import re, sys


def split_sig(sig):
    sig = re.sub(r"__attribute__\(\((?:[^()]|\([^()]*\))*\)\)", "", sig).strip()
    # 'ret (a, b, ...)' -> ret, [args], variadic
    depth = 0
    for i in range(len(sig) - 1, -1, -1):
        ch = sig[i]
        if ch == ")":
            depth += 1
        elif ch == "(":
            depth -= 1
            if depth == 0:
                ret, inner = sig[:i].strip(), sig[i + 1 : -1]
                break
    args, cur, d = [], "", 0
    for ch in inner:
        if ch in "(<[":
            d += 1
        if ch in ")>]":
            d -= 1
        if ch == "," and d == 0:
            args.append(cur.strip())
            cur = ""
        else:
            cur += ch
    if cur.strip():
        args.append(cur.strip())
    if args == ["void"]:
        args = []
    var = bool(args) and args[-1] == "..."
    if var:
        args = args[:-1]
    return ret, args, var


decls = {}
for line in open("build/x/fdecls.txt"):
    m = re.search(
        r" (?:used |referenced )?(\w+) '([^']*)'(?:\:'[^']*')?", line.split(">", 1)[1] if ">" in line else line
    )
    if m and m.group(1) not in decls:
        decls[m.group(1)] = m.group(2)
for line in open("xlate/extra_protos.txt"):
    if "|" in line:
        n, s = line.strip().split("|", 1)
        decls[n] = s

out = ['#import "sdk.h"', '#import "../../xlate/rt/xl.h"', "", "const XLSig xl_sigs[] = {"]
missing = []
for name in open("xlate/imports.txt").read().split():
    c = name[1:]
    base = c.split("$")[0]  # opendir$INODE64: the prototype of opendir
    if base in decls and c not in decls:
        decls[c] = decls[base]
    if name.startswith("_OBJC_") or c not in decls:
        missing.append(c)
        continue
    ret, args, var = split_sig(decls[c])
    enc = lambda t: "@encode(%s)" % t
    out.append(
        '\t{"%s", %d, %d, %s, {%s}},'
        % (c, len(args), var, enc(ret) if ret != "void" else '"v"', ", ".join(enc(a) for a in args))
    )
out.append("\t{0}\n};")
open("build/x/sigs.m", "w").write("\n".join(out) + "\n")
open("build/x/datasyms.txt", "w").write("\n".join(missing) + "\n")
print(len(out) - 5, "functions;", len(missing), "data or missing:")
print(" ".join(m for m in missing if not m.startswith(("OBJC_", "_Z"))))
