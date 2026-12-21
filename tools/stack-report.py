#!/usr/bin/env python3
"""Worst-case stack of each meshkeep-ffi entry point, from the static library.

    tools/stack-report.py --arch thumb|xtensa [--objdump P] [--budget N]
                          [--check NAME:N]... [--depot-only] LIB

Reads `objdump -dr` of the firmware-profile static library, takes each
function's frame from its prologue (thumb: push, vpush and sub sp; xtensa:
the `entry` immediate) and its direct callees from the call relocations
(xtensa: the functions its literal pool names), then walks the
call graph from every exported `mk_*` function. `--depot-only` drops the
member, outbox and sync functions and the Node's member op wrappers, as
on a depot image.

What it cannot see, and says so: calls through a pointer (C callbacks,
trait objects; thumb counts them per path) and functions outside the
library (memcpy, the platform). Recursion is cut at the first repeat. On
xtensa every function a literal pool names counts as called, which can
add paths that never run. So the figure is an estimate of the deepest
path, not a proof: keep a margin over it.

With --budget, exits 1 when an entry point's worst path exceeds N bytes;
with --check NAME:N, when the worst path from that one function does.
Plain ASCII output, for CI logs.
"""

import argparse
import re
import subprocess
import sys

FUNC = re.compile(r"^[0-9a-f]+ <(.+)>:$")


def demangle(names):
    try:
        out = subprocess.run(["c++filt"], input="\n".join(names), capture_output=True,
                             text=True, check=True).stdout.splitlines()
    except (OSError, subprocess.CalledProcessError):
        return {n: n for n in names}
    return dict(zip(names, out))


def short(name):
    # Drop hashes and generic arguments: a::b::C<X>::f reads a::b::C::f.
    name = re.sub(r"::h[0-9a-f]{16}$", "", name)
    name = re.sub(r"\[[0-9a-f]{16}\]", "", name)
    while True:
        n = re.sub(r"(?<=\w)(::)?<[^<>]*>", "", name)
        if n == name:
            return name
        name = n


def bare(name):
    """short(name) without angle brackets: <a::B>::f reads a::B::f."""
    return re.sub(r"::$", "", short(name).replace("<", "").replace(">", ""))


def depot_only(symbol):
    """Keep depot paths with either toolchain's spelling of Node methods.

    >>> depot_only("<meshkeep_ffi::node::Node>::member_configure")
    False
    >>> depot_only("meshkeep_ffi::node::Node::member_command")
    False
    >>> depot_only("<meshkeep_ffi::node::Node>::configure_depot")
    True
    """
    name = bare(symbol)
    return not any(
        m in name
        for m in (
            "meshkeep_core::member",
            "meshkeep_core::outbox",
            "meshkeep_core::sync",
            "Node::member_configure",
            "Node::member_command",
            "Node::member_clock_changed",
        )
    )


def regs(text):
    n = 0
    for part in text.split(","):
        part = part.strip()
        m = re.match(r"([rd])(\d+)-[rd](\d+)$", part)
        n += int(m.group(3)) - int(m.group(2)) + 1 if m else 1
    return n


def thumb(lines):
    """frames, callees, indirect-call counts, from llvm-objdump -dr."""
    frames, calls, indirect = {}, {}, {}
    fn, pro, movw = None, 0, {}
    for line in lines:
        m = FUNC.match(line)
        if m:
            fn = m.group(1)
            frames[fn], calls[fn], indirect[fn], pro, movw = 0, set(), 0, 0, {}
            continue
        if fn is None:
            continue
        r = re.search(r"R_ARM_THM_(?:CALL|JUMP24)\s+(\S+)", line)
        if r:
            calls[fn].add(r.group(1))
            continue
        ins = line.split("\t")
        if len(ins) < 3:
            continue
        op, args = ins[1].strip(), ins[2].strip() if len(ins) > 2 else ""
        if op in ("blx", "bx") and not args.startswith("lr"):
            indirect[fn] += 1
        if pro is None:
            continue
        pro += 1
        if pro > 16:
            pro = None
            continue
        if op in ("push", "push.w", "stmdb", "stmdb.w") and "{" in args:
            frames[fn] += 4 * regs(args[args.index("{") + 1:args.index("}")])
        elif op == "vpush" or op == "vpush.64":
            frames[fn] += 8 * regs(args[args.index("{") + 1:args.index("}")])
        elif op in ("movw", "mov.w", "movs", "mov") and "#" in args:
            reg, imm = args.split(",", 1)
            movw[reg.strip()] = int(imm.strip().lstrip("#"), 0)
        elif op in ("sub", "sub.w", "subw", "subs") and args.startswith("sp"):
            a = [x.strip() for x in args.split(",")]
            last = a[-1]
            if last.startswith("#"):
                frames[fn] += int(last[1:], 0)
            elif last in movw:
                frames[fn] += movw[last]
        elif op.startswith("b") or op in ("pop", "pop.w"):
            pro = None
    return frames, calls, indirect


def xtensa(lines):
    """frames, callees, indirect-call counts, from GNU objdump -dr.

    Calls go through a register loaded from the function's literal pool, so
    every function the pool names counts as a callee: an upper bound, since
    a function pointer that is only stored is counted as called.
    """
    frames, calls, indirect = {}, {}, {}
    pool = {}  # literal section -> symbols it names
    sect, fn = None, None
    for line in lines:
        m = FUNC.match(line)
        if m:
            name = m.group(1)
            if name.startswith(".literal."):
                sect, fn = name[len(".literal."):], None
                pool.setdefault(sect, set())
            else:
                sect, fn = None, name
                frames[fn], indirect[fn] = 0, 0
                calls.setdefault(fn, set())
            continue
        r = re.search(r"R_XTENSA_(?:32|SLOT0_OP)\s+(\S+?)(?:\+0x[0-9a-f]+)?$", line)
        if r:
            t = r.group(1)
            if t.startswith(".literal."):
                continue
            t = t[len(".text."):] if t.startswith(".text.") else t
            if sect is not None:
                pool[sect].add(t)
            elif fn is not None:
                calls[fn].add(t)
            continue
        if fn is None:
            continue
        ins = line.split("\t")
        if len(ins) > 2 and ins[1].strip() == "entry" and frames[fn] == 0:
            frames[fn] = int(ins[2].split(",")[1].strip(), 0)
    for fn in frames:
        calls[fn] |= pool.get(fn, set())
        calls[fn].discard(fn)
    return frames, calls, indirect


def worst(fn, frames, calls, memo, stack):
    """(bytes, path) of the deepest direct-call path from fn."""
    if fn in memo:
        return memo[fn]
    if fn in stack or fn not in frames:
        return 0, []
    stack.add(fn)
    best = (0, [])
    for c in sorted(calls.get(fn, ())):
        w = worst(c, frames, calls, memo, stack)
        if w[0] > best[0]:
            best = w
    stack.discard(fn)
    memo[fn] = (frames[fn] + best[0], [fn] + best[1])
    return memo[fn]


def show(title, total, path, frames, names):
    print("%s, %d bytes:" % (title, total))
    for f in path:
        print("  %6d  %s" % (frames[f], short(names.get(f, f))))


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--arch", choices=["thumb", "xtensa"], required=True)
    ap.add_argument("--objdump", help="objdump to use (default: llvm-objdump for thumb, "
                    "xtensa-esp32s3-elf-objdump for xtensa)")
    ap.add_argument("--budget", type=int, help="fail when an entry point exceeds this many bytes")
    ap.add_argument("--check", action="append", default=[], metavar="NAME:BYTES",
                    help="fail when the deepest path from the function whose name ends "
                    "with NAME (generics dropped, e.g. Node::configure_depot) exceeds BYTES")
    ap.add_argument("--depot-only", action="store_true",
                    help="drop core member, outbox and sync functions and the Node's "
                    "member op wrappers before walking the graph")
    ap.add_argument("--top", type=int, default=10, help="largest frames to list")
    ap.add_argument("lib")
    a = ap.parse_args()
    tool = a.objdump or ("llvm-objdump" if a.arch == "thumb" else "xtensa-esp32s3-elf-objdump")
    try:
        text = subprocess.run([tool, "-dr", "--no-show-raw-insn", a.lib], capture_output=True,
                              text=True, check=True).stdout
    except (OSError, subprocess.CalledProcessError) as e:
        sys.exit("stack-report: %s failed: %s" % (tool, e))
    frames, calls, indirect = (thumb if a.arch == "thumb" else xtensa)(text.splitlines())
    entries = sorted(f for f in frames if f.startswith("mk_"))
    if not entries:
        sys.exit("stack-report: no mk_* functions in %s" % a.lib)
    names = demangle(sorted(frames))
    if a.depot_only:
        frames = {f: v for f, v in frames.items() if depot_only(names.get(f, f))}
        calls = {f: {c for c in cs if c in frames} for f, cs in calls.items()}
        entries = sorted(f for f in frames if f.startswith("mk_"))
    memo = {}
    rows = [(worst(e, frames, calls, memo, set()), e) for e in entries]

    print("Largest frames (%s):" % a.arch)
    for f in sorted(frames, key=frames.get, reverse=True)[:a.top]:
        print("  %6d  %s" % (frames[f], short(names.get(f, f))))
    print("Entry points, deepest direct-call path:")
    over = []
    for (total, path), e in sorted(rows, key=lambda r: -r[0][0]):
        ind = sum(indirect.get(f, 0) for f in path)
        print("  %6d  %s%s" % (total, e, "  (+%d indirect calls on path)" % ind if ind else ""))
        if a.budget is not None and total > a.budget:
            over.append("%s %d > %d" % (e, total, a.budget))
    (total, path), e = max(rows, key=lambda r: r[0][0])
    show("Worst path, " + e, total, path, frames, names)
    for c in a.check:
        name, _, limit = c.rpartition(":")
        found = [f for f in frames if bare(names.get(f, f)).endswith(bare(name))]
        if len(found) != 1:
            sys.exit("stack-report: --check %s matches %d functions" % (name, len(found)))
        total, path = worst(found[0], frames, calls, memo, set())
        show("Path from " + name, total, path, frames, names)
        if total > int(limit):
            over.append("%s %d > %s" % (name, total, limit))
    if over:
        print("Over budget: " + "; ".join(over))
        return 1
    if a.budget is not None or a.check:
        print("Within budget.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
