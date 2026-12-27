#!/usr/bin/env python3
"""Runs the links of auld's edge tests with ld.lld and LINKER and compares the exit status, messages and output files.

usage: check-edge.py [--linker build/yauld] [--tests DIR] [--reference LD.LLD] [-j N] [--update] [TEST...]

tests/edge/known.txt lists the links that differ, and how many of each test LINKER refuses with "is not supported yet".
Any other result is a failure, also a better one: --update rewrites the list. The format of the tests is described in
tools/check/edge.py of auld."""
import argparse, collections, concurrent.futures, os, re, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.realpath(__file__))
KNOWN = f"{HERE}/../tests/edge/known.txt"
# Tests of options that only auld has or that are out of scope
SKIPPED = ("exec-after-link", "branch-to-branch")
PARTS = ("exit status", "messages", "output")


def run(command, cwd):
    return subprocess.run(command, shell=True, cwd=cwd, capture_output=True, timeout=60, executable="/bin/bash")


def link(linker, args, cwd, threads):
    """Returns the exit status, the messages and the output file."""
    out = f"{cwd}/out"
    try:
        r = run(f"exec -a ld.lld {linker} {args.replace('%o', 'out')} --threads={threads}", cwd)
    except subprocess.TimeoutExpired:
        return "timeout", b"", None
    contents = None
    if os.path.exists(out):
        contents = open(out, "rb").read()
        os.unlink(out)
    return r.returncode, r.stdout + r.stderr, contents


def prepare(a, name, text, cwd):
    """Creates the input files."""
    header, *parts = re.split(r"^#--- (\S+)\n", text, flags=re.M)
    triple = re.search(r"^# TRIPLE: (\S+)$", header, flags=re.M)
    triple = triple[1] if triple else "aarch64"
    commands = []
    for file, contents in zip(parts[::2], parts[1::2]):
        open(f"{cwd}/{file}", "w").write(contents)
        if file.endswith(".s"):
            commands.append(f"$TOOLS/llvm-mc -filetype=obj -triple={triple} {file} -o {file[:-2]}.o")
    commands += re.findall(r"^# PRE: (.*)$", header, flags=re.M)
    for command in commands:
        for variable, value in (("$LD", a.reference), ("$TOOLS", a.tools), ("$LLVM_SRC", a.llvm)):
            command = command.replace(variable, value)
        r = run(command, cwd)
        if r.returncode:
            sys.exit(f"{name}: {command}: {r.stderr.decode()}")
    return header


def check(a, name, root):
    """Returns (arguments, what differs) for each link."""
    cwd = f"{root}/{name}"
    os.mkdir(cwd)
    header = prepare(a, name, open(f"{a.tests}/{name}.test").read(), cwd)
    fixed = re.search(r"^# ORACLE-THREADS: (\S+)$", header, flags=re.M)
    fixed = fixed[1] if fixed else "1"
    results = []
    for args in re.findall(r"^# (?:LINK|XFAIL-LINK|EXEC): (.*)$", header, flags=re.M):
        want = None
        result = ""
        outputs = set()
        for threads in "1", "8":
            if not want or fixed == "same":
                want = link(a.reference, args, cwd, threads if fixed == "same" else fixed)
            got = link(a.linker, args, cwd, threads)
            outputs.add(got[2])
            result = result or ", ".join(part for part, x, y in zip(PARTS, want, got) if x != y)
            if got[0] == 1 and b"not supported yet" in got[1]:
                result = "refused"
                break
        if len(outputs) > 1 and fixed != "same":
            result += ", depends on --threads"
        results.append((args, result))
    return results


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--linker", default="build/yauld")
    p.add_argument("--tests", default="/data/code/auld/tools/check/edge")
    p.add_argument("--reference", default=os.environ.get("YAULD_ORACLE", "/tmp/out/custom1/bin/ld.lld"))
    p.add_argument("--tools", default=os.environ.get("AULD_LLVM_TOOLS", "/tmp/out/custom1/bin"))
    p.add_argument("--llvm", default=os.environ.get("AULD_LLVM_SRC", "/data/llvm"))
    p.add_argument("-j", type=int, default=os.cpu_count() // 2)
    p.add_argument("--update", action="store_true")
    p.add_argument("names", nargs="*", metavar="TEST")
    a = p.parse_args()
    a.linker = os.path.abspath(a.linker)
    all_names = sorted(f[:-5] for f in os.listdir(a.tests) if f.endswith(".test"))
    names = a.names or [n for n in all_names if not any(s in n for s in SKIPPED)]

    counts = collections.Counter()
    lines = []
    with tempfile.TemporaryDirectory() as root, concurrent.futures.ThreadPoolExecutor(a.j) as pool:
        for name, results in zip(names, pool.map(lambda name: check(a, name, root), names)):
            counts.update(result or "same" for _, result in results)
            refused = sum(result == "refused" for _, result in results)
            if refused:
                lines.append(f"{name} | {refused} refused")
            lines += [f"{name} | {args} | {result}" for args, result in results if result not in ("", "refused")]

    known = [line for line in open(KNOWN).read().splitlines() if line.split(" | ")[0] in names]
    new = list((collections.Counter(lines) - collections.Counter(known)).elements())
    gone = list((collections.Counter(known) - collections.Counter(lines)).elements())
    for sign, changed in ("+", new), ("-", gone):
        for line in changed:
            print(sign, line)
    if a.update and not a.names:
        open(KNOWN, "w").write("".join(line + "\n" for line in lines))
    print(f"links: {sum(counts.values())}, same: {counts['same']}, refused: {counts['refused']}, "
          f"unexpected: {len(new) + len(gone)}")
    return 1 if (new or gone) and not a.update else 0


sys.exit(main())
