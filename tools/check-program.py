#!/usr/bin/env python3
"""Links tests/program (exceptions, TLS, a shared library) with ld.lld and LINKER, compares the files and runs them.

LINKER must accept MUST_LINK. It may say "not supported yet" for the MATRIX of compilers and options.

usage: check-program.py [--linker build/yauld] [--reference LD.LLD] [--cc CLANG++] [--gcc G++]"""
import argparse, concurrent.futures, ctypes, filecmp, itertools, os, subprocess, tempfile

SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "../tests/program")
AARCH64_SYSROOT = "/usr/aarch64-linux-gnu"
AARCH64_TARGET = ["--target=aarch64-linux-gnu", "-Wno-unused-command-line-argument", "-Wl,--sysroot=" + AARCH64_SYSROOT]
MUST_LINK = {  # compiler options, linker options
    "pie-O0": ("-O0 -fPIE", "-pie"),
    "pie-gc": ("-O2 -fPIE -ffunction-sections -fdata-sections", "-pie -Wl,--gc-sections"),
    "ibt": ("-O2 -fPIE -fcf-protection", "-pie -Wl,--gc-sections"),
    "global-dynamic": ("-O2 -fPIC -ftls-model=global-dynamic", "-pie"),
    "no-plt": ("-O2 -fPIC -fno-plt -ftls-model=global-dynamic", "-pie"),
    "local-dynamic": ("-O2 -fPIC -ftls-model=local-dynamic", "-pie"),
    "no-pie": ("-O2 -fPIC", "-no-pie"),
    "no-pie-gc": ("-O1 -fPIC -fno-plt -ftls-model=global-dynamic", "-no-pie -Wl,--gc-sections"),
    "thin-archive": ("-O2 -fPIE", "-pie"),
    "sysv-hash": ("-O2 -fPIE", "-pie -Wl,--hash-style=sysv"),
    "gdb-index": ("-O2 -fPIE -g -ggnu-pubnames", "-pie -Wl,--gdb-index,--gc-sections"),
    "gdb-index-dwarf4": ("-O0 -fPIE -g -gdwarf-4 -ggnu-pubnames", "-pie -Wl,--gdb-index,--compress-debug-sections=zlib"),
    "gdb-index-split": ("-O2 -fPIE -g -gsplit-dwarf -ggnu-pubnames", "-pie -Wl,--gdb-index"),
    "debug-names": ("-O2 -fPIE -g -gpubnames", "-pie -Wl,--debug-names"),
    "indexes-in-script": ("-O2 -fPIE -g -gpubnames", f"-pie -Wl,--debug-names,--gdb-index,{SRC}/indexes.t"),
    "indexes-in-script-gnu": ("-O2 -fPIE -g -ggnu-pubnames", f"-pie -Wl,--gdb-index,{SRC}/indexes.t,--compress-sections=.indexes=zlib"),
    "debug-names-compressed": ("-O0 -fPIE -g -gpubnames -gz", "-pie -Wl,--debug-names,--compress-debug-sections=zlib"),
    "O2-retpoline": ("-O2 -fPIE -fcf-protection=none", "-pie -Wl,-O2,-z,retpolineplt"),
}
# Run by qemu
AARCH64 = {
    "aarch64-pie": ("-O2 -fPIE", "-pie"),
    "aarch64-O0-gc": ("-O0 -fPIE -ffunction-sections -fdata-sections", "-pie -Wl,--gc-sections,--icf=all"),
    "aarch64-no-pie": ("-O2 -fno-pic", "-no-pie"),
    "aarch64-no-relax": ("-O2 -fPIC", "-no-pie -Wl,--no-relax"),
    # libc.a has so many debug strings that their order is not that of lld.
    "aarch64-static": ("-O2 -fno-pic", "-static -Wl,--strip-debug"),
    "aarch64-static-pie": ("-O2 -fPIE", "-static-pie -Wl,--strip-debug"),
    "aarch64-now": ("-O2 -fPIC -g", "-pie -Wl,-z,now,-z,separate-code,--gdb-index"),
    "aarch64-O2": ("-O2 -fPIE", "-pie -Wl,-O2"),
    "aarch64-gcc-pie": ("-O2 -fPIE", "-pie"),
}
MUST_LINK |= AARCH64
MATRIX = {
    f"{cc}{pic}{pie}{g}": (f"-O1 {pic} {g}", pie)
    for cc, pic, pie, g in itertools.product(("clang", "gcc"), ("-fno-pic", "-fPIE", "-fPIC"), ("-pie", "-no-pie"), ("", "-g"))
}
MATRIX["cleanup-fno-pic"] = ("-O1 -fPIC", "-no-pie")  # only cleanup.cpp with -fno-pic


def run(*cmd, **kw):
    return subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60, **kw)


def check(a, d, name):
    cflags, ldflags = (s.split() for s in (MUST_LINK | MATRIX)[name])
    d = os.path.join(d, name)
    os.mkdir(d)
    isStatic = "-static" in ldflags[0]
    objs = [f"{d}/{s}.o" for s in ("main", "other", "cleanup", *["lib"] * isStatic)]
    isAArch64 = name in AARCH64
    target = AARCH64_TARGET if isAArch64 else []
    lib = "libaarch64.so" if isAArch64 else "lib.so"
    libs = [] if isStatic else [f"{d}/../{lib}", f"-Wl,-rpath,{d}/.."]
    for o in objs:
        src = os.path.basename(o)[:-2]
        extra = ["-fno-pic"] if name == "cleanup-fno-pic" and src == "cleanup" else []
        cc = ["aarch64-linux-gnu-g++"] if "aarch64-gcc" in name else [a.gcc if name.startswith("gcc") else a.cc, *target]
        r = run(*cc, *cflags, *extra, "-c", f"{SRC}/{src}.cpp", "-o", o)
        if r.returncode:
            return r.stderr
    if name == "thin-archive":
        subprocess.run(["ar", "rcT", d + "/other.a", objs[1]], check=True)
        objs[1] = d + "/other.a"
    outputs = []
    linker, extra = os.path.abspath(a.linker), ["-Wl," + a.extra] if a.extra else []
    for ld, extra, old in (a.reference, [], 0), (linker, extra, 0), (linker, extra, 1 << 20):
        # The same path each time, because the output may contain it. The last link replaces a file of 0xff bytes.
        if old:
            with open(d + "/out", "wb") as f:
                f.write(b"\xff" * old)
        r = run(a.cc, f"--ld-path={ld}", *target, *ldflags, "-Wl,-z,pack-relative-relocs", *objs, *libs, *extra, "-o",
                d + "/out")
        if r.returncode:
            if name in MATRIX and ld == linker and "not supported yet" in r.stderr:
                return "refused"
            if ld == a.reference and run(*r.args[:1], f"--ld-path={linker}", *r.args[2:]).returncode:
                return "rejected by both"
            return f"{ld} failed: {r.stderr}"
        out = f"{d}/{len(outputs)}"
        os.rename(d + "/out", out)
        r = run(*(["qemu-aarch64-static", "-L", AARCH64_SYSROOT] if isAArch64 else []), out)
        outputs.append((r.returncode, r.stdout, r.stderr))
    for i, how in (1, "new"), (2, "replaced"):
        if not filecmp.cmp(d + "/0", f"{d}/{i}", shallow=False):
            return how + " file differs"
    if outputs[0] != outputs[1] or outputs[0][0] or "unwind" not in outputs[0][1]:
        return f"programs differ or fail: {outputs}"


def check_full_disk(a, d):
    """Links to a file system without enough space: LINKER must say so and leave no temporary file."""
    subprocess.run([a.cc, "-xc", "-", "-c", "-o", d + "/large.o"], input=b"char x[1 << 22] = {1};", check=True)
    os.mkdir(d + "/full")
    r = run("unshare", "-Urm", "sh", "-c", 'mount -t tmpfs -o size=1m none "$0" && { "$1" -shared "$2" -o "$0/out"; ls -A "$0"; }',
            d + "/full", os.path.abspath(a.linker), d + "/large.o")
    if r.stdout or "No space left on device" not in r.stderr:
        return f"left {r.stdout.split()}: {r.stderr}"


def check_fork(a, d):
    """The last of --fork and --no-fork decides if LINKER leaves a process behind, which frees its memory."""
    ctypes.CDLL(None).prctl(36, 1)  # PR_SET_CHILD_SUBREAPER: this process becomes the parent of what is left behind.
    for options, expected in ([], 1), (["--no-fork"], 0), (["--no-fork", "--fork"], 1):
        r = run(os.path.abspath(a.linker), *options, "-shared", d + "/large.o", "-o", d + "/large.so")
        left = 0
        try:
            while os.waitpid(-1, 0x40000000):  # __WALL
                left += 1
        except ChildProcessError:
            pass
        if r.returncode or left != expected:
            return f"{options} left {left} processes: {r.stderr}"


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--linker", default="build/yauld")
    p.add_argument("--reference", default=os.environ.get("YAULD_ORACLE", "/tmp/out/custom1/bin/ld.lld"))
    p.add_argument("--cc", default="/home/ray/Stable/bin/clang++")
    p.add_argument("--gcc", default="g++")
    p.add_argument("--extra", default="", help="options for LINKER only")
    a = p.parse_args()
    with tempfile.TemporaryDirectory() as d:
        for lib, target in ("lib.so", []), ("libaarch64.so", AARCH64_TARGET):
            subprocess.run([a.cc, *target, "-O1", "-fPIC", "-shared", SRC + "/lib.cpp", "-fuse-ld=lld", "-o", f"{d}/{lib}"],
                           check=True)
        with concurrent.futures.ThreadPoolExecutor(8) as pool:
            results = list(pool.map(lambda n: check(a, d, n), MUST_LINK | MATRIX))
        results += check_full_disk(a, d), check_fork(a, d)
    for name, error in zip([*(MUST_LINK | MATRIX), "full-disk", "fork"], results):
        print(f"{name:20} {error or 'identical'}")
    raise SystemExit(any(r not in (None, "refused", "rejected by both") for r in results))


main()
