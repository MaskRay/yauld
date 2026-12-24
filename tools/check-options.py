#!/usr/bin/env python3
"""Compares the messages, exit codes and --reproduce archives of yauld and lld for command lines with errors, warnings,
and aliases."""
import argparse
import concurrent.futures
import difflib
import hashlib
import os
import shlex
import shutil
import subprocess
import sys
import tempfile

CASES = r"""
@nofile t.o -o x
@rsp t.o -o x
--foo -o
--hash-styl=gnu -z foo t.o nofile -lnofile -o x
-output x t.o
-pie=1 t.o
--pop-state --start-group --start-group t.o -o x
--end-group t.o -o x
-v
--version t.o --hash-style=x
-v t.o -o x
--threads=0 t.o -o x
--threads 0x2 t.o -o x
--threads=a t.o -o x
--color-diagnostics=foo t.o -o x
--color-diagnostics --foo
--color-diagnostics --no-color-diagnostics --foo
--help
--error-limit=x t.o -o x
-z x -z y --fatal-warnings t.o -o x
-z x -zy t.o -o x
-z x -w --fatal-warnings t.o -o x
--error-limit=2 a b c d
--error-limit 0 a b c d e f g h i j k l m n o p q r s t u v w x y z
a b c d e f g h i j k l m n o p q r s t u v w x y z
--error-limit=2 a b
--export-dynami t.o -o x
-plugin-opt=foo t.o -o x
-plugin-opt x/lto-wrapper -plugin foo t.o -o x
t.a -o x
-m elf_x86_64 t.a -o x
-m elf_amd64 t.o -o x
--icf=all --icf=none --gdb-index --no-gdb-index --build-id=none t.o -o x
-Bstatic t.o t.so -o x
-static t.o -Bdynamic t.so -o x
--push-state -Bstatic --pop-state t.o t.so -o x
-static -lnone t.o
-gc-sections -Bno-symbolic -d -g -G 3 --rpath-link x -rpath-link=y t.o -o x
-z
-L
-l
--
-
-ox t.o
-oxx --output=x t.o --output x
--time-phases t.o
--time-trace-granularity=x t.o
--time-trace=/nonexistent/x t.o
--hash-style= t.o
-hash-style sysv --hash-style=gnu t.o -o x
--no-dynamic-linkr t.o
--libary=x t.o
-dynamic-linker x -no-dynamic-linker t.o -o x
--demangel
--entri=foo t.o
--compress-debug-section=zlib
t.o -o thin
--reproduce=r.tar t.o --whole-archive thin/t.a thin/t.a -T s.t -shared --hash-style sysv -zrelro -z now -melf_x86_64
--reproduce r.tar 'a b.o' -Lthin/x/.. -L none --library-path=thin -l:t.a -Map=thin/m --Map thin/n -o thin/out -d -E --build-id
--reproduce=r.tar @long --allow-multiple-definition
--reproduce=r.tar t.o none
--reproduce=none/r.tar t.o
--reproduce=r.tar --remap-inputs-file=map x.o yy.o --remap-inputs 'z*=a b.o' zz -z muldefs
--reproduce=r.tar x/../t.o ./thin/./t.a ../../../../../../../../nofile
-plugin-opt=mcpu=x -plugin-opt=O3 -plugin-opt=-data-sections=1 -mllvm -crel --thinlto-jobs=all --fat-lto-objects t.o -o x
--lto-O4 --lto-CGO-1 --lto-partitions=0 --lto=x --thinlto-jobs=0x4 --lto-basic-block-sections=all t.o -o x
-m elf_x86_64 --fix-cortex-a8 --be8 --cmse-implib --out-implib=x --toc-optimize --pcrel-optimize --relax-gp -z pac-plt t.o
-z zicfilp-unlabeled-report=error -z zicfilp-func-sig-report=x -z zicfiss-report=warning -z zicfilp=never -z zicfiss=x t.o
--target1-rel --target2=abs --no-toc-optimize --no-relax-gp --power10-stubs=no --mips-got-size=1 -z hazardplt t.o -o x
--target2=x --mips-got-size=x t.o
-z mark-plt -z rel -m aarch64linux -z cet-report=error -shared -pie
--remap-inputs=x= --remap-inputs=[=b --remap-inputs a=b=c --remap-inputs-file=s.t --remap-inputs-file=none t.o
"""

p = argparse.ArgumentParser(description=__doc__)
p.add_argument("--linker", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "../build/yauld"))
p.add_argument("--reference", default=os.environ.get("YAULD_ORACLE", "/tmp/out/custom1/bin/ld.lld"))
p.add_argument("--clang", default="/home/ray/Stable/bin/clang")
a = p.parse_args()


def run(case):
    out = []
    with tempfile.TemporaryDirectory() as d:
        shutil.copytree(".", d, dirs_exist_ok=True)
        for l in linkers:
            r = subprocess.run([l, *shlex.split(case)], capture_output=True, text=True, cwd=d)
            if os.path.exists(f"{d}/r.tar"):
                with open(f"{d}/r.tar", "rb") as f:
                    r.stdout += hashlib.sha256(f.read()).hexdigest() + "\n"
                os.remove(f"{d}/r.tar")
            text = (r.stdout + r.stderr).replace(l, "LINKER").replace("ld.lld: ", "").replace("yauld: ", "")
            out.append([*text.splitlines(), f"exit {r.returncode}"])
    return out


linkers = [os.path.abspath(a.reference), os.path.abspath(a.linker)]
failed = 0
with tempfile.TemporaryDirectory() as d:
    os.chdir(d)
    subprocess.run([a.clang, "-c", "-xassembler", "-", "-o", "t.o"], input=b".globl _start\n_start:\n", check=True)
    subprocess.run([linkers[0], "-shared", "t.o", "-o", "t.so"], check=True)
    subprocess.run(["ar", "rcS", "t.a", "t.so"], check=True)
    open("rsp", "w").write('--hash-style=gnu "a b" @nested')
    open("nested", "w").write("-z foo")
    os.makedirs("thin/x")
    shutil.copy("t.o", "thin/t.o")
    shutil.copy("t.o", "a b.o")
    subprocess.run(["ar", "rcST", "thin/t.a", "thin/t.o"], check=True)
    open("s.t", "w").write("VERSION { V1 { local: *; }; }")
    open("map", "w").write("# comment\n\nx.o=t.o\ny*.o=/dev/null\n")
    # Paths around the limits of the fields of a tar header
    long = [f"{'d' * n}/{'f' * 97}{suffix}" for n in range(90, 130) for suffix in (".o", "f.o")]
    for path in long:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        shutil.copy("t.o", path)
    open("long", "w").write("\n".join(long))
    cases = ["", *CASES.strip().splitlines()]
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        results = list(pool.map(run, cases))
    for case, out in zip(cases, results):
        if out[0] != out[1]:
            failed += 1
            print("$", case, *list(difflib.unified_diff(*out, "lld", "yauld", n=0, lineterm=""))[2:], sep="\n  ")
print(f"{len(cases) - failed} of {len(cases)} command lines give the same messages")
sys.exit(failed > 0)
