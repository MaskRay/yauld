#!/usr/bin/env python3
"""Links small assembly files with ld.lld and LINKER and compares the output files and the messages.

usage: check-asm.py [--linker build/bold] [--reference LD.LLD] [--cc CLANG]"""
import argparse, concurrent.futures, os, shlex, subprocess, tempfile


def deplibs(*names):
    return '.section .deplibs,"MS",@0x6fff4c04,1\n' + "".join(f'.asciz "{n}"\n' for n in names)


START = '.file "a.c"\n.globl _start\n_start: ret\n'
MERGE = START + """.section .rodata.str1.1,"aMS",@progbits,1
.asciz "abc"
.asciz "de"
local:
.globl global
global:
.section .rodata.cst8,"aM",@progbits,8
.quad 5
.quad 6
local8:
.data
.p2align 3
"""
M32 = "# for i386\n"
HIDDEN = ".globl {0}\n.hidden {0}\n{0}: nop\n"
FORMAT = 'OUTPUT_FORMAT("elf64-x86-64-freebsd", elf64-big, elf64-little) OUTPUT_FORMAT(elf64-x86-64)'
N = 5000  # enough to notice quadratic time in the sanitizer builds
CASES = {  # the files to link
    # Symbols and offsets at the end of a merge section and past it.
    "merge-end-section": [MERGE + ".quad .rodata.str1.1+7\n.quad .rodata.cst8+16\n"],
    "merge-end-symbol": [MERGE + ".quad local\n.quad global\n.quad local8\n.quad global+100\n"],
    "merge-past-section": [MERGE + ".quad .rodata.str1.1+8\n"],
    # .eh_frame takes the alignment of its inputs; each FDE has its own CIE.
    "eh-frame-cies": [START + '.section .eh_frame,"a",@unwind\n' + "".join(
        f'c{i}: .long 12\n.long 0\n.byte 1\n.asciz "R"\n.byte 1,120,16,27\n.byte 0\n'
        f".long 16\n.long .-c{i}\n.long _start-.\n.long 1\n.long 0\n" for i in range(N))],
    "init-array": [START + "".join(
        f'.section .init_array.{i * 7919 % N},"aw",@init_array\n.p2align 3\n.quad _start+{i}\n' for i in range(N))],
    # Without STT_FILE, localized symbols are next to the other local symbols of their file.
    "localized": [".globl _start\n_start: ret\n" + HIDDEN.format("a"), "local1: nop\n" + HIDDEN.format("b"),
                  "local2: nop\n" + HIDDEN.format("c")],
    "duplicate": [".globl _start\n_start: ret\nfoo: nop\n.globl foo\n", ".globl foo\n.data\n.quad 1\nfoo: .quad 2\n"],
}
PIC = "-pie", "-pie --gc-sections", "-no-pie", "-no-pie --gc-sections"
DEFINE = ".globl {0}\n.section .text.{0},\"ax\",@progbits\n{0}: call {1}\n"
WEAK = ".weak {0}\n.section .text.{0},\"axG\",@progbits,g,comdat\n{0}: ret\n"
OPTIONS = {  # the files, and the command lines that link them
    "pick": ([START + ".weak a\n.quad a\n", DEFINE.format("a", "b"), DEFINE.format("b", "c") + DEFINE.format("d", "a"),
              DEFINE.format("c", "a") + DEFINE.format("a", "c")], [
        "-y a -y b 1.o --start-lib 2.o 3.o 4.o lib.so",
        "-y a -y b -u a -u none 1.o --start-lib 2.o 3.o --end-lib 4.o -z muldefs",
        "-y a -u c 1.o --start-lib 4.o 2.o 3.o --gc-sections --print-gc-sections",
        "-y a --undefined-glob [b-d] 1.o --start-lib 2.o 3.o 4.o --allow-multiple-definition",
        "-y b -y c --undefined-glob 'none*' --undefined-glob [ --start-lib 2.o --end-lib 1.o 3.o",
        "-e a -y a --start-lib 1.o 2.o 3.o 4.o lib.so --gc-sections",
        "-e d -init a -fini=c -u b --start-lib 1.o 2.o 3.o 4.o --end-lib lib.so --gc-sections",
        "-u none -e none -y none 1.o lib.so", "-e 0x123 1.o", "-e 12z 1.o", "-y _end -y end -y etext -u end 1.o",
        "1.o --start-lib 2.o --start-lib 3.o", "1.o 2.o 3.o 4.o --allow-multiple-definition -z muldefs"]),
    "trace": ([START + "call a\n" + WEAK.format("a"), WEAK.format("a") + ".data\n.quad a\n", ".globl a\na: ret\n"], [
        "-y a 1.o 2.o", "-y a 1.o 2.o 3.o", "-y a lib2.so 1.o 2.o", "-y a --start-lib 3.o --end-lib 1.o",
        "-y _start --gc-sections -e a -y a 1.o 2.o", "-y a --start-lib 3.o", "-y a --as-needed lib2.so 3.o"]),
    # Weak references to symbols of an archive or an unneeded shared library.
    "demoted": ([".globl _start\n_start: ret\n.weak a\n.type a,@object\n.data\n.quad a\n",
                 ".weak a\n.long a\nlocal: nop\n",
                 ".weak b,t\n.hidden b\n.type t,@tls_object\n.quad b\nlocal: nop\n",
                 "".join(f".globl {s}\n.type {s},@function\n{s}: nop\n" for s in "abt")], [
        *(f"{pic} {files}" for pic in ("-no-pie", "-pie") for files in (
            "1.o --start-lib 4.o --end-lib lib.so", "--start-lib 4.o --end-lib 1.o 3.o lib.so",
            "1.o 3.o --start-lib 4.o --end-lib lib.so", "1.o 3.o lib.so --as-needed lib2.so",
            "lib.so --as-needed lib2.so 1.o 3.o", "1.o 2.o --start-lib 4.o --end-lib lib.so",
            "2.o 1.o lib.so --as-needed lib2.so"))]),
    "range": ([START + ".data\n.long big\n",
               '.section .eh_frame,"a",@unwind\nc: .long 20\n.long 0\n.byte 1\n.asciz "zPR"\n'
               ".byte 1,120,16,6,3\n.long big\n.byte 27,0\n"
               ".long 16\n.long .-c\n.long .text-.\n.long 1\n.long 0\n.text\nnop\n.section .rodata,\"a\"\n.long big\n",
               ".globl big\nbig = 0x100000000\n"], ["--threads=1 1.o 2.o 2.o 3.o"]),
    "target": ([START, M32 + ".globl a\na: ret\n"], [
        "1.o 2.o", "--start-lib 1.o --end-lib 2.o", "--start-lib 2.o --end-lib 2.o 1.o -m elf_x86_64",
        "lib.so lib2.so 2.o 1.o", "1.o root/lib/liba.a -m elf_amd64_fbsd", "-m elf_amd64_fbsd lib.so 1.o",
        "format 1.o lib.so", "2.o 1.o format -m elf_x86_64"]),
    "unresolved": ([START + ".globl b\n.hidden h\n.protected p\ncall a\nmov a@gotpcrel(%rip), %rax\n"
                    ".data\n.quad a, b+1\n",
                    ".text\n.quad h\n.quad p\n.long b\n", ".globl d\nd: call c\n",
                    ".section .text.a,\"axG\",@progbits,g,comdat\nlocal: .globl g\ng: ret\n.text\ncall local\n"], [
        *(f"{policy} {files}" for files in ("-pie --threads=1 1.o 2.o lib.so", "1.o lib2.so") for policy in (
            "--noinhibit-exec", "--unresolved-symbols=ignore-all", "--unresolved-symbols=ignore-in-object-files",
            "--unresolved-symbols ignore-in-shared-libs", "--warn-unresolved-symbols", "-z undefs",
            "-z undefs --no-undefined", "--allow-shlib-undefined --warn-unresolved-symbols")),
        "--unresolved-symbols=x 1.o", "--threads=1 --noinhibit-exec 1.o 4.o 4.o 1.o",
        "--noinhibit-exec --fatal-warnings 1.o"]),
    "common": ([START + ".comm c1,4,4\n.comm c2,8,32\n.bss\n.quad 0\n.data\n.p2align 3\n.quad c1,d,w,h\n",
                ".data\n.p2align 3\n.quad c2\n.comm c1,400,16\n.comm c2,1,1\n.comm d,8,8\n"
                ".hidden h\n.comm h,1,1\n.comm unused,64,64\n",
                ".globl d\nd: nop\n.weak w\nw: nop\n.weak c1\nc1: nop\n",
                ".comm w,4,4\n.data\n.globl c1,c2\n.type c1,@object\n.size c1,1000\nc1: .zero 1000\nc2:\n"], [
        "-y c1 -y d -y w --warn-common 1.o 2.o 3.o lib.so", "-y c1 -y d -y w --warn-common 3.o 1.o 2.o 4.o -pie",
        "--gc-sections --print-gc-sections 2.o 1.o 3.o", "-y c1 -y c2 lib2.so 1.o 2.o 3.o -pie",
        "-y c1 1.o --start-lib 2.o --end-lib 3.o lib2.so", "--warn-common --fatal-warnings 1.o 2.o 3.o"]),
    "wrap": (["call foo\ncall __real_foo\ncall __wrap_foo\n.globl c\n.data\n.p2align 3\n.quad foo, c\n" + START,
              ".globl foo\nfoo: call foo\n.weak bar\nbar: ret\n", ".globl __wrap_foo\n__wrap_foo: call __real_foo\n",
              ".weak foo, __real_c\ncall foo\ncall bar\ncall __real_c\n.comm c,8,8\n",
              ".globl __real_foo\n__real_foo: nop\n"], [
        "1.o 2.o 3.o 4.o --wrap foo --wrap bar --wrap=foo --wrap nosuch",
        "--threads=1 1.o 2.o 3.o 4.o --wrap c -y c -y __real_c -y __wrap_c",
        "-y foo -y __wrap_foo -y __real_foo 1.o --start-lib 5.o 2.o 3.o 4.o --wrap foo",
        "4.o --wrap foo --wrap bar --start-lib 2.o 3.o --gc-sections",
        "--threads=1 1.o 4.o 3.o lib2.so --wrap foo --wrap bar -pie",
        "1.o 2.o 4.o lib3.so --wrap foo --wrap _start -pie", "1.o 2.o 3.o 5.o --wrap foo --wrap __wrap_foo --wrap c",
        "1.o 2.o 3.o 4.o --wrap __wrap_foo --wrap foo --gc-sections --print-gc-sections"]),
    "script": ([START + "call _Z1fv\n"], [f"{o} --error-limit=2 1.o -lnone 1.o" for o in (
        "--error-handling-script=./exit0", "--error-handling-script ./exit1", "--error-handling-script=./crash",
        "--error-handling-script=./format", "--error-handling-script=./none")] + [
        "--error-handling-script=./exit1 1.o", "--error-handling-script=./exit1 --warn-unresolved-symbols 1.o"]),
    "deplibs": ([START + "call f\n" + deplibs("a", "2.o"), ".globl g\ng: ret\n" + deplibs("none", "lib.so", "a"),
                 deplibs(":liba.a", "lib2.so") + ".section .deplibs,\"MS\",@0x6fff4c04,1,unique,1\n.ascii \"x\"\n",
                 ".globl f\nf: call g\n" + deplibs("a")], [
        "-t 1.o -Lroot/lib", "-t 1.o 2.o -Lroot/lib", "-t 1.o 2.o -Lroot/lib --no-dependent-libraries",
        "-t 1.o 3.o -Lroot/lib -L.", "-t 4.o --start-lib 1.o -Lroot/lib -e _start",
        "-t 1.o 3.o -Lroot/lib --noinhibit-exec"]),
    "sysroot": ([START + "call a\n", ".globl a\na: ret\n"], [
        "1.o --sysroot=root -L=/lib -la", "1.o --sysroot root/ -L =lib -la", "1.o --sysroot=root -L/lib -la",
        "1.o -L=root/lib -la", "1.o --sysroot=root root/lib/s1", "1.o --sysroot=root root/lib/s2", "1.o root/lib/s2",
        "1.o --sysroot=root s1"]),
}


# Files next to the objects.
SCRIPTS = {"root/lib/s1": "INPUT(/lib/liba.a)", "root/lib/s2": "INPUT(=/none)", "s1": "INPUT(=lib/liba.a)",
           "format": FORMAT, "exit1": "#!/bin/sh\necho $*\nexit 1\n", "exit0": "#!/bin/sh\necho $*\n",
           "crash": "#!/bin/sh\nkill -9 $$\n"}


def check(a, name, files, lines):
    """Links the files as each line says with both linkers. Returns whether all results are the same, and a report."""
    allSame, report = True, []
    with tempfile.TemporaryDirectory() as d:
        for i, text in enumerate(["", *files]):
            subprocess.run([a.cc, "-m32" if text.startswith(M32) else "-m64", "-c", "-x", "assembler", "-", "-o",
                            f"{d}/{i}.o"], input=text, text=True, check=True)
        # A link with -no-pie and no shared library would be static.
        for so, obj in ("lib.so", "0.o"), ("lib2.so", f"{len(files)}.o"):
            if so == "lib.so" or name in OPTIONS:
                subprocess.run([a.reference, "-shared", "--no-dependent-libraries", "-soname=" + so, obj, "-o", so],
                               cwd=d, check=True)
        os.makedirs(d + "/root/lib")
        subprocess.run(["ar", "rc", "root/lib/liba.a", f"{len(files)}.o"], cwd=d, check=True)
        for script, text in SCRIPTS.items():
            with open(f"{d}/{script}", "w") as f:
                f.write(text)
            os.chmod(f"{d}/{script}", 0o755)
        for line in lines:
            results = []
            for ld in a.reference, os.path.abspath(a.linker):
                cmd = [ld, "--hash-style=gnu", "--eh-frame-hdr", "-z", "pack-relative-relocs", "-o", "out",
                       *shlex.split(line)]
                r = subprocess.run(cmd, cwd=d, capture_output=True, text=True, timeout=20)
                output = None
                if os.path.exists(d + "/out"):
                    with open(d + "/out", "rb") as f:
                        output = f.read()
                    os.unlink(d + "/out")
                messages = r.stderr.replace("ld.lld: ", "").replace("bold: ", "")
                results.append((r.returncode, r.stdout, messages, output))
            same = results[0] == results[1]
            allSame &= same
            report.append(f"{name:17} {line:40} " + ("same" if same else f"DIFFERENT: {[r[:3] for r in results]}"))
    return allSame, "\n".join(report)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--linker", default="build/bold")
    p.add_argument("--reference", default="/tmp/out/custom1/bin/ld.lld")
    p.add_argument("--cc", default="/home/ray/Stable/bin/clang")
    a = p.parse_args()
    cases = [(name, files, [f"{o} {' '.join(f'{i + 1}.o' for i in range(len(files)))} lib.so" for o in PIC])
             for name, files in CASES.items()]
    failed = False
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        for same, report in pool.map(lambda case: check(a, *case),
                                     cases + [(name, *case) for name, case in OPTIONS.items()]):
            failed |= not same
            print(report)
    raise SystemExit(failed)


main()
