#!/usr/bin/env python3
"""Links inputs with many files, section names or functions, compares the output with ld.lld's and prints the times in ms.

usage: check-size.py [-n COUNT] [--cc CLANG] [--reference LD.LLD] LINKER..."""
import argparse, filecmp, os, subprocess, tempfile, time

START = ".globl _start\n_start: ret\n"
OPTIONS = "-pie -z pack-relative-relocs --hash-style=gnu --eh-frame-hdr --threads=8".split()


def main():
    p = argparse.ArgumentParser()
    p.add_argument("-n", type=int, default=20000)
    p.add_argument("--cc", default="/home/ray/Stable/bin/clang")
    p.add_argument("--reference", default=os.environ.get("YAULD_ORACLE", "/tmp/out/custom1/bin/ld.lld"))
    p.add_argument("linkers", nargs="*", default=["build/yauld"])
    a = p.parse_args()
    linkers = [a.reference] + [os.path.abspath(l) for l in a.linkers]
    failed = False
    with tempfile.TemporaryDirectory() as d:

        def assemble(name, text):
            subprocess.run([a.cc, "-c", "-x", "assembler", "-", "-o", f"{d}/{name}.o"], input=text, text=True, check=True)
            return f"{d}/{name}.o"

        def files():
            # One object for each distinct symbol name costs too much time, so the files are copies with a local symbol.
            with open(assemble("many", "f: ret\n.data\n.quad 1\n"), "rb") as f:
                data = f.read()
            for i in range(a.n):
                with open(f"{d}/{i}.o", "wb") as f:
                    f.write(data)
            return [assemble("start", START)] + [f"{d}/{i}.o" for i in range(a.n)]

        def functions():
            body = "".join(f'.section .text.f{i},"ax",@progbits\n.globl f{i}\nf{i}: .cfi_startproc\nret\n.cfi_endproc\n'
                           for i in range(a.n))
            return [assemble("functions", START + body)]

        def names():
            return [assemble("names", START + "".join(f'.section s{i},"a",@progbits\n.long {i}\n' for i in range(a.n)))]

        print(f"{'':10}", *(f"{os.path.basename(l):>10}" for l in linkers))
        for make in files, names, functions:
            with open(d + "/rsp", "w") as f:
                f.write("\n".join(make()))
            row = []
            for l in linkers:
                times = []
                for _ in range(5):
                    if os.path.exists(d + "/out"):
                        os.unlink(d + "/out")
                    t = time.monotonic()
                    r = subprocess.run([l, *OPTIONS, "@" + d + "/rsp", "-o", d + "/out"], capture_output=True, text=True)
                    times.append((time.monotonic() - t) * 1000)
                    if r.returncode:
                        break
                if r.returncode:
                    row.append("failed: " + r.stderr[:200])
                elif l == a.reference:
                    os.rename(d + "/out", d + "/reference")
                    row.append(f"{min(times):10.1f}")
                else:
                    same = filecmp.cmp(d + "/reference", d + "/out", shallow=False)
                    row.append(f"{min(times):10.1f}" + ("" if same else " DIFFERENT"))
                failed |= l == linkers[-1] and not row[-1].strip().replace(".", "").isdigit()
            print(f"{make.__name__:10}", *row, flush=True)
    raise SystemExit(failed)


main()
