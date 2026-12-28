#!/usr/bin/env python3
"""Links small assembly files with ld.lld and LINKER and compares the output files and the messages.

usage: check-asm.py [--linker build/yauld] [--reference LD.LLD] [--cc CLANG] [--extra=OPTION] [--crel]"""
import argparse, concurrent.futures, itertools, os, re, resource, shlex, struct, subprocess, tempfile, zlib


def functions(*names):
    return "".join(f".globl {n}\n.type {n},@function\n{n}: ret\n" for n in names)


def deplibs(*names):
    return '.section .deplibs,"MS",@0x6fff4c04,1\n' + "".join(f'.asciz "{n}"\n' for n in names)




def compressed(name, flags, data, align=1, type=1, edit=lambda z: z):
    """A section with SHF_COMPRESSED. For zstd, type 2, a frame with one raw block."""
    n = struct.pack("<I", len(data))
    z = edit(zlib.compress(data) if type == 1 else b"\x28\xb5\x2f\xfd\xa0" + n + struct.pack("<I", len(data) << 3 | 1)[:3] + data)
    return (f'.section {name},"{flags | 0x800:#x}",@progbits{",1" if flags & 0x10 else ""},unique,1\n.long {type}, 0\n'
            f".quad {len(data)}, {align}\n.byte {', '.join(map(str, z))}\n")


def apx(type, symbol, *code):
    """An instruction whose last four bytes are for the relocation."""
    return f".byte {', '.join(map(str, code))}\n.reloc ., R_X86_64_CODE_{type}, {symbol}-4\n.long 0\n"


SIZES = "".join(f".long {s}@size\nmovabs ${s}@size+1, %rax\n" for s in ("local", "h", "c", "i", "li"))
# Asks for .plt.sec
IBT = """.section .note.gnu.property,"a"
.p2align 3
.long 4, 16, 5
.asciz "GNU"
.long 0xc0000002, 4, 1, 0
.text
"""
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
CREL = "# with SHT_CREL\n"
# The first file of a case has one of these for all files.
A64 = "# for aarch64\n"
A64BE = "# for aarch64_be\n"
RV64 = "# for riscv64\n"
ARM = "# for arm\n"
ARMBE = "# for armeb\n"
C = "// C\n"  # A file with this is C code, and gets compressed debug information.
DEBUG = C + "struct S { int x; } s;\nint f(struct S *p) { return p->x; }\n"
TARGETS = {A64: ["--target=aarch64-linux-gnu"], A64BE: ["--target=aarch64_be-linux-gnu"],
           RV64: ["--target=riscv64-linux-gnu", "-mno-relax", "-mno-default-build-attributes"],
           ARM: ["--target=armv7a-linux-gnueabihf"], ARMBE: ["--target=armebv7a-linux-gnueabihf"]}
RV = RV64 + ".option norelax\n"
G = '.section .gcc_except_table.g,"aG",@progbits,g,comdat\n.weak g\ng: .long 0\n'
HIDDEN = ".globl {0}\n.hidden {0}\n{0}: nop\n"
FORMAT = 'OUTPUT_FORMAT("elf64-x86-64-freebsd", elf64-big, elf64-little) OUTPUT_FORMAT(elf64-x86-64)'
N = 5000  # enough to notice quadratic time in the sanitizer builds

REFER = ".symver r1,foo@v1\ncall r1\n.symver r2,x@v1\ncall r2\n.symver r3,foo@v2\ncall r3\n.data\n.quad r1, r2\n"
CASES = {  # the files to link
    # Symbols and offsets at the end of a merge section and past it.
    "merge-end-section": [MERGE + ".quad .rodata.str1.1+7\n.quad .rodata.cst8+16\n"],
    "merge-end-symbol": [MERGE + ".quad local\n.quad global\n.quad local8\n.quad global+100\n"],
    "merge-past-section": [MERGE + ".quad .rodata.str1.1+8\n"],
    # .eh_frame takes the alignment of its inputs; each FDE has its own CIE.
    "eh-frame-cies": [START + 'l: ret\n.section .eh_frame,"a",@unwind\n' + "".join(
        f'c{i}: .long 12\n.long 0\n.byte 1\n.asciz "R"\n.byte 1,120,16,27\n.byte 0\n'
        f".long 16\n.long .-c{i}\n.long l-.\n.long 1\n.long 0\n" for i in range(N))],
    "init-array": [START + "".join(
        f'.section .init_array.{i * 7919 % N},"aw",@init_array\n.p2align 3\n.quad _start+{i}\n' for i in range(N))],
    "eh-frame-terminator": [START + '.section .eh_frame,"a",@unwind\n.quad _start\n', ".globl a\na: ret\n"],
    # Without STT_FILE, localized symbols are next to the other local symbols of their file.
    "localized": [".globl _start\n_start: ret\n" + HIDDEN.format("a"), "local1: nop\n" + HIDDEN.format("b"),
                  "local2: nop\n" + HIDDEN.format("c")],
    "duplicate": [".globl _start\n_start: ret\nfoo: nop\n.globl foo\n", ".globl foo\n.data\n.quad 1\nfoo: .quad 2\n"],
}
# Options for the layout
LAYOUT = """
--no-rosegment
--image-base=0x400000
--image-base 0x1001
--image-base=0
--image-base=zz
--image-base=0x7fff0000
--image-base=0x100000000
--image-base=0xfffffffffffff000
-z max-page-size=0x200000
-z max-page-size=65536 -z common-page-size=65536
-z max-page-size=3
-z max-page-size
-z max-page-size=0
-z common-page-size=0x2000
-z max-page-size=0x1000 -z common-page-size=0x10000
-z common-page-size=0x10
-z common-page-size=9
-z max-page-size=x -z common-page-size=y -z stack-size=
-z stack-size=0x1234
-z stack-size=1 -z stack-size=010
-n
-N
-n -z max-page-size=0x1000
-N -z max-page-size=0x2000 -z common-page-size=1
-z norelro
-z separate-code
-z separate-code --no-rosegment
-z separate-loadable-segments
-z separate-loadable-segments --no-rosegment
-z separate-code -z max-page-size=0x10000
-N -z separate-code
-z separate-code -Ttext=0x300001
-z execstack
-z nognustack
-z keep-text-section-prefix
-z keep-data-section-prefix
-z keep-data-section-prefix -z keep-text-section-prefix -z separate-code
-z nolrodata-after-bss
-z nolrodata-after-bss -z separate-code
-z nolrodata-after-bss --no-rosegment
-Ttext=0x300000
-Ttext 300000 -Tdata=400000 -Tbss=0x500000
-Ttext=0x900000 -Tdata=0x800000
-Ttext=0x0
-Ttext=0x201000 -Tdata=0x201000
-Ttext=0x201000 -Tdata=0x201000 --no-check-sections
-Tbss=0x201000
--section-start=.tbss=0x700000
--section-start=.tdata=0x700000
--section-start=.tbss=0x700000 --section-start=.tdata=0x600000
--section-start=.comment=0x700000
--section-start=.data=0x700000 -Tdata=0x800000
--section-start=.data=0x700000 --section-start=.data=0x900000
--section-start=.got=0x700000
--section-start=.dynamic=0x700000
--section-start=.relro_padding=0x700000
--section-start=.data.rel.ro=0x700000
--section-start=.eh_frame=0x700000
--section-start=.note.a=0x300300
--section-start=.symtab=0x300300
--section-start=none=0x300300
--section-start=.text=
--section-start==0x5
--section-start=.lbss=0x100000000
--section-start=custom=0x201200
-Ttext-segment=0x100
-Ttext-segment 0x100
-n --image-base=0x10
-N -Ttext=0x200200
-n -N --no-nmagic --no-omagic --no-rosegment --rosegment --xosegment -z norelro -z relro -z execstack -z noexecstack -z separate-code -z noseparate-code""".split("\n")
LINK_ORDER = """.globl _start
.section .text.b,"ax",@progbits
b: ret
.section .text.a,"ax",@progbits
.hidden __start_foo, __stop_foo, __start___libc_x
_start: call b; lea __start___libc_x(%rip), %rax; lea __start_foo(%rip), %rax; lea __stop_foo(%rip), %rax
.section .text.dead,"ax",@progbits
dead: ret
.section .text.dead2,"ax",@progbits
dead2: ret
.section meta,"aw",@progbits
.quad 1
.section meta,"awo",@progbits,.text.a,unique,1
.quad dead2
.p2align 5
.quad _start
.section meta,"awo",@progbits,.text.b,unique,2
.byte 2
.p2align 3
.quad b
.section meta,"awo",@progbits,.text.dead,unique,3
.quad dead
.section meta2,"ao",@progbits,meta,unique,1
.quad 5
.section meta2,"ao",@progbits,meta,unique,2
.quad 6
.section foo,"aw",@progbits
.quad foo1
foo1: .quad 7
.section foo,"awo",@progbits,.text.dead,unique,1
.quad 8
.section .meta3,"o",@progbits,.text.a
PIC.quad foo1, dead
.section .debug_x,"",@progbits
.quad 5
.section .meta4,"o",@progbits,.debug_x
PIC.quad dead
.section .meta4,"o",@progbits,.text.a
.quad 4
.section .meta5,"ao",@note,.debug_x
PIC.quad dead
.section .meta6,"aoR",@progbits,.text.dead2
.quad 9
.section .rodata.m,"aMSo",@progbits,1,.text.a
.asciz "abc"
.asciz "abc"
.section .ctors,"aw",@progbits
.quad 1
.section .ctors.00100,"aw",@progbits
.quad b
.section .dtors.9,"aw",@progbits
.quad 9
.section .dtors.5,"aw",@progbits
.quad 2
.section .init_array.5,"awo",@init_array,.text.b
.quad 2
.section .init_array.7,"awo",@init_array,.text.a
.quad 3
.section .init_array.8,"awo",@init_array,.text.dead
.quad 5
.section .init_array.9,"aw",@init_array
.quad 4
.section .tdata,"awT",@progbits
.quad 4
.section .gcc_except_table.x,"ao",@progbits,.text.dead
lsda: .byte 255,255,1,0
.section __libc_x,"a",@progbits
.quad 5
.section .debug_z,"",@progbits
.quad __start___libc_x
.weak __start___libc_x
"""
PIC = "-pie", "-pie --gc-sections", "-no-pie", "-no-pie --gc-sections", "-shared", "-shared --gc-sections"
# All ways to access a thread-local variable
GD = ".byte 0x66\nleaq {0}@tlsgd(%rip), %rdi\n.value 0x6666\nrex64\ncall __tls_get_addr@plt\n"
LD = "leaq {0}@tlsld(%rip), %rdi\ncall __tls_get_addr@plt\nleaq {0}@dtpoff(%rax), %rcx\n"
LDGOT = "leaq {0}@tlsld(%rip), %rdi\ncall *__tls_get_addr@gotpcrel(%rip)\nmovl {0}@dtpoff(%rax), %ecx\n"
DESC = "leaq {0}@tlsdesc(%rip), %rax\ncall *{0}@tlscall(%rax)\nleaq {0}@tlsdesc(%rip), %r9\n"
IE = "movq {0}@gottpoff(%rip), %rax\naddq {0}@gottpoff(%rip), %r12\naddq {0}@gottpoff(%rip), %rcx\n"
TLS = """.section .tdata,"awT",@progbits
.p2align 4
.quad 1
.globl t1, t2, t3
.hidden t2
.protected t3
t1: .quad 2
t2: .long 3
t3: .long 4
local: .quad 5
.section .tbss,"awT",@nobits
local2: .quad 0
"""
MAP = """.file "m.c"
.globl _start, _ZN1x1yEv, weakd, hid, ifn
.hidden hid
.weak weakd
_start: .quad cp, cpro, fn, ifn, cp2
call _ZN1a1bEi@plt
mov com2@GOTPCREL(%rip),%rax
.cfi_startproc
nop
.cfi_endproc
_ZN1x1yEv: weakd: nop
loc: nop
.Lx: nop
.type ifn,@gnu_indirect_function
ifn: ret
.section .text.a,"ax",@progbits
hid: .cfi_startproc
 ret
.cfi_endproc
.section .rodata.str1.1,"aMS",@progbits,1
s1: .asciz "abc"
s2: .asciz "bc"
.section .rodata.cst8,"aM",@progbits,8
.quad 5
.section .rodata,"a"
ro: .quad 1
.comm com1,4,4
.comm com2,64,32
.local lcom
.comm lcom,8,8
.bss
.globl b1
b1: .zero 5
.section .tbss,"awT",@nobits
t1: .long 0
.section .data.rel.ro,"aw"
.quad .text
.section .init_array.5,"aw",@init_array
.quad loc
.section .init_array,"aw",@init_array
ia: .quad loc
.section nonal,"",@progbits
na: .quad 1
.section .debug_str,"MS",@progbits,1
.asciz "dd"
.globl abs
abs=0x1234
.symver _ZN1x1yEv, vv@V1
.section .text.empty,"ax",@progbits
em:
""", """.globl b2, com1
.text
b2: .cfi_startproc
.cfi_personality 0x1b, pers
ret
.cfi_endproc
pers: ret
.weak weakd
weakd: nop
mov __start_nonal(%rip),%eax
mov _end(%rip),%eax
.section .rodata.str1.1,"aMS",@progbits,1
.asciz "abc"
.asciz "zz"
.comm com1,16,16
.comm com3,1,1
.weak cp2
"""
# All ways to refer to a symbol, by the instructions or data that depend on its address
A64_REFS = {
    "page": "adrp x1, {0}\nadd x1, x1, :lo12:{0}\nadrp x2, {0}+4096\nldrb w3, [x2, :lo12:{0}+4096]\nadrp x4, :pg_hi21_nc:{0}\n",
    "got": "adrp x1, :got:{0}\nldr x1, [x1, :got_lo12:{0}]\n",
    "got2": "adrp x1, :got:{0}\nldr x2, [x1, :got_lo12:{0}]\nldr x3, :got:{0}\nadrp x5, _GLOBAL_OFFSET_TABLE_\n"
            "ldr x5, [x5, :gotpage_lo15:{0}]\n.word %gotpcrel({0})\n",
    "branch": "bl {0}\nb {0}\ncbz x0, {0}\nb.eq {0}\ntbz x0, #3, {0}\n.word %pltpcrel({0})\n",
    "near": "adr x1, {0}\nldr x1, {0}\n.xword {0} - .\n.word {0} - .\n",
    "prel16": ".hword {0} - .\n",
    "movprel": "".join(f"mov{k} x1, #:prel_g{g}:{{0}}\n" for k, g in (
        ("z", "0"), ("k", "0_nc"), ("n", "1"), ("k", "1_nc"), ("z", "2"), ("k", "2_nc"), ("z", "3"))),
    "abs": "".join(f"mov{k} x1, #:abs_g{g}:{{0}}\n" for k, g in (
        ("z", "0"), ("k", "0_nc"), ("z", "1"), ("k", "1_nc"), ("z", "2"), ("k", "2_nc"), ("z", "3"), ("z", "0_s"),
        ("n", "1_s"), ("z", "2_s"))) + ".hword {0}\n.hword 0\n.word {0}\n",
    "low": "add x0, x0, :lo12:{0}\n" + "".join(f"ldr {r}, [x1, :lo12:{{0}}]\n" for r in ("h1", "w1", "x1", "q1")),
    "data": ".data\n.p2align 3\n.quad {0}, {0}+9\n.section .rodata,\"a\"\n.p2align 3\n.quad {0}\n",
}
# With an undefined symbol, these relocations get to llvm_unreachable() in ld.lld.
A64_UNDEFINED_BEHAVIOR = {("movprel", sym) for sym in ("weakund", "und", "sofn", "soobj")}
A64_TLS_REFS = {
    "desc": "adrp x0, :tlsdesc:{0}\nldr x1, [x0, :tlsdesc_lo12:{0}]\nadd x0, x0, :tlsdesc_lo12:{0}\n.reloc ., R_AARCH64_TLSDESC_CALL, {0}\nblr x1\n",
    "ie": "adrp x7, :gottprel:{0}\nldr x7, [x7, :gottprel_lo12:{0}]\n",
    "le": "add x1, x1, :tprel_hi12:{0}\nadd x2, x1, :tprel_hi12:{0}\nadd w1, w1, :tprel_hi12:{0}\n"
          "add x1, x1, :tprel_lo12:{0}\nadd x1, x1, :tprel_lo12_nc:{0}\n" + "".join(
              f"ldr {r}, [x1, :tprel_lo12{nc}:{{0}}]\n" for r in ("b1", "h1", "w1", "x1", "q1") for nc in ("", "_nc")) + "".join(
              f"mov{k} x1, #:tprel_g{g}:{{0}}\n" for k, g in (("z", "0"), ("k", "0_nc"), ("z", "1"), ("k", "1_nc"), ("z", "2"))),
    "debug": '.section .debug_x,""\n.xword %dtprel({0})\n',
}
A64_DEFS = A64 + """.globl _start, glob, hid, ifn, obj
.hidden hid
.weak weakund
.type ifn, %gnu_indirect_function
.type _start, %function
.type glob, %function
_start: ret
glob: nop
hid: nop
loc: nop
ifn: ret
.type lifn, %gnu_indirect_function
lifn: ret
.data
.p2align 4
.type obj, %object
obj: .quad 1, 2
.size obj, 16
.text
"""
A64_SYMS = ("glob", "hid", "loc", "weakund", "und", "ifn", "lifn", "abs", "habs", "obj", "sofn", "soobj", ".rodata.x")
A64_ABS = ".globl abs, habs\n.hidden habs\nabs = 0x1230\nhabs = 0x10\n"
A64_SO = (".globl sofn, soobj, sotls\n.type sofn, %function\nsofn: ret\n.data\n.p2align 4\n.type soobj, %object\nsoobj: .quad 5, 6\n.size soobj, 16\n"
          '.section .tdata,"awT"\nsotls: .quad 1\n')
A64_TLS = """.section .tdata,"awT",%progbits
.p2align 5
.quad 1
.globl t1, t2
.hidden t2
t1: .quad 2
t2: .quad 3
local: .quad 4
.section .tbss,"awT",%nobits
local2: .quad 0
.weak tund
.text
"""
RV_REFS = {
    "pcrel": "1: auipc a0, %pcrel_hi({0})\naddi a0, a0, %pcrel_lo(1b)\nsd a1, %pcrel_lo(1b)(a0)\n2: auipc a2, %pcrel_hi({0}+0x1800)\nlb a2, %pcrel_lo(2b)(a2)\n",
    "got": "1: auipc a0, %got_pcrel_hi({0})\nld a0, %pcrel_lo(1b)(a0)\n.word %gotpcrel({0})\n",
    "call": "call {0}\ntail {0}@plt\n.word %pltpcrel({0}+4)\n",
    "branch": "beqz a0, {0}\nj {0}\n.option push\n.option norvc\nj {0}\nbeqz a0, {0}\n.option pop\n",
    "near": ".word {0} - .\n.reloc ., R_RISCV_32_PCREL, {0}+1\n.word 0\n",
    "abs": "lui a0, %hi({0}+0x800)\naddi a0, a0, %lo({0}+0x800)\nsw a1, %lo({0})(a0)\n.word {0}\n",
    "diff": "".join(f".reloc ., R_RISCV_{first}, {{0}}+3\n.reloc ., R_RISCV_{second}, _start\n.quad 0x0102030405060708\n" for first, second in (
        ("ADD8", "SUB8"), ("ADD16", "SUB16"), ("ADD32", "SUB32"), ("ADD64", "SUB64"), ("SET6", "SUB6"), ("SET8", "SUB8"),
        ("SET16", "SUB16"), ("SET32", "SUB32"))),
    "uleb": ".reloc ., R_RISCV_SET_ULEB128, {0}\n.reloc ., R_RISCV_SUB_ULEB128, {0}-300\n.byte 0x80, 0x80, 0, 0\n",
    "data": ".data\n.p2align 3\n.quad {0}, {0}+9\n.section .rodata,\"a\"\n.p2align 3\n.quad {0}\n",
    "debug": "".join(f'.section {name},""\n.quad {{0}}\n.word {{0}}+1\n.reloc ., R_RISCV_ADD32, {{0}}+2\n.reloc ., R_RISCV_SUB32, loc\n.word 5\n'
                     ".reloc ., R_RISCV_SET_ULEB128, {0}\n.reloc ., R_RISCV_SUB_ULEB128, {0}-9\n.byte 0x80, 0\n"
                     ".reloc ., R_RISCV_32_PCREL, {0}\n.word 0\n" for name in (".debug_x", ".debug_loc", ".other")),
}
RV_DEFS = RV + """.globl _start, glob, hid, ifn, obj
.hidden hid
.weak weakund
.type ifn, %gnu_indirect_function
.type _start, %function
.type glob, %function
_start: ret
glob: nop
hid: nop
loc: nop
ifn: ret
.type lifn, %gnu_indirect_function
lifn: ret
.data
.p2align 4
.type obj, %object
obj: .quad 1, 2
.size obj, 16
.text
"""
RV_ABS = ".globl abs, habs\n.hidden habs\nabs = 0x1230\nhabs = 0x10\n"
RV_SO = (".option norelax\n.globl sofn, soobj, sotls\n.type sofn, %function\nsofn: ret\n.data\n.p2align 4\n.type soobj, %object\n"
         'soobj: .quad 5, 6\n.size soobj, 16\n.section .tdata,"awT"\nsotls: .quad 1\n')
RV_TLS_REFS = {
    "gd": "1: auipc a0, %tls_gd_pcrel_hi({0})\naddi a0, a0, %pcrel_lo(1b)\ncall __tls_get_addr@plt\n",
    "ie": "1: auipc a0, %tls_ie_pcrel_hi({0})\nld a0, %pcrel_lo(1b)(a0)\nadd a0, a0, tp\n",
    "le": "lui a0, %tprel_hi({0})\nadd a0, a0, tp, %tprel_add({0})\naddi a0, a0, %tprel_lo({0})\nsw a1, %tprel_lo({0}+8)(a0)\n",
    "desc": "1: auipc a2, %tlsdesc_hi({0})\nld a3, %tlsdesc_load_lo(1b)(a2)\naddi a0, a2, %tlsdesc_add_lo(1b)\njalr t0, 0(a3), %tlsdesc_call(1b)\n",
    # Other instructions are between those of the sequence.
    "desc-gap": "1: auipc a2, %tlsdesc_hi({0})\nnop\nld a3, %tlsdesc_load_lo(1b)(a2)\nnop\naddi a0, a2, %tlsdesc_add_lo(1b)\nnop\njalr t0, 0(a3), %tlsdesc_call(1b)\n",
}
RV_TLS = """.section .tdata,"awT",%progbits
.p2align 5
.quad 1
.globl t1, t2
.hidden t2
t1: .quad 2
t2: .quad 3
local: .quad 4
.section .tbss,"awT",%nobits
.space 0x1000
local2: .quad 0
.weak tund
.text
"""
# Everything that relaxation changes. The functions f1 and f2 are the same.
RV_RELAX = (RV64 + """.option relax
.globl _start, f1, f2, wrap, alias
.type _start, %function
.weak und
_start: call f1
tail f2
call t0, f1
jal f2
.p2align 4
call und
call sofn
call loc
.size _start, . - _start
.type loc, %function
loc: beqz a0, _start
c.nop
.p2align 5
lla a0, obj
la a1, sofn
lui a1, %hi(abs)
addi a1, a1, %lo(abs)
sw a2, %lo(abs+4)(a1)
lui a1, %hi(obj)
addi a1, a1, %lo(obj)
call wrap
.option push
.option norelax
call f1
.p2align 3
.option pop
.size loc, . - loc
.p2align 3
alias = .
.type lifn, %gnu_indirect_function
lifn: call lifn
nop
# The space for a c.nop
.p2align 1
.type wrap, %function
wrap: tail _start
.size wrap, . - wrap
"""+ "".join(f'.section .text.f{i},"ax"\n.type f{i}, %function\nf{i}: .cfi_startproc\ncall loc2\n.cfi_def_cfa_offset 16\n.p2align 4\ncall loc2\nm{i}: ret\n'
             f".size f{i}, . - f{i}\n.cfi_endproc\n" for i in (1, 2)) + """.section .text.g,"ax"
loc2: ret
.data
obj: .quad f1, f2, m1, m2, loc, lifn, alias
.section .rodata.x,"a"
.word m1 - f1, m2 - f1, loc - ., wrap - _start
.uleb128 m2 - f2
.section .debug_x,""
.quad f2, loc
.word m1 - f1
""")
RV_RELAX_TLS = "".join(f"""lui a1, %tprel_hi({sym})
add a1, a1, tp, %tprel_add({sym})
lw a2, %tprel_lo({sym})(a1)
sw a2, %tprel_lo({sym}+4)(a1)
1: auipc a2, %tlsdesc_hi({sym})
{gap}ld a3, %tlsdesc_load_lo(1b)(a2)
{gap}addi a0, a2, %tlsdesc_add_lo(1b)
{gap}jalr t0, 0(a3), %tlsdesc_call(1b)
""" for sym in ("t1", "t2", "local2") for gap in ("", "nop\n"))
# With an ALIGN of the same offset as a dynamic relocation
RV_RELAX_DYN = RV64 + ".option relax\n.globl _start, glob\n_start: call glob\n.p2align 3\n.quad glob, loc, 0\nloc: call loc\n.p2align 3\n.quad loc, glob\nglob: ret\n"


RV_ARCHS = """rv64i2 rv64i2p1_ rv64i2p1__m2p0 rv64i2p1_m2px rv64i2p1_m2p1x rv64i2p1_mp0 rv64i2p1_2p0 rv64i2p1_m4294967296p0 rv64i2p1_mx2p0 rv64i2p1_ix2p0 rv64i2p1_e2p0 rv64i2p1_z2p0 rv64i2p1_z3a2p0
rv64i2p1_m2p0_m2p0 rv64I2p1 rv128i2p1 rv64 rv64m2p0
rv64i2p1_f2p2_zfinx1p0 rv64i2p1_zvl64b1p0 rv64i2p1_zvl0b1p0 rv64i2p1_xsfvfbfexp16e0p5 rv64i2p1_c2p0_d2p2_zcmp1p0 rv64i2p1_zilsd1p0 rv32i2p1_xwchc2p2_zcb1p0 rv32i2p1_xwchc2p2_d2p2
rv32i2p1_zclsd1p0_zcf1p0 rv64i2p1_zcy1p0 rv32y0p98_zcy0p98_zclsd1p0 rv32y0p98_zcy0p98_zcf1p0 rv64y0p98_c2p0_zcd1p0 rv64y0p98_c2p0_zcmp1p0 rv32i2p1_zcmp1p0_xqccmp0p3 rv32i2p1_zcmt1p0_xqccmt0p1
rv64i2p1_zce1p0 rv64y0p98_zce1p0 rv64y0p98_c2p0_d2p2 rv32y0p98_c2p0_f2p2_d2p2 rv32i2p1_c2p0_f2p2_d2p2 rv32i2p1_zce1p0_f2p2 rv64i2p1_zca1p0 rv64i2p1_zca1p0_d2p2 rv64i2p1_zca1p0_zcd1p0
rv32i2p1_zca1p0 rv32i2p1_zca1p0_f2p2 rv32i2p1_zca1p0_zcf1p0 rv32i2p1_zca1p0_zcd1p0 rv32y0p98_zca1p0 rv32y0p98_zca1p0_zcy0p98_d2p2 rv64y0p98_zca1p0_zcy0p98_d2p2 rv32y0p98_zca1p0_zcy0p98_f2p2 rv64i2p1_zca1p0_zcb1p0_zcmp1p0_zcmt1p0
rv64i2p1_zcb1p0_zcmp1p0 rv64i2p1_zcb1p0_zcmt1p0 rv32i2p1_zcb1p0_zcmp1p0_zcmt1p0_f2p2 rv32i2p1_zcb1p0_zcmp1p0_zcmt1p0_zcf1p0 rv64y0p98_zcb1p0_c2p0 rv32y0p98_zcb1p0_zcmp1p0_zcmt1p0 rv64e2p0_c2p0 rv64i2p1_zaamo1p0_zalrsc1p0
rv64i2p1_zba1p0_zbb1p0_zbs1p0_xb1p0_xa1p0_ssx1p0_zzz1p0_zmadeup1p0_w2p0_g2p0_goo1p0_c2p0_a2p1_f2p2 rv64i2p1_zkn1p0_zkr1p0_zkt1p0 rv64i2p1_zbkb1p0_zbkc1p0_zbkx1p0_zkne1p0_zknd1p0_zknh1p0_zkr1p0_zkt1p0 rv64i2p1_v1p0""".split()


def attributes(text, scope=1):
    """Returns a .riscv.attributes section: pairs of a tag and a number or, for odd tags, a string"""
    return f'.section .riscv.attributes,"",@0x70000003\n.byte 65\n.long {len(text) + 15}\n.asciz "riscv"\n.byte {scope}\n.long {len(text) + 5}\n.byte {", ".join(str(ord(c)) for c in text)}\n'


def staggered(num, distance, size, middle="", backward=False, sections=False):
    """Returns jumps that are a distance apart, each with a target `size` bytes after it, or before it: some only reach
    theirs after the others have become shorter. sections: each jump and each target has a section, which starts with a call
    that becomes shorter."""
    jumps, targets = (size, 0) if backward else (0, size)
    events = sorted([(i * distance + jumps, f"tail f{i}\n", 8) for i in range(num)] + [(i * distance + targets, f"f{i}:\n", 0) for i in range(num)] +
                    [(size // distance // 2 * distance + 20, middle, 0)])
    text, pos = RV64 + ".option relax\n.globl _start\n_start:\n", 0
    for i, (at, line, length) in enumerate(events):
        if sections:
            text += f'.section .text.{i},"ax"\ncall f0\n'
            pos = min(pos + 8, at)
        text += f".space {at - pos}\n{line}"
        pos = at + length
    return text + "ret\n"


def many_strings(first):
    return '.globl _start\n_start: ret\n.section .debug_str,"MS",@progbits,1\n' + "".join(
        f'.L{i}: .asciz "{i}"\n' for i in range(first, 150000)) + '.section .debug_info,""\n' + "".join(
        f".long .L{i}, .L{i} + 1\n" for i in range(first, 150000, 100))


A64_PIC = "-no-pie", "-pie", "-shared", "-shared -Bsymbolic", "-static"
KEEP_GOING = "--noinhibit-exec --unresolved-symbols=ignore-all"  # Compares the output in spite of errors.
# The read-only section makes the code two segments, and the file short.
A64_FAR = A64 + '.section .rodata,"a"\n.quad 1\n.text\n'  # for THUNK_SCRIPT
FAR_SCRIPT = "SECTIONS { .text 0x10000 : { *(.text) } .data 0x20000 : { *(.data) } .far 0x200000000 : { *(.text.far) } }"
THUNK_SCRIPT = "SECTIONS {{ . = 0x10000; .text : {{ *(.text) *(.text.a) }} .rodata : {{ KEEP(*(.rodata .rodata.*)) }} .far {} : {{ *(.text.far .text.far.*) *(.text.*) }} }}\n"
PROPERTY = '.section .note.gnu.property,"a",@note\n.p2align 3\n.long 4,16,5\n.asciz "GNU"\n.long 0xc0000002,4,3,0\n'

A64_PROPERTY = '.section .note.gnu.property,"a",@note\n.p2align 3\n.long 4,16,5\n.asciz "GNU"\n.long 0xc0000000,4,{},0\n'

# Definitions that the output may export, and all references that a shared library may have to them.
SHARED = (""".globl func, object, protected, hidden, abs, piece
.weak weak, weakobject, undefweak
.protected protected
.hidden hidden
.type func,@function
.type weak,@function
.type protected,@function
.type object,@object
.type weakobject,@object
abs = 0x1234
.comm common,8,8
.text
func: ret
weak: ret
protected: ret
hidden: ret
local: ret
""" + "".join(f"call {s}@plt\nmov {s}@gotpcrel(%rip), %rax\nadd {s}@gotpcrel(%rip), %rax\n" for s in (
    "func", "weak", "protected", "hidden", "local", "object", "weakobject", "undef", "undefweak", "common", "piece", "_end",
    "__start_sec")) + """mov abs@gotpcrel(%rip), %rax
lea protected(%rip), %rax
lea hidden(%rip), %rax
.section .text.unused,"ax",@progbits
.globl unused
unused: call func2@plt
.data
.p2align 3
object: .quad func, weak, protected, hidden, local, object+8, weakobject+1, undef, undefweak, common, abs, piece
weakobject: .quad .data, .rodata.str+3, _end, __start_sec, __stop_sec, end, _DYNAMIC, __dso_handle
.byte 0
.quad local, func, .rodata.str+3
.section sec,"aw",@progbits
.quad local
.section unaligned,"aw",@progbits
.quad local, func, sec
.section .rodata.str,"aMS",@progbits,1
.asciz "ab"
piece: .asciz "cd"
.section .init_array,"aw"
.quad func, local
.section .debug_x,"",@progbits
.quad func, undef, local
""", ".globl func2, func\n.weak weak\nfunc2: ret\nweak: ret\n.data\n.quad func, func2, common\n")
# References to live, dropped, discarded, undefined and shared symbols, a piece that nothing keeps, and TLS ones.
NONALLOC = """.section .text.dead,"ax",@progbits
dead: call _start
.globl deadg
deadg:
.section .text.w,"axG",@progbits,g,comdat
.weak w
w: ret
wlocal: ret
.section .rodata.str,"aMS",@progbits,1
.asciz "ab"
string: .asciz "dead"
.section .tbss,"awT",@nobits
.zero 8
tls: .zero 4
.weak undef
""" + "".join(f"""
.section {name},"",@progbits
.quad _start+1, .text+1, dead+2, .text.dead+3, deadg+4, wlocal+5, w+6, undef+7, a+8, string, .rodata.str+4, abs+9, 0
.long _start+1, dead+2, wlocal+5, undef+7, a+8, string, .rodata.str+4, abs+9, tls@dtpoff
.quad tls@dtpoff, tls
.long a@size
.quad _start@size
""" for name in (".debug_info", ".debug_loc", ".debug_ranges", ".debug_names", ".debugx", "other"))
# The source lines of messages: undefined and duplicate symbols, in code and data, for a version of DWARF.
LINES = """.file "a.c"
.text
.globl _start, dup
.file 1 "dir" "b.c"
.file 2 "/abs/c.c"
.loc 1 7
_start: call none
.loc 2 9
dup: call _Z1fi
.section .text.cold,"ax",@progbits
.loc 1 {1}
call none
.data
.globl var, abs1, abs2, abs3
.type var, @object
.size var, 8
var: .quad none
other: .quad _Z1fi
abs1 = 1
abs2 = {1}
abs3 = 0
.section .debug_abbrev,"",@progbits
.byte 1,17,1,16,23,37,8,0,0
.byte 2,52,0,3,8,58,11,59,11,63,25,0,0
.byte 3,52,0,3,8,110,8,58,11,59,5,63,25,0,0
.byte 0
.section .debug_info,"",@progbits
.long 2f-1f
1: .short {0}
.if {0} >= 5
.byte 1, 8
.long .debug_abbrev
.else
.long .debug_abbrev
.byte 8
.endif
.byte 1
.long .debug_line
.asciz "producer"
.byte 2
.asciz "var"
.byte 1, 33
.byte 3
.asciz "f"
.asciz "_Z1fi"
.byte 1
.short 300
.byte 0
2:
"""
DEFINE = ".globl {0}\n.section .text.{0},\"ax\",@progbits\n{0}: call {1}\n"
WEAK = ".weak {0}\n.section .text.{0},\"axG\",@progbits,g,comdat\n{0}: ret\n"
LONG_NAMES = [f"{i:0200}" for i in range(20)]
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
    **{"aarch64-" + kind: ([A64_DEFS + '.section .rodata.x,"a"\n.quad 0\n.text\n' + "".join(
        f'.section .text.{i},"ax"\n' + refs.format(sym) for i, sym in enumerate(A64_SYMS)
        if (kind, sym) not in A64_UNDEFINED_BEHAVIOR), A64_ABS, A64_SO], [
            f"{pic} 1.o 2.o lib2.so {o}" for pic in A64_PIC for o in (
                "", "--no-relax", "--gc-sections --icf=all", "--emit-relocs", "-O2 -z notext", "-Bsymbolic-functions -z now", KEEP_GOING, KEEP_GOING + " -z notext")] + [
            "-r 1.o", "-no-pie 1.o 2.o lib2.so --unresolved-symbols=ignore-all", "-shared 1.o 2.o lib2.so --unresolved-symbols=ignore-all",
            "-pie 1.o 2.o lib2.so --unresolved-symbols=ignore-all --apply-dynamic-relocs"])
       for kind, refs in A64_REFS.items()},
    **{"aarch64-tls-" + kind: ([A64_DEFS + A64_TLS + "".join(
        f'.section .text.{i},"ax"\n' + refs.format(sym) for i, sym in enumerate(("t1", "t2", "local", "local2", "local+8", "sotls", "tund"))), A64_SO], [
            f"{pic} 1.o lib2.so {o}" for pic in A64_PIC for o in ("", "--no-relax", "--emit-relocs", "--gc-sections", KEEP_GOING)])
       for kind, refs in A64_TLS_REFS.items()},
    **{"riscv-" + kind: ([RV_DEFS + '.section .rodata.x,"a"\n.quad 0\n.text\n' + "".join(
        f'.section .text.{i},"ax"\n' + refs.format(sym) for i, sym in enumerate(A64_SYMS)), RV_ABS, RV_SO], [
            f"--threads=1 {pic} 1.o 2.o lib2.so {o}" for pic in A64_PIC for o in (
                "", "--no-relax", "--gc-sections --icf=all", "--no-relax --emit-relocs", "-O2 -z notext", "-Bsymbolic-functions -z now", KEEP_GOING, KEEP_GOING + " -z notext")] + [
            f"--threads=1 {pic} 1.o 2.o lib2.so --unresolved-symbols=ignore-all" for pic in ("-no-pie", "-shared", "-pie --apply-dynamic-relocs")])
       for kind, refs in RV_REFS.items()},
    **{"riscv-tls-" + kind: ([RV_DEFS + RV_TLS + "".join(
        f'.section .text.{i},"ax"\n' + refs.format(sym) for i, sym in enumerate(("t1", "t2", "local", "local2", "local+8", "sotls", "tund"))), RV_SO], [
            f"{pic} 1.o lib2.so {o}" for pic in A64_PIC for o in ("", "--no-relax", "--no-relax --emit-relocs", "--gc-sections", "--apply-dynamic-relocs", KEEP_GOING)])
       for kind, refs in RV_TLS_REFS.items()},
    "riscv-plt": ([RV_DEFS + "call sofn\ncall ifn\nlui a0, %hi(sofn)\ncall glob\nlui a1, %hi(ifn)\n.data\n.quad ifn, lifn, sofn\n", RV_SO], [
        f"{pic} 1.o lib2.so {o}" for pic in A64_PIC for o in ("", "-z now", "--no-relax --emit-relocs", "--pack-dyn-relocs=none", "-z separate-code",
                                                              "-z rel", "--apply-dynamic-relocs", "--icf=all", KEEP_GOING)]),
    "riscv-variant-cc": ([RV_DEFS + ".variant_cc glob\n.variant_cc loc\n.variant_cc und\ncall glob\ncall sofn\ncall und\n",
                          RV_SO + ".variant_cc sofn\n", ".globl glob\nglob: ret\n", ".variant_cc glob\n.option norelax\ncall glob\n"], [
        f"{pic} --unresolved-symbols=ignore-all {files}" for pic in ("-pie", "-shared") for files in ("1.o", "1.o 2.o", "3.o 4.o", "4.o", "4.o 2.o")]),
    # Values that are out of range or not aligned
    "riscv-range": ([RV_DEFS + "".join(refs.format("big1") for kind, refs in RV_REFS.items() if kind not in ("debug", "data")) + "".join(
        RV_TLS_REFS["le"].format("tbig+1")) + '.section .tbss,"awT",%nobits\n.zero 0x100000000\n.globl tbig\n.hidden tbig\ntbig: .zero 8\n' +
        '.section .big,"aw",%nobits\n.globl big1\n.hidden big1\n.byte 0\nbig1: .quad 0\n', ""], [
        f"-no-pie 1.o {o} --error-limit=0" for o in ("", "--section-start=.big=0x4000000", "--noinhibit-exec --section-start=.big=0x4000000",
                                                     "--noinhibit-exec --section-start=.big=0x180000000")]),
    "riscv-pcrel-lo": ([RV + ".globl _start, glob\n.weak und\n_start: ret\n" + "".join(f".reloc ., R_RISCV_PCREL_LO12_I, {s}\naddi a0, a0, 0\n.reloc ., R_RISCV_PCREL_LO12_S, {s}\nsd a0, 0(a0)\n" for s in (
        "und", "abs", "other", "_start", "_start+4", "glob", "last", "ifn")) + "glob: auipc a0, %got_pcrel_hi(_start)\n"
        ".type ifn,@gnu_indirect_function\nifn: auipc a0, %pcrel_hi(_start)\n"
        # Two relocations at the label, and those after it are not sorted
        "last: auipc a0, 0\n.reloc last, R_RISCV_PCREL_HI20, glob+0x1234\n.reloc last, R_RISCV_GOT_HI20, glob\n.reloc _start, R_RISCV_NONE\n"
        '.section .text.other,"ax"\nother: auipc a0, %pcrel_hi(_start)\n', ".globl abs\nabs = 5\n"], [
        f"{o} 1.o 2.o {KEEP}" for o in ("-no-pie", "-pie") for KEEP in ("", "--noinhibit-exec", "--gc-sections --noinhibit-exec")]),
    "riscv-uleb-errors": ([RV + ".globl _start\n_start: ret\n" + "".join(f'.section .{name},"{flags}"\n{text}' for flags in ("ax", "") for name, text in (
        (f"large{flags}", ".reloc ., R_RISCV_SET_ULEB128, _start+128\n.reloc ., R_RISCV_SUB_ULEB128, _start\n.byte 0x7f, 0x55\n"),
        (f"lone{flags}", ".reloc ., R_RISCV_SET_ULEB128, _start+128\n.reloc ., R_RISCV_32, _start\n.word 0\n"),
        (f"none{flags}", ".reloc ., R_RISCV_SET_ULEB128, _start+9\n.reloc ., R_RISCV_NONE\n.reloc ., R_RISCV_SUB_ULEB128, _start\n.word 0x80\n"),
        (f"relax{flags}", ".reloc ., R_RISCV_SET_ULEB128, _start+9\n.reloc ., R_RISCV_RELAX\n.reloc ., R_RISCV_SUB_ULEB128, _start\n.word 0x80\n"),
        (f"apart{flags}", ".reloc ., R_RISCV_SET_ULEB128, _start+128\n.reloc .+1, R_RISCV_SUB_ULEB128, _start\n.word 0\n"),
        (f"end{flags}", ".reloc ., R_RISCV_SET_ULEB128, _start+128\n.word 0\n"))) +
        '.section .debug_lone,""\n.reloc ., R_RISCV_SUB_ULEB128, _start\n.word 0\n', ""], [f"--threads=1 --no-relax 1.o {o}" for o in ("", "--noinhibit-exec", "-r", "-r --noinhibit-exec")]),
    "riscv-relax": ([RV_RELAX, RV_ABS + ".weak __real_wrap\n.option relax\ncall __real_wrap\nret\n", RV_SO], [f"{pic} 1.o 2.o lib2.so {o}" for pic in ("-no-pie", "-pie --noinhibit-exec", "-shared -z notext --noinhibit-exec") for o in (
        "", "--no-relax", "--icf=all", "--gc-sections --icf=all --eh-frame-hdr -z pack-relative-relocs", "--wrap=wrap --defsym __wrap_wrap=f2", "-Map=/dev/stdout", "-Ttext=0x100", "-z separate-code",
        "-T relax.lds", "--sort-section=alignment -s")], {
            "relax.lds": "SECTIONS { .text 0x700 : { *(.text.*) a = .; *(.text) . = ALIGN(64); b = .; } .data : { *(.data*) QUAD(b - a) QUAD(SIZEOF(.text)) } }"}),
    # f only moves if a file refers to __real_f. .text.f and .text.g are not folded, because each has another symbol 0.
    "riscv-relax-symbols": ([RV64 + ".option relax\n.globl _start, f, __wrap_f\n_start: call f\n__wrap_f: ret\n.section .text.f,\"ax\"\ncall _start\nf: ret\n",
                             RV64 + ".option relax\n.section .text.g,\"ax\"\ncall _start\ng: ret\n.data\n.quad g\n", RV64 + ".globl __real_f\n.data\n.quad __real_f\n", ""], [
        f"1.o 2.o {o}" for o in ("", "--icf=all", "--wrap=f", "--wrap=f 3.o", "--wrap=f --icf=all 3.o")]),
    "riscv-relax-tls": ([RV64 + ".option relax\n.globl _start\n_start:\n" + RV_RELAX_TLS + "1: auipc a2, %tlsdesc_hi(sotls)\nld a3, %tlsdesc_load_lo(1b)(a2)\naddi a0, a2, %tlsdesc_add_lo(1b)\njalr t0, 0(a3), %tlsdesc_call(1b)\n" + RV_TLS, RV_SO], [
        f"{pic} 1.o lib2.so {o}" for pic in ("-no-pie", "-pie") for o in ("", "--no-relax", "--defsym t2=0x5000", "-T tls.lds", "-T tls0.lds")], {
        "tls0.lds": "SECTIONS { .tdata 0 : { *(.tdata) } .text 0x1000 : { *(.text) } }", "tls.lds": "SECTIONS { .tdata 0x210 : { *(.tdata) } .text 0x1000 : { *(.text) } }"}),
    "riscv-relax-dyn": ([RV_RELAX_DYN, ""], [f"{pic} -z notext 1.o {o}" for pic in ("-pie", "-shared") for o in (
        "", "--pack-dyn-relocs=none", "--pack-dyn-relocs=android+relr", "-z rel --apply-dynamic-relocs", "--no-relax")]),
    # Links that take five passes. From the fifth on, no jump becomes shorter.
    "riscv-relax-passes": ([staggered(30, 60, size, middle) for size, middle in ((2070, ""), (2060, ".p2align 4\n"), (2070, ".p2align 6\n"), (2050, ".p2align 9\n"))] + [
        staggered(20, 100, (1 << 20) + 60, ".p2align 6\n"), staggered(30, 60, 2070, ".p2align 9\n", backward=True),
        # Depends on the order in which a pass moves symbols and looks at calls
        RV64 + ".option relax\nL1: tail L2\nL3: .space 10\ntail L4\n.space 1048532\ncall L1\n.space 4\nL2: .space 20\ntail L3\nL4:\n",
        # Symbols between two relocations, and at one
        RV64 + ".option relax\ncall L2\nL1: .space 2050\ntail L1\nL2: ret\n", RV64 + ".option relax\ncall L2\nL1: call L2\n.space 2046\ntail L1\nL2: ret\n",
        # The address of an ifunc is that of its PLT entry, which does not move.
        RV64 + ".option relax\n.globl ifn\n.type ifn, @gnu_indirect_function\ncall ifn\nifn: ret\n.section .text.b,\"ax\"\nlui a0, %hi(ifn)\naddi a0, a0, %lo(ifn)\n",
        # Whether the jump reaches its target in the first pass depends on the call in the section before.
        staggered(1, 60, 2052, backward=True, sections=True)] + [staggered(num, distance, size, middle, backward, sections=True) for num, distance, size, middle in ((30, 60, 2070, ""), (30, 60, 2090, ".p2align 6\n")) for backward in (False, True)], [
            f"--verbose --threads={threads} {i}.o {o}" for threads in (1, 4) for i in range(1, 16) for o in ("", "--section-start=.text=0xffff800000000000", "--section-start=.iplt=0x800")]),
    "riscv-relax-errors": ([RV64 + ".globl _start\n_start: nop\n" + "".join(f".reloc ., R_RISCV_ALIGN, {n}\n.space {n}\n" for n in (2, 14, 0, 2, 6)) + ".reloc ., R_RISCV_ALIGN, 6\n.reloc ., R_RISCV_32, _start\n.space 6\nret\n.space 8\n",
                            RV64 + ".option relax\n.globl _start\n_start: nop\n.byte 0\n.reloc ., R_RISCV_ALIGN, 2\n.space 2\n.reloc ., R_RISCV_ALIGN, 14\n.space 14\n.byte 0\nlui a0, %hi(und)\nlw a0, %lo(und)(a0)\n"
                            "call und\ncall abs\n",
                            # The errors of many sections keep their order. ld.lld would write an uninitialized byte.
                            RV64 + ".globl _start\n_start: nop\n" + "".join(f'.section .text.{i},"ax"\n.space {i % 7 * 2 + 1}\n.reloc ., R_RISCV_ALIGN, {i % 3 * 8 + 6}\n.space {i % 3 * 8 + 6}\n' for i in range(60)),
                            ".globl abs\nabs = 1\n"],
                           [f"{files} {o}" for files in ("1.o", "2.o", "2.o 4.o") for o in ("", "--noinhibit-exec", "--no-relax --noinhibit-exec")] + ["--threads=4 --error-limit=0 3.o"]),
    # Sections with an alignment but no R_RISCV_ALIGN for it follow a section with linker relaxation, or do not.
    "riscv-relocatable": ([RV64 + ".option norelax\n.balign 16\nnop\n",
                           RV64 + ".option relax\n.globl foo\nfoo: call foo\n.section .order,\"ao\",@progbits,foo\n.quad 1\n.section .text.b,\"ax\"\nc.nop\n.section .text.c,\"ax\"\ncall foo\n.data\n.quad foo, .text.c\n",
                           RV64 + ".balign 2\nc.nop\n.section .text.b,\"ax\"\n.balign 8\nret\n.section .text.c,\"ax\"\n.balign 4\n.reloc ., R_RISCV_ALIGN, 2\nc.nop\nlla a0, foo\n",
                           RV64 + ".balign 8\n.reloc ., R_RISCV_ALIGN, 6\nnop\nc.nop\ncall foo\n.section .text.c,\"ax\"\n.balign 8\n.reloc ., R_RISCV_ALIGN, 2\nc.nop\nc.nop\n.data\n.balign 8\n.quad .text.c + 2\n",
                           RV64 + CREL + ".option relax\ncall foo\n.section .text.c,\"ax\"\n.balign 32\nc.nop\ncall foo\n",
                           RV64 + ".balign 4\nnop\n.reloc ., R_RISCV_ALIGN, 2\nc.nop\n.section .text.c,\"ax\"\n.balign 4\nnop\n",
                           *(RV64 + t + "# PATCH eflags=4" for t in (".option relax\ncall foo\n.byte 0\n", ".balign 8\nnop\n")), RV64 + "nop\n"],
                          [f"-r {files} {o}" for files in ("1.o 2.o 1.o 3.o 4.o", "1.o 5.o 3.o 1.o 2.o 4.o", "2.o 5.o 5.o 3.o 6.o", "5.o", "7.o 8.o") for o in (
                              "", "--no-relax", "-Map=/dev/stdout", "-T r.lds", "--sort-section=alignment", "--gc-sections -e foo")], {
                              "r.lds": "SECTIONS { .text : { *(.text) a = .; *(.text.b) BYTE(1) *(.text.c) b = .; } =0x1234 .fill : { *(.data) . += 10; } =0x12345678 }"}),
    # .text, which follows .far, ends at 4 GiB, or past it.
    "arm-address-space": ([ARM + ".globl _start\n_start: bl f\n.section .far,\"ax\"\nf: .space 0x10000\n"], [
        f"1.o {o} --section-start=.far={a}" for a in ("0xfffefffc", "0xffff0000")
        for o in ("", "--noinhibit-exec", "--no-check-sections")]),
    # The end of the code is too far away for the last entry, or just not.
    "arm-exidx-end": ([ARM + ".globl _start\n_start: .fnstart\nbx lr\n.cantunwind\n.fnend\n"
                       ".section .far,\"ax\"\nbx lr\n.space 0x1000\n"], [
        f"1.o {o} --section-start=.ARM.exidx=0x100000 --section-start=.far={a}" for a in ("0x400feffc", "0x400ff000")
        for o in ("", "--noinhibit-exec")]),
    "arm-ifunc-rela": ([ARM + ".globl _start, ifn\n.type ifn, %gnu_indirect_function\n_start: bl ifn\nifn: bx lr\n"], ["-pie -z rela 1.o"]),
    # What the linker reads or writes in the byte order of the target
    "aarch64-big-endian": ([A64BE + """.globl _start, ifn, far, hid
.hidden hid
.type ifn, %gnu_indirect_function
_start:
.cfi_startproc
bl sofn
bl far
bl ifn
ldr x0, :got:soobj
ldr x0, :got:hid
ret
.cfi_endproc
ifn: ret
.section .far,"ax"
far: bl _start
.irp s, a, b, c
.section .text.\\s,"ax"
\\s: nop
.endr
.cg_profile a, b, 2
.cg_profile a, c, 256
.aeabi_subsection aeabi_feature_and_bits, optional, uleb128
.aeabi_attribute 1, 1
.section .data.x,"aw"
.word 0
.reloc .-4, R_AARCH64_ABS32, abs
.hword hid-., 0
.reloc .-2, R_AARCH64_ABS16, abs
.data
hid: .xword _start, soobj, .data.x-.
.word .data.x-., %pltpcrel(sofn), %gotpcrel(soobj)
.globl abs
.hidden abs
abs = 5
.section .tdata,"awT"
tls: .xword 1
.section .debug_str,"MS",@progbits,1
.asciz "abc"
.asciz "bc"
.section .debug_x,"",@progbits
.xword _start
.xword 0
.reloc .-8, R_AARCH64_TLS_DTPREL64, tls
.word .debug_str+4
""", A64_PROPERTY.format(2) + """.section .text.g,"axG",@progbits,g,comdat
g: ret
.section .debug_g,"G",@progbits,g,comdat
.xword g
.memtag tagged
.type tagged, %object
.data
.p2align 4
tagged: .zero 16
.size tagged, 16
.xword tagged+16
""", A64_SO + A64_PROPERTY.format(2)], [
        "1.o lib2.so --hash-style=both --package-metadata={} --build-id=0x12", "1.o 2.o lib2.so -pie -T t",
        "2.o -pie -z memtag-mode=sync --android-memtag-note --dynamic-linker=/x",
        "1.o lib2.so -shared --version-script=v -z nopack-relative-relocs -z rel --compress-debug-sections=zlib",
        "1.o lib2.so --compress-sections=.symtab=zlib -T w", "-r 2.o 2.o",
        "-shared 1.o lib2.so -o lib3.so", "-pie 2.o lib3.so"], {  # lib3.so has a .gnu.version_r.
            "lib2.ver": "V1 { sofn; }; V2 { soobj; } V1;", "v": "W1 { _start; }; W2 { far; } W1;",
            "t": "SECTIONS { .text 0x10000 : { *(.text) } .data 0x30000 : { *(.data) BYTE(1) SHORT(2) LONG(3) QUAD(_start) } .far 0x20000000 : { *(.far) } }",
            # .eh_frame_hdr needs 64-bit fields.
            "w": "SECTIONS { .eh_frame_hdr 0x10000 : { *(.eh_frame_hdr) } .far : { *(.far) } .eh_frame 0x900000000 : { *(.eh_frame) } .text : { *(.text) } }"}),
    "big-endian-debug": ([A64BE + ".globl _start\n_start: ret\n", DEBUG], [
        "1.o 2.o 2.o --debug-names -z muldefs", "1.o 2.o --debug-names --gdb-index --compress-debug-sections=zlib"]),
    "arm-big-endian": ([ARMBE + """.globl _start, ifn, far, thumb
.type ifn, %gnu_indirect_function
.type sofn, %function
.type far, %function
_start:
.fnstart
bl sofn
bl ifn
bl far
blx _start
.reloc ., R_ARM_ALU_PC_G0, thumb
add r0, pc, #4
.word soobj(GOT), 5
.fnend
.thumb
.thumb_func
ifn: bl far
.thumb_func
thumb: blx thumb
bl _start+4
.section .text.far,"ax",%progbits
.arm
far: bl ifn
.data
.word _start, soobj, ifn
""", DEBUG, ".globl sofn, soobj\n.type sofn, %function\nsofn: bx lr\n.data\n.type soobj, %object\nsoobj: .word 5\n.size soobj, 4\n"], [
        f"1.o lib2.so {o}{be8}" for o in ("", "-pie -z rela 2.o --compress-debug-sections=zlib")
        for be8 in ("", " --be8")]),
    # An extension of the third file lacks a version, the fourth one has unknown attributes, and the last one disagrees with
    # the first ones.
    "riscv-attributes": ([RV64 + ".globl _start\n_start: ret\n" + attributes("\4\20\5rv64i2p1_m2p0_c2p0_zcb1p0\0\6\0\16\2") + '.section .z,""\n.byte 1\n',
                          RV64 + '.section .a,""\n.byte 1\n' + attributes("\5rv64i2p0_a2p1_zve32f1p0_zvl32b1p0\0\6\1\10\2\16\1"),
                          RV64 + attributes("\4\20\5rv64i2p1_m2\0\16\0"),
                          RV64 + '.section .riscv.attributes,"",@0x70000003\n.p2align 2\n' + attributes("\1\0\40\7\41a\0\4\20\6\2\16\1", scope=2), RV64 + attributes("\4\40\10\3\16\3")],
        [f"{files} {o}" for files in ("1.o", "1.o 2.o", "2.o 1.o", "1.o 5.o", "5.o 2.o", "1.o 2.o 5.o 5.o", "3.o 1.o 3.o", "4.o 4.o 1.o") for o in ("", "--noinhibit-exec", "-r")] + [
            f"1.o 2.o {o}" for o in ("--gc-sections --print-gc-sections", "-Map=/dev/stdout", "-shared -s", "--compress-sections=.riscv*=zlib", "--oformat=binary", "--orphan-handling=warn -T some.lds", "-T phdrs.lds",
                                     "-Map=/dev/stdout -T file.lds", "-T drop.lds", "-T nonalloc.lds", "--emit-relocs --no-relax", "-r -T nonalloc.lds", "-r --unique")], {
            "some.lds": "SECTIONS { .text : { *(.text) } }", "drop.lds": "SECTIONS { /DISCARD/ : { *(.riscv.attributes) } }",
            "phdrs.lds": "PHDRS { p PT_LOAD; } SECTIONS { .text : { *(.text) } :p .riscv.attributes 0 : { *(.riscv.attributes) } }",
            "file.lds": "SECTIONS { .f 0 : { 1.o(.riscv.attributes) } .x 0 : { *(EXCLUDE_FILE(1.o 2.o) .riscv.attributes) } }",
            "nonalloc.lds": "SECTIONS { .n 0 : { *(.a .riscv.attributes .z) } }"}),
    # Architecture strings: malformed ones, extensions that imply others, and those that exclude each other
    "riscv-arch": ([RV64 + attributes(f"\5{arch}\0") for arch in RV_ARCHS], [
        f"{files} -e 0" for files in [f"{i}.o" for i in range(1, len(RV_ARCHS) + 1)] + [" ".join(f"{RV_ARCHS.index(arch) + 1}.o" for arch in archs) for archs in (("rv64e2p0_c2p0", "rv64i2p1_v1p0"), ("rv64i2p1_v1p0", "rv32i2p1_zca1p0"))]]),
    # The global pointer, and the order of small sections
    "riscv-small-data": ([RV + ".globl _start\n_start: ret\n.data\n.quad __global_pointer$, __bss_start, _edata, _end\n" + "".join(
        f'.section {name},"aw",@{type}\n.space {i + 1}\n' for i, (name, type) in enumerate(small)) for small in (
            ((".sdata", "progbits"), (".sbss", "nobits"), (".bss", "nobits"), (".lbss", "nobits"), (".sdata.x", "progbits"), (".sbss.y", "nobits")),
            ((".bss", "nobits"), (".data.x", "progbits")), ((".sbss", "nobits"),), ())], [
        f"{o} {n}.o" for n in range(1, 5) for o in ("-no-pie", "-pie", "-shared --unresolved-symbols=ignore-all", "-T small.lds")], {
        "small.lds": "SECTIONS { .text : { *(.text) } .data : { *(.data*) } .sdata : { *(.sdata.*) } .sbss : { *(.sbss) } }"}),
    "riscv-eh-frame": ([RV + '.globl _start\n.type pers,@function\npers: ret\n_start:\n.cfi_startproc\n.cfi_personality 0x1b, pers\nnop\n.cfi_def_cfa_offset 16\nret\n.cfi_endproc\n'
                        '.section .text.a,"ax"\n.cfi_startproc\nret\n.cfi_endproc\n.section .text.empty,"ax"\n.cfi_startproc\n.cfi_endproc\n'
                        # Differences that only the linker computes, one of which is 0
                        + "".join(f'.section .text.b{i},"ax"\nb{i}: nop\nm{i}: ret\ne{i}:\n.section .eh_frame,"a",@progbits\nc{i}: .word 16, 0\n.byte 1\n.asciz "zR"\n.byte 1, 124, 1, 1, 27, 12, 2, 0\n'
                                  f".word 20, .-c{i}\n.reloc ., R_RISCV_32_PCREL, b{i}\n.word 0\n.reloc ., R_RISCV_ADD32, {end}{i}\n.reloc ., R_RISCV_SUB32, b{i}\n.word 0\n.byte 0\n"
                                  f".reloc ., R_RISCV_SET6, m{i}\n.reloc ., R_RISCV_SUB6, b{i}\n.byte 0x40, 0, 0\n.word 0\n" for i, end in enumerate("eb")), ""], [
        f"{pic} 1.o {o}" for pic in A64_PIC for o in ("", "--gc-sections", "--icf=all", "-z rela")]),
    # Differences with a folded function, whose address counts even where it gets a tombstone
    "riscv-folded": ([RV + ".globl _start, f1, f2\n_start: ret\n" + "".join(f'.section .text.f{i},"ax"\nf{i}: li a0, 1\nret\n' for i in (1, 2)) + "".join(
        f'.section {name},""\n.word f2\n.reloc ., R_RISCV_ADD32, f2\n.reloc ., R_RISCV_SUB32, _start\n.word 0\n.reloc ., R_RISCV_SET_ULEB128, f2+4\n.reloc ., R_RISCV_SUB_ULEB128, f2\n.word 0\n'
        for name in (".debug_x", ".debug_line", ".other")), ""], ["1.o", "--icf=all 1.o", "--gc-sections 1.o", "--gc-sections --icf=all -u f2 1.o", "-r 1.o", "-r --gc-sections -e _start 1.o"]),
    # Files that cannot be linked with each other
    "riscv-flags": ([RV + ".globl _start\n_start: ret\n"], ["1.o", "1.o 1.o -b binary group", "-m elf64lriscv -b binary group", "-m elf64lriscv 1.o",
                    "-m elf_x86_64 1.o", "-m aarch64linux 1.o"]),
    "for-riscv": ([START], [f"1.o {o}" for o in ("--relax-gp", "-z zicfilp=unlabeled", "-z zicfiss=always", "-z zicfiss-report=error", "-m elf64lriscv")]),
    "riscv-not-for": ([RV + ".globl _start\n_start: ret\n"], [f"1.o {o}" for o in ("--execute-only", "--fix-cortex-a53-843419", "-z pac-plt", "-z force-bti", "-z bti-report=error",
                      "-z gcs=always", "-z cet-report=error", "-z mark-plt", "--branch-to-branch", "-O2")]),
    "debug-folded-pcrel": ([".globl _start\n_start: ret\n" + "".join(f'.section .text.f{i},"ax"\nf{i}: mov $1, %eax\nret\n.size f{i}, 6\n' for i in (1, 2)) + "".join(
        f'.section {name},""\n.long f2, f2 - ., f2@size\n.quad .text.f2 - ., f2 - .\n' for name in (".debug_x", ".debug_line", ".other")), ""], ["--threads=1 1.o", "--threads=1 --icf=all 1.o"]),
    # The thread pointer is 0.
    "tls-at-start": ([A64 + ".globl _start\n_start: add x0, x0, :tprel_lo12:t\n.section .tdata,\"awT\"\nt: .quad 1\n", ""], ["-T low.lds 1.o"],
                     {"low.lds": "SECTIONS { .tdata 0x10 : { *(.tdata) } .text 0x1000 : { *(.text) } }"}),
    "entry-tls": (['.globl _start, e\n_start: ret\n.quad e@tpoff\n.section .tdata,"awT",@progbits\n.quad 1\ne: .quad 2\n', ""], ["-e e 1.o", "-pie -e e 1.o"]),
    # Pairs that can be relaxed, only in part or not at all: other registers, a gap, an addend, a lone load
    "aarch64-relax": ([A64_DEFS + "".join(f'.section .text.r{i},"ax"\n' + code for i, code in enumerate((
        "adrp x1, :got:hid\nldr x1, [x1, :got_lo12:hid]\nadrp x2, :got:hid\nldr x2, [x2, :got_lo12:hid]\n",
        "adrp x1, :got:hid\nldr x1, [x1, :got_lo12:hid]\nadrp x2, :got:hid\nnop\nldr x2, [x2, :got_lo12:hid]\n",
        "adrp x1, :got:hid\nldr x1, [x1, :got_lo12:hid]\nldr x2, [x3, :got_lo12:hid]\n",
        "adrp x1, :got:hid\nldr x2, [x1, :got_lo12:hid]\nadrp x1, :got:loc\nldr x1, [x1, :got_lo12:loc]\n",
        "adrp x1, :got:hid+8\nldr x1, [x1, :got_lo12:hid+8]\n", "adrp x1, :got:hid\nldr x1, [x1, :got_lo12:loc]\n",
        "adrp x1, :got:far\nldr x1, [x1, :got_lo12:far]\nadrp x1, far\nadd x1, x1, :lo12:far\n",
        "adrp x1, hid\nadd x2, x1, :lo12:hid\nadrp x1, hid\nadd w1, w1, :lo12:hid\nadrp x1, hid\nadd x1, x1, :lo12:loc\n",
        "adrp x1, hid\n.reloc ., R_AARCH64_NONE\nadd x1, x1, :lo12:hid\n", "adrp x1, hid\n",
        "adrp x1, :got:hid\n.reloc ., R_AARCH64_NONE, loc\nldr x1, [x1, :got_lo12:hid]\n"))) +
        '.section .far,"aw"\nfar: .quad 1\n', ""], [
        f"{pic} 1.o {o}" for pic in A64_PIC for o in ("", "--no-relax", "--section-start=.far=0x4000000", "--section-start=.far=0x180000000")]),
    # Values that are out of range or not aligned
    "aarch64-range": ([A64_DEFS + "".join(refs.format("big+1") for refs in [*A64_REFS.values()][1:-1]) + "".join(
        refs.format("tbig+1") for refs in A64_TLS_REFS.values()) + '.section .tbss,"awT",%nobits\n.zero 0x1000000\n.globl tbig\n.hidden tbig\ntbig: .zero 8\n' +
        '.section .big,"aw",%nobits\n.globl big\n.hidden big\nbig: .quad 0\n', ""], [
        f"-pie 1.o {o} --error-limit=0" for o in ("", "--section-start=.big=0x4000000", "--noinhibit-exec --section-start=.big=0x4000000")]),
    "aarch64-variant-pcs": ([A64_DEFS + ".variant_pcs glob\n.variant_pcs loc\n.variant_pcs und\nbl glob\nbl sofn\nbl und\n",
                             A64_SO + ".variant_pcs sofn\n", ".globl glob\nglob: ret\n", ".variant_pcs glob\nbl glob\n"], [
        f"{pic} {o} {files}" for pic in ("-pie", "-shared") for o in ("", "--unresolved-symbols=ignore-all") for files in (
            "1.o", "1.o 2.o", "2.o 1.o", "1.o --defsym x=0", "3.o 4.o", "4.o 3.o", "4.o", "4.o 2.o")]),
    "aarch64-plt": ([A64_DEFS + "bl sofn\nbl ifn\nadrp x0, sofn\nbl glob\nadrp x1, ifn\n.data\n.quad ifn, lifn, sofn\n", A64_SO], [
        f"{pic} 1.o lib2.so {o}" for pic in A64_PIC for o in ("", "-z now", "--emit-relocs", "--pack-dyn-relocs=none", "-z separate-code",
                                                            "--hash-style=both --build-id", "-z separate-loadable-segments")]),
    "aarch64-xo": ([A64 + ".globl _start\n_start: ret\n"] + [f'.section .{name},"{flags}",%progbits,unique,1\nret\n' for name, flags in (
        ("text", "axy"), ("foo", "axy"), ("foo", "ax"), ("bar", "axy"))] + [".globl _start\n.section .text.x,\"axy\"\n_start: bl sofn\n"], [
        f"{o} {files}" for o in ("", "--xosegment", "--xosegment --no-rosegment", "--no-rosegment", "--xosegment -z separate-code", "-z separate-code", "-N")
        for files in ("1.o 2.o", "1.o 3.o 4.o", "1.o 3.o", "1.o 4.o 3.o 5.o", "6.o --unresolved-symbols=ignore-all -shared")] + ["-r 1.o 3.o 4.o"]),
    # Branches to jumps, also in the middle of a section, through more than one, in a circle and to what may be preempted
    "aarch64-jumps": ([A64_DEFS + "bl j1\nb j2\nbl j3+4\nbl circle\nbl jso\nbl jund\n.word %pltpcrel(j1)\n.word %pltpcrel(j2+4)\nbl .text.j\nbl .text.j+4\nb.eq j1\n"
                       '.section .text.j,"ax"\n.globl j1, j2, j3\n.hidden j1, j2, j3\nj1: b glob\nj2: b j1\nj3: nop\nb hid\n'
                       "circle: b circle\njso: b sofn\njund: b weakund\n", A64_SO], [
        f"{pic} {o} 1.o lib2.so" for pic in A64_PIC[:4] for o in ("--branch-to-branch", "-O2", "-O2 --gc-sections --icf=all")]),
    # All loads of x from the GOT are relaxed, also those after a branch that goes elsewhere than its relocation says
    "aarch64-redirected-got": ([A64 + ".globl _start, x\n.hidden x\n_start:\n" + "adrp x0, :got:x\nldr x0, [x0, :got_lo12:x]\nbl j\n" * 3 +
                                '.section .text.j,"ax"\nj: b k\n.section .text.k,"ax"\nk: ret\n.data\nx: .quad 0\n'], ["-pie --branch-to-branch 1.o", "-pie 1.o"]),
    # A redirected branch that is out of range refers to a symbol of another file.
    "aarch64-far-jumps": ([A64 + ".globl _start\n_start: ret\n.data\n.word %pltpcrel(j1)\n.word %pltpcrel(j2)\n",
                           '.globl j1, j2, far\nj1: b .text.far\nj2: b far\n.section .text.far,"ax"\nfar: ret\n'],
        [f"--branch-to-branch -T t 1.o 2.o --threads=1 {o}" for o in ("", "--noinhibit-exec")], {"t": FAR_SCRIPT}),
    "far-jumps": ([START + ".data\n.long j1@plt-.\n.long j2@plt-.\n",
                   '.globl j1, j2, far\nj1: jmp .text.far\nj2: jmp far\n.section .text.far,"ax"\nfar: ret\n'],
        [f"--branch-to-branch -T t 1.o 2.o --threads=1 {o}" for o in ("", "--noinhibit-exec")], {"t": FAR_SCRIPT}),
    # Range extension thunks. Scripts put the code far apart, so that the files stay small.
    "aarch64-thunk": ([
        A64_DEFS + "".join(f"bl {to}\nb {to}\n.word %pltpcrel({to})\n" for to in (
        "far", "far+4", "far2", ".text.far", ".text.far+4", "far_alias", "sofn", "ifn", "weakund", "folded1", "folded2", "jump")) +
        '.section .rodata,"a"\n.quad 1\n.section .text.far,"ax"\nfar_local: nop\nbl far_local\nbl glob\nbl _start\nbl sofn\n', A64 +
        '.section .text.far2,"ax"\n.globl far, far2, far_alias, folded1, folded2, jump\n.hidden far, far_alias, folded1, folded2, jump\nfar: far_alias: nop\nbl _start\nfar2: bl far\nbl glob\n'
        '.section .text.f1,"ax"\nfolded1: mov x0, 1\nret\n.section .text.f2,"ax"\nfolded2: mov x0, 1\nret\n.section .text.jump,"ax"\njump: b _start\n', A64_SO], [
        f"{pic} {o} -T t 1.o 2.o lib2.so" for pic in A64_PIC[:4] for o in ("", "--pic-veneer", "-s", "--branch-to-branch", "--icf=all -Map=-", "--gc-sections")] + [
        "--emit-relocs -T t 1.o 2.o lib2.so", "-pie --emit-relocs -T t 1.o 2.o lib2.so", "-T t 1.o 2.o -Map=-", "-T sizes 1.o 2.o lib2.so"],
        {"t": THUNK_SCRIPT.format("0x10000000"), "sizes": THUNK_SCRIPT.format("0x10000000") + "syms = SIZEOF(.symtab) + SIZEOF(.strtab);\n"}),
    # Distances near the limit: some thunks become long, and some branches need one, because of others.
    "aarch64-thunk-limit": ([A64_FAR + ".globl _start\n_start:\n" + "".join(f"bl f{i}\nbl g{i}\n" for i in range(8)) + "".join(
        f'.section .text.far,"ax"\nf{i}: bl _start\nbl _start+{4 * i}\nbl a{i}\ng{i}: nop\n.section .text.a,"ax"\na{i}: bl g{i}\nbl f{7 - i}\n' for i in range(8))],
        [f"{o} -T t{n} 1.o" for o in ("", "-pie") for n in range(12)],
        {f"t{n}": THUNK_SCRIPT.format(hex(0x8010000 + offset)) for n, offset in enumerate((-256, -160, -128, -96, -64, -32, 0, 4, 32, 64, 128, 256))}),
    # Long thunks need a BTI instruction at their destination, and get one right before it if there is none.
    "aarch64-thunk-bti": ([A64_FAR + ".globl _start\n_start:\n" + "".join(f"bl f{i}\nbl f{i}+4\nb f{i}\n" for i in range(5)) + "bl ifn\nbl end\n" + "".join(
        f'.section .text.far.{i},"ax"\nf{i}: {code}\nnop\nret\n' for i, code in enumerate(("bti c", "nop", "paciasp", "bti j", "ret"))) +
        '.section .text.far.end,"ax"\nend:\n.type ifn,%gnu_indirect_function\nifn: ret\n' + PROPERTY.replace("0xc0000002,4,3", "0xc0000000,4,1")],
        [f"{o} -T t{n} 1.o" for o in ("", "-pie", "--pic-veneer --icf=all", "-Map=-") for n in range(3)],
        {f"t{n}": THUNK_SCRIPT.format(to) for n, to in enumerate(("0x8010000", "0x800ffd0", "0x10000000"))}),
    # Each page ends with the start of the erratum's sequence. The third one loads from the GOT, the fourth has data in the middle.
    "aarch64-erratum": ([A64_FAR + ".globl _start, d\n_start: bl far\n.balign 4096\n" + "".join(f".space {gap}\n{code}\n" for gap, code in (
        (4088, "adrp x0, d\nldr x1, [x1]\nldr x0, [x0, :lo12:d]"), (4076, "adrp x0, d\nstr x1, [x1]\nnop\nldr x0, [x0]"),
        (4080, "adrp x0, d\nstr x1, [x1]\nadrp x0, :got:d\nldr x0, [x0, :got_lo12:d]\nadrp x2, :got:d\nldr x2, [x2, :got_lo12:d]"),
        (4072, "adrp x0, d\nldr x1, [x1]\n.word 0\nldr x0, [x0]"), (4080, "adrp x0, :gottprel:t\nldr x1, [x1]\nldr x0, [x0, :gottprel_lo12:t]"))) +
        "".join(f'.section .text.f{i},"ax"\n.space 4088\nadrp x0, d\nldr x1, [x1]\nldr x0, [x0, :lo12:d]\nret\n' for i in range(2)) +
        '.section .text.far,"ax"\nfar: bl _start\n.data\nd: .quad 1\n.section .tdata,"awT"\nt: .quad 1\n', A64_SO], [
        f"--fix-cortex-a53-843419 {o} 1.o" for o in ("-verbose", "-pie", "-no-pie --no-relax", "--icf=all -Map=-", "--emit-relocs", "-s", "-r", "--gc-sections", "-T near", "-T far -Map=-", "-T far -pie --emit-relocs")],
        {"near": THUNK_SCRIPT.format("0x40000"), "far": THUNK_SCRIPT.format("0x8010000")}),
    "aarch64-thunk-overlay": ([A64_FAR + ".globl _start\n_start: bl far\n" + "".join(f'.section .text.o{i},"ax"\nbl far\nbl _start\n' for i in range(3)) + '.section .text.far,"ax"\nfar: bl _start\n'],
        ["-T t 1.o", "-pie -T t 1.o"], {"t": "SECTIONS { .text 0x10000 : { *(.text) } OVERLAY 0x20000 : { .o0 { *(.text.o0) } .o1 { *(.text.o1) } .o2 { *(.text.o2) } } .rodata : { *(.rodata) } .far 0x10000000 : { *(.text.far) } }"}),
    "aarch64-thunk-xo": ([A64_FAR + '.section .text.xo,"axy"\n.globl _start\n_start: bl far\nb far\n.section .text.far,"axy"\nfar: bl _start\n'],
        [f"{o} -T t 1.o" for o in ("", "-pie", "--pic-veneer")], {"t": "SECTIONS { .text 0x10000 : { *(.text.xo) } .rodata : { *(.rodata) } .far 0x10000000 : { *(.text.far) } }"}),
    # Not even a thunk reaches these.
    "aarch64-thunk-range": ([A64_FAR + ".globl _start\n_start: bl far\nb far+4\n.word %pltpcrel(far)\n" + '.section .text.far,"ax"\nfar: bl _start\n.data\n.word %pltpcrel(far)\n'],
        [f"--threads=1 {o} -T t 1.o" for o in ("", "-pie")], {"t": THUNK_SCRIPT.format("0x200000000")}),
    # So many different strings that the hash tables grow. With the last string of 2.o, which has no end, they keep lld's order.
    "many-strings": ([many_strings(0), '.section .debug_str,"MS",@progbits,1\n.ascii "a"\n', many_strings(75000)],
        ["1.o 3.o -z muldefs", "3.o 1.o -z muldefs", "-O2 1.o 3.o -z muldefs", "2.o 1.o 3.o -z muldefs --noinhibit-exec"]),
    # The names are those after --wrap: __real_foo is gone, and in 2.o foo is, too.
    "wrap-call-graph": ([START + "".join(DEFINE.format(*names) for names in (("a", "foo"), ("z", "__real_foo"), ("foo", "a"), ("__wrap_foo", "z"))),
        START + "".join(DEFINE.format(*names) for names in (("a", "foo"), ("z", "a"), ("foo", "a"), ("__wrap_foo", "z")))],
        [f"--wrap=foo --call-graph-ordering-file=calls {i}.o" for i in (1, 2)], {"calls": "z foo 9\na __wrap_foo 5\n__real_foo a 3\n"}),
    # Several names differ from the reference only in case. ld.lld suggests the first one in a DenseMap.
    "spelling": ([START + "call abcdef\n" + "".join(f"{n}: nop\n" for n in "AbcDeF abcDeF abCdEF aBCdeF aBCdEf ABcDef".split())], ["1.o"]),
    # Definitions in 6.o dismiss three backward references. 1.o gives their symbols ids that differ by 64, which is the
    # size of a small hash table, so that they have consecutive places in it.
    "dismissed-backrefs": (["".join(f".weak f{i}\n.quad f{i}\n" for i in range(129)), *(functions(f"f{i}") for i in (0, 64, 128)),
        START + ".quad f0, f64, f128\n", functions("f0", "f64", "f128")],
        ["--threads=1 --warn-backrefs 1.o --start-lib 2.o 3.o 4.o --end-lib 5.o" + o for o in ("", " --start-lib 6.o --end-lib")]),
    # The first pass finds the kept function just in reach. A thunk before it in its output section moves it.
    "aarch64-thunk-folded": ([A64_FAR + '.globl _start, near2, far\n_start: bl near2\nbl local2\n.section .text.first,"ax"\nbl far\n.section .text.near1,"ax"\nmov x0, 1\nret\n'
        '.section .text.near2,"ax"\nnear2: local2: mov x0, 1\nret\n.data\nfar: .long 0\n'],
        [f"--icf=all {o} -T t 1.o" for o in ("", "-pie")],
        {"t": "SECTIONS { .text 0x10000 : { *(.text) } .rodata : { *(.rodata) } .near 0x800fff8 : { *(.text.first) *(.text.near*) } .data 0x20000000 : { *(.data) } }"}),
    # Landing pads move the code of later files, also if .text starts at an address that is not aligned.
    "aarch64-thunk-move": ([A64 + ".globl _start\n_start: bl far\n", A64 + ".globl f1, f2\n" + "".join(
        f'.section .text.x{i},"ax"\n.p2align {i + 2}\nf{i}: nop\nret\n' for i in range(4)),
        A64 + 'bl f1\n.p2align 4\nlast: ret\n.section code,"awx"\n.globl far, last\nfar: bl f1\nbl f2\nbl last\n'],
        [f"-z force-bti -Ttext={text} --section-start=code=0x20000000 {o} 1.o 2.o 3.o" for text in ("0x300000", "0x300004") for o in ("", "-pie")]),
    # Code that goes over more than 128 MiB, in sections without contents. After the first pass, x and y move away. Then:
    # 1. The first branch reaches no section of thunks and gets a new one, which only the first of the next two reaches.
    # 2. The last calls of x are at the limit for a section with two thunks.
    "aarch64-thunk-shared": ([A64 + ".globl _start, x, y, z\n" + "".join(f'.section .text.{i},"ax"{text}\n' for i, text in enumerate(texts)) +
        '.section .grow,"ax"\n_start: bl z\n.section .x,"ax"\nx: nop\ny: ret\n.data\nz: .long 0\n' for texts in (
        ("\nbl x", ",@nobits\n.space 0x100000", ",@nobits\n.space 0x7effffc", "\nbl x\nbl x", ",@nobits\n.space 0x1000000", "\nbl z\nbl y"),
        ("\nbl z\nbl x", ",@nobits\n.space 0x7ffffc0", "\n" + "bl x\n" * 24, ",@nobits\n.space 0x1000000", "\nbl z"))] + [A64],
        [f"{o} -T t{n} {n}.o" for o in ("", "-pie") for n in (1, 2)],
        {f"t{n}": "SECTIONS { .grow 0x10000 (NOLOAD) : { *(.grow) } .text 0xe000000 (NOLOAD) : { *(.text.*) } "
         f".x (SIZEOF(.grow) > 4 ? 0x40000000 : {x}) (NOLOAD) : {{ *(.x) }} .data 0x60000000 : {{ *(.data) }} }}" for n, x in ((1, "0x12000000"), (2, "0x16800000"))}),
    # Small outputs in which one branch goes far beyond the sections
    "aarch64-far-branch": ([A64 + f".globl _start, g\n_start: {text}\n.section .text.g,\"ax\"\ng: nop\nl: ret\n" for text in (
        "bl g+0x10000000", "b l-0x9000000", "bl far\n.globl far\n.set far, g+0x9000000", "bl far\nbl far\n.globl far\n.set far, g-0x9000000",
        "nop\n.reloc _start, R_AARCH64_CALL26, far\n.set far, g+0x9000000", "bl abs")] + [A64 + ".globl abs\nabs = 0x20000000\n"],
        [f"{o} {i}.o" for o in ("", "-pie") for i in range(1, 6)] + [
        f"{o} 6.o" for o in ("--defsym abs=0x20000000", "-pie --defsym abs=g+0x9000000", "-T t", "7.o", "-pie 7.o")], {"t": "SECTIONS { .text : { *(.text*) } abs = . + 0x10000000; }"}),
    # Types that are only for code, against local and global symbols, also in the FDE of a dropped function
    "eh-frame-types": ([START + "l: ret\n" + '.section .text.dead,"ax"\ndead: ret\n.section .eh_frame,"a",@unwind\nc: .long 16, 0\n.byte 1\n.asciz "zR"\n.byte 1, 1, 30, 1, 27, 0, 0, 0\n' +
        "".join(f".long 24, . - c, {function} - ., 1, 0\n.reloc ., R_X86_64_{kind}, {symbol}\n.quad 0\n" for function, kind, symbol in (
            ("l", "PC32", "l"), ("l", "PLT32", "l"), ("l", "GOTPCREL", "_start"), ("dead", "TPOFF32", "l"))), START],
        ["1.o", "1.o --gc-sections", "1.o --icf=all --emit-relocs", "1.o -r", "1.o --noinhibit-exec"]),
    # What the output has if files lack a property, which files those are, and the PLT. The shared library lib2.so has all.
    "aarch64-features": ([A64_DEFS + "bl sofn\nbl ifn\nadrp x0, sofn\n.data\n.quad ifn\n"] + [A64_PROPERTY.format(bits) for bits in (7, 1, 4)] + [A64_SO + A64_PROPERTY.format(7)], [
        *(f"{o} {f}" for o in ("-z force-bti", "-z pac-plt", "-z pac-plt -z force-bti", "-z pac-plt -z nopac-plt", "-z gcs=always", "-z gcs=never", "-z gcs=never -z gcs=implicit",
                               "-z bti-report=warning", "-z bti-report=error -z force-bti", "-z bti-report=none -z force-bti", "-z gcs-report=error", "-z gcs-report=error -z gcs=always",
                               "-z gcs-report-dynamic=error -z gcs=always", "-z gcs-report=warning -z gcs-report-dynamic=none -z gcs=always", "-z pauth-report=error", "-z force-ibt", "-z shstk")
          for f in ("1.o lib2.so", "-shared 2.o 3.o 4.o lib.so", "2.o 4.o lib.so --as-needed lib2.so --defsym _start=0")),
        "-z cet-report=warning 1.o lib2.so", "-m aarch64linux -z gcs=always -b binary group", "-z gcs-report=warning -z gcs-report=x -z bti-report=y 1.o lib2.so",
        "-z gcs=x -z start-stop-visibility=y -z gcs-report-dynamic -z cet-report=z --noinhibit-exec 1.o lib2.so"]),
    "bsd-archive": ([START + "call f2\ncall f3\ncall f4\n", *map(functions, ("f2", "f3", "f4"))], [
        "1.o bsd.a --trace -Map=-", "1.o --whole-archive bsd.a -Map=-", "1.o malformed.a"]),
    # Sections of the linker that are not needed, but referred to
    "unneeded-section": ([START], [f"{o} t 1.o" for o in ("", "-pie -Map=-", "-shared -z norelro")], {
        "t": "a = ADDR(.bss); b = ADDR(.got); c = SIZEOF(.got.plt); d = ALIGNOF(.got); e = ADDR(.rela.dyn); f = ALIGNOF(.plt); g = LOADADDR(.bss.rel.ro);"}),
    # GOT loads of symbols that the linker defines after the scan
    "linker-got": (["".join(f"mov {s}@gotpcrel(%rip), %rax\n" for s in ("_DYNAMIC", "__init_array_start", "__start_sec", "_end")) + '.section sec,"a"\n.quad 0\n',
                    ".weak _DYNAMIC\nmov _DYNAMIC@gotpcrel(%rip), %rax\n"], ["-shared 1.o", "-shared 2.o", "-pie 1.o 2.o", "-shared 1.o 2.o -Bsymbolic --emit-relocs"]),
    "aarch64-execute-only": ([A64 + '.globl _start\n_start: bl g\n.section .rodata.a,"a"\n.quad 1\n', '.globl g\ng: ret\n.section .text.xo,"axy"\nret\n.section .rodata.s,"aMS",@progbits,1\n.asciz "s"\n.comm common,8\n'], [
        f"{o} {t}" for o in ("--execute-only", "--execute-only --no-execute-only", "-z execute-only-report=warning", "--execute-only -z execute-only-report=error", "--execute-only --no-rosegment",
                             "--execute-only -N", "--execute-only -r", "--execute-only --xosegment --noinhibit-exec")
        for t in ("1.o 2.o", "-T mixed.t 1.o 2.o", "-T sorted.t 1.o 2.o")],
        {"mixed.t": "SECTIONS { .text : { *(.text .text.*) *(.rodata.*) *(COMMON) } }", "sorted.t": "SECTIONS { .rodata : { *(.rodata.*) } .text : { *(.text) } .xo : { *(.text.xo) } }"}),
    # Options for AArch64 only
    "for-aarch64": ([START], [f"1.o {o}" for o in (
        "--execute-only -z pac-plt -z force-bti -z pauth-report=error -z gcs-report=warning", "-z gcs=never -z execute-only-report=error -z gcs-report-dynamic=error -shared -pie")]),
    "aarch64-emulation": ([A64 + ".globl _start\n_start: ret\n"], [
        "1.o -m aarch64linux", "1.o -m aarch64elf", "1.o -m elf_x86_64", "-m aarch64linux -EL 1.o",
        "1.o -M", "1.o --image-base=0x100000", "1.o -z max-page-size=4096", "1.o -z max-page-size=16384 -z relro"]),
    # A size of the description, and the property
    **{"property-" + name: ([START + f'.section .note.gnu.property,"a",@note\n.p2align {align}\n.long 4,{size},5\n.asciz "GNU"\n.long {words}\n', ""],
                            ["1.o", "1.o -r", "-pie 1.o"]) for name, align, size, words in (
        ("size", 2, 17, "0xc0000002,4,3,0"), ("data", 3, 16, "0xc0000002,9,3,0"), ("empty", 3, 8, "0xc0000002,0"),
        ("unpadded", 2, 12, "0xc0000002,4,3"), ("other", 3, 16, "0xc0000009,4,3,0"), ("two", 3, 32, "0xc0000002,4,1,0,0xc0000002,4,2,0"),
        ("header", 3, 4, "0xc0000002,0"))},
    "bsymbolic-ifunc": ([START + ".globl f, g\n.type f,@gnu_indirect_function\n.type g,@function\nf: ret\ng: call f@plt\ncall g@plt\n"], [
        f"-shared {o} 1.o" for o in ("-Bsymbolic", "-Bsymbolic-functions", "-Bsymbolic-non-weak-functions", "-Bsymbolic-non-weak")]),
    "discard-dynsym": ([START + "mov und@gotpcrel(%rip), %rax\ncall und@plt\n.globl g\ng: ret\n.data\n.quad _start, und\n"], [
        f"-shared 1.o -T d --hash-style={style}" for style in ("gnu", "sysv", "both")], {"d": "SECTIONS { /DISCARD/ : { *(.dynsym) } }"}),
    "trace": ([START + "call a\n" + WEAK.format("a"), WEAK.format("a") + ".data\n.quad a\n", ".globl a\na: ret\n"], [
        "-y a 1.o 2.o", "-y a 1.o 2.o 3.o", "-y a lib2.so 1.o 2.o", "-y a --start-lib 3.o --end-lib 1.o",
        "-y _start --gc-sections -e a -y a 1.o 2.o", "-y a --start-lib 3.o", "-y a --as-needed lib2.so 3.o"]),
    # A relocation of type NONE is a reference.
    "gc-none": ([START + ".reloc ., R_X86_64_NONE, .text.kept\n.reloc ., R_X86_64_NONE, shared\n.reloc ., R_X86_64_NONE, global\n"
                 '.section .text.kept,"ax"\nnop\n.section .text.global,"ax"\n.globl global\nglobal: nop\n.section .text.dropped,"ax"\nret\n',
                 ".globl shared\nshared: ret\n"],
                [f"--gc-sections --print-gc-sections --as-needed 1.o lib2.so {o}" for o in ("", "-pie", "--emit-relocs")]),
    # Relaxed GOT loads whose symbols turn out to be too far away, and the addresses of a kernel
    "far-got": ([START + """movq foo@GOTPCREL(%rip), %rax
movq loc@GOTPCREL(%rip), %rax
movq loc2@GOTPCREL(%rip), %rax
call *hid@GOTPCREL(%rip)
testq %rax, foo@GOTPCREL(%rip)
cmpq loc@GOTPCREL(%rip), %rax
movq undef@GOTPCREL(%rip), %rax
addq _start@GOTPCREL(%rip), %rax
pushq near@GOTPCREL(%rip)
.weak undef
.globl foo, hid
.hidden hid
.section .text2,"ax"
near: movq loc@GOTPCREL(%rip), %rax
movq _start@GOTPCREL(%rip), %rax
.section .got,"aw"
.quad 77, foo
.data
foo: loc: .quad foo, loc2
loc2: hid: .quad 0
""", START + """.type ifn,@gnu_indirect_function
.weak weak
mov $g, %rdi
movabs $g+8, %rax
mov g(%rip), %eax
call ifn
mov $weak, %eax
mov $abs, %rax
mov $__ehdr_start, %rax
mov $_end, %rax
mov %fs:t@tpoff, %eax
ifn: ret
.cfi_startproc
nop
.cfi_endproc
.section .rodata.str1.1,"aMS",@progbits,1
.Lstr: .asciz "abc"
m: .asciz "bc"
.data
.globl g, abs
g: .quad g, m, ifn, weak, abs, _end, .Lstr+1, .data+4, .rodata.str1.1+4
.section .tdata,"awT",@progbits
t: .quad g
abs = 0xffffffff80000010
.section .debug_info
.quad g, .Lstr
""", ""], [f"{pic} 1.o --section-start=.data=0x100000000{o}" for pic in ("--image-base=0x1000", "-pie", "-shared -Bsymbolic") for o in (
        " -Ttext=0x10000 --section-start=.text2=0x11000 --section-start=.got=0x20000", " -Ttext=0x10000 --section-start=.text2=0x11000 --section-start=.got=0x20000 -z nopack-relative-relocs", " --pack-dyn-relocs=android -z nopack-relative-relocs")] + [
        f"2.o --image-base={base}{o}" for base in ("0xffffffff80000000", "0xffff800080000000") for o in ("", " -pie", " --emit-relocs -Map=-")]),
    # Symbols in sections that are not in the output
    "dropped-sections": ([START + """nop
.cfi_startproc
nop
.cfi_endproc
.section .eh_frame,"a",@unwind
le: .long 12, 0
le2: .long 1, 2
.globl ge
ge:
.section .debug_str,"MS",@progbits,1
.asciz "abc"
.asciz "x"
.ascii "abc"
.globl gs
gs: ls: .asciz "def"
.section .debug_w,"MS",@progbits,2
.short 1,0,1,1
lw: .short 0
.section .debug_c,"M",@progbits,4
.long 1,2
.short 1
lc: .short 5
.section .debug_info,"",@progbits
.long 2
li: .long 3
"""], [f"1.o --discard-none{o}" for o in ("", " -S", " -S -O0", " -T t -Map=-", " -T t -S -shared", " -T t --emit-relocs")] + ["1.o -T t --gc-sections -shared"],
        {"t": "SECTIONS { .text : { *(.text) } /DISCARD/ : { *(.eh_frame*) } }"}),
    # Offsets at and past the end of merge sections
    "merge-ends": ([START + '.data\n.quad .foo+8, .rodata.str1.1+4\n.section .foo,"aM",@progbits,8\n.quad 0\n'
                    '.section .rodata.str1.1,"aMS",@progbits,1\n.asciz "abc"\n',
                    '.data\n.quad .foo+9\n.section .foo,"aM",@progbits,8\n.quad 0\n', ""],
                   [f"{i}.o {o}" for i in (1, 2) for o in ("", "-r", "--emit-relocs -shared", "-r --noinhibit-exec")]),
    # The dynamic linker resolves references to ifuncs in place
    # Tags for global variables: loc is smaller than 8 granules, far is not; mixed has no tag in the second file.
    "memtag": ([A64 + "".join(f".memtag {n}\n.type {n},@object\n" for n in ("loc", "far", "hid", "mixed", "gone")) + """.globl _start, far, hid, mixed
.hidden hid
_start: ret
.irp s, far, hid, loc, mixed
adrp x0, :got:\\s
ldr x0, [x0, :got_lo12:\\s]
.endr
.data
.p2align 4
loc: .zero 16
.size loc, 16
far: .zero 128
.size far, 128
mixed: .zero 16
.size mixed, 16
.quad loc, loc-1, loc+16, hid+255, hid+256, mixed, plain
plain: .quad plain+100
.section .data.gone,"aw"
.p2align 4
gone: .zero 16
.size gone, 16
.bss
.p2align 4
.zero 160
hid: .zero 256
.size hid, 256
""", ".data\n.quad mixed, hid, far\n.memtag hid\n.type hid,@object\n.memtag far\n.type far,@object\n", ""], [
        f"{o} {z} 1.o 2.o" for z in ("-z memtag-mode=sync", "-z memtag-mode=async -z memtag-heap -z memtag-stack --android-memtag-note")
        for o in ("-shared -z rela", "-shared --pack-dyn-relocs=none", "-pie --dynamic-linker=/x --gc-sections", "-static", "-shared --apply-dynamic-relocs")] + [
        "-shared --android-memtag-note -z memtag-heap -z memtag-stack 1.o", "-shared -z memtag-mode=x 1.o", "-r 1.o"]),
    "ifunc-noplt": ([START + """.type ifn,@gnu_indirect_function
.type hid,@gnu_indirect_function
.type loc,@gnu_indirect_function
.type und,@gnu_indirect_function
.type lib,@gnu_indirect_function
.weak und
.globl ifn, hid
.hidden hid
call loc
call ifn
call hid
call und
call lib
mov ifn@GOTPCREL(%rip), %rax
mov loc@GOTPCREL(%rip), %rax
mov $ifn, %eax
nop
ifn: ret
hid: ret
loc: ret
.data
.quad ifn, loc, hid, f
.long ifn-.
.section .debug_x
.quad ifn, loc
.text
.globl f
f: .cfi_startproc
nop
.cfi_endproc
""", ".globl lib\n.type lib,@gnu_indirect_function\nlib: ret\n"], [f"1.o {o}" for o in (
        "2.o -z ifunc-noplt", "2.o -z ifunc-noplt -r", *(f"{o} -z ifunc-noplt -z notext" for o in (
            "2.o", "2.o -pie", "2.o -shared", "lib2.so", "lib2.so -pie", "lib2.so --gc-sections --icf=all", "2.o -shared -Bsymbolic",
            "2.o -shared --pack-dyn-relocs=relr", "2.o -r", "lib2.so -z nocombreloc", "lib2.so --hash-style=sysv")))]),
    # Undefined ifunc symbols
    "undefined-ifunc": ([START + ".type u,@gnu_indirect_function\n.weak u\ncall u\nmov u@GOTPCREL(%rip), %rax\n.data\n.quad u\n",
                         ".globl u\nu: ret\n"], [f"1.o {o}" for o in ("-shared", "2.o", "lib2.so", "lib2.so -pie", "-r")]),
    # Section types that lld does not know
    "section-types": ([START + "".join(f'.section {name},"{flags}",@{type}\n.quad 0\n' for name, flags, type in (
        ("s1", "a", 0x60000005), ("s2", "", 0x80000005), ("s3", "", 0xffffffff), (".shstrtab", "", 0x60000000))),
        '.section s1,"a",@0x60000005\n.quad 0\n.section s2,"",@0x80000006\n.quad 0\n.section s3,"",@progbits\n.quad 0\n',
        START + '.section s4,"",@0x13\n.quad 0\n.section s5,"a",@0x80000000\n.quad 0\n.section s6,"",@0xa0\n.quad 0\n',
        ""], ["1.o", "1.o 2.o", "2.o 3.o", *(f"3.o {o}" for o in ("", "--no-warn-mismatch", "--noinhibit-exec", "-r --no-warn-mismatch"))]),
    # .eh_frame_hdr with 64-bit fields
    "far-eh-frame": ([START + ".cfi_startproc\nnop\n.cfi_endproc\n" + "".join(
        f'.section .text.{i},"ax"\n.cfi_startproc\n{code}\n.cfi_endproc\n' for i, code in enumerate(("", "nop", "ret")))], [f"1.o --section-start=.text{o}" for o in (
            "=0x200000000", "=0x200000000 -pie", ".1=0x200000000", ".1=0x200000000 --section-start=.text.0=0x10000 -shared",
            "=0xffffffff80300000 --image-base=0xffffffff80200000")]),
    # Files without headers
    "oformat-binary": ([START + """.type ifn,@gnu_indirect_function
mov $ifn, %eax
mov $__ehdr_start, %eax
ifn: ret
.section .rodata.str1.1,"aMS",@progbits,1
.asciz "abc"
.data
.quad .bss, ifn
.bss
.zero 100
.section .debug_info
.quad ifn
""", ".bss\n.zero 9\n"], [f"1.o --oformat=binary{o}" for o in (
        "", " --build-id", " --emit-relocs -N", " -T t -Map=-", " -Ttext=0x100 --image-base=0x100", " --oformat elf-foo", " --oformat x",
        " --compress-debug-sections=zlib --gdb-index -z separate-code --print-memory-usage")] + ["1.o f", "2.o f --gc-sections", "1.o -T n"], {
            "t": "SECTIONS { . = 0x100000; .text : AT(0x1000) { *(.text) BYTE(1) } .data : { *(.data) } .bss : { *(.bss) } x = SIZEOF_HEADERS; }",
            "f": "OUTPUT_FORMAT(binary)", "n": "PHDRS { n PT_NOTE; } SECTIONS { .text : { *(.text) } :n }"}),
    "section-mismatch": ([START + "".join(f'.section {name},"{flags}",@{type}{",8" if "M" in flags else ""},unique,{i}\n.quad 1\n' for i, (name, flags, type) in enumerate((
        (".b", "aw", "nobits"), (".a", "aw", "note"), (".b", "aw", "note"), (".b", "awT", "progbits"), (".a", "aw", "init_array"), (".x", "aM", "note"),
        (".x", "aw", "0x7"), (".x", "aM", "unwind"), (".got", "aw", "note")))).replace(".quad 1", ".zero 8", 1) + ".data\n.quad .data\n", ""], [
        f"{o} 1.o" for o in ("-shared", "-shared --noinhibit-exec", "-r", "-T t", "--icf=all --gc-sections")],
        {"t": "SECTIONS { .text : { *(.text) } }"}),
    # The second file has an equal CIE, which is not in the output.
    "messages": (['.section bar,"axG",@progbits,foo,comdat\n.cfi_startproc\n.cfi_personality 0x8c, foo\n.cfi_endproc\n',
        '.text\nmov large(%rip), %rax\nlea .Llarge(%rip), %rax\n.section ldata,"awl",@progbits\n.globl large\nlarge: .Llarge: .long 1\n', ""], [
        "-shared 1.o 1.o", "2.o -T large", "2.o -T format", "2.o -T format-list"],
        {"large": "SECTIONS { .text 0x100000 : { *(.text) } ldata 0x80200000 : { *(ldata) } }", "format": "OUTPUT_FORMAT(xyz)", "format-list": "OUTPUT_FORMAT(x y z)"}),
    # Adjacent words, equal relocations, and others for the different groups of --pack-dyn-relocs=android
    "android-relocs": (["""call pre@plt
call ifn@plt
mov preobj@gotpcrel(%rip), %rax
mov ifn2@gotpcrel(%rip), %rax
lea ifn3(%rip), %rax
data16 lea tls@tlsgd(%rip), %rdi
.value 0x6666
rex64 call __tls_get_addr@plt
.irp name, ifn, ifn2, ifn3
.globl \\name
.hidden \\name
.type \\name,@gnu_indirect_function
\\name: ret
.endr
.data
.p2align 3
.rept 9
.quad l
.endr
.quad 0
.rept 7
.quad l
.endr
.quad pre, l+8, pre, pre, preobj, preobj+1, preobj+1, preobj+1, 0, l+5
l: .quad ifn3
.byte 0
.quad l
.section .tdata,"awT",@progbits
.globl tls
tls: .quad 5
""", ".globl pre, preobj, __tls_get_addr\n.type pre,@function\n.type __tls_get_addr,@function\npre: __tls_get_addr: ret\n"
         ".data\n.type preobj,@object\npreobj: .quad 0\n.size preobj, 8\n"], [
        f"{pic} -z nopack-relative-relocs --pack-dyn-relocs=android{o}" for pic in ("-shared 1.o lib2.so", "-pie 1.o lib2.so", "1.o lib2.so", "1.o 2.o", "-r 1.o")
        for o in ("", "+relr", "+relr --use-android-relr-tags --apply-dynamic-relocs -z norelro -Map=-", " -T t --defsym=__rela_iplt_start=1")] + [
        "-shared 1.o lib2.so --use-android-relr-tags --no-use-android-relr-tags", "-shared 1.o lib2.so --pack-dyn-relocs=android"] + [
        f"{pic} -z rel{o}" for pic in ("-shared 1.o lib2.so", "-pie 1.o lib2.so", "1.o 2.o")
        for o in ("", " -z nopack-relative-relocs", " -z nopack-relative-relocs --pack-dyn-relocs=android", " -z nocombreloc --no-apply-dynamic-relocs -T t")],
        {"t": "SECTIONS { .text : { *(.text) } .data : { *(.data) } }"}),
    # Sections of 4 GiB and more without contents
    "large-nobits": ([START + """movabsq $big, %rax
movabsq $after, %rax
movabsq $l2, %rax
movq %fs:t2@tpoff, %rax
.globl big, after
.section .lbss,"awl",@nobits
.balign 64
big: .zero 0x140000000
.size big, 0x140000000
after: .quad 0
.section .lbss.b,"awl",@nobits
l2: .zero 0xffffffff
.section .ldata,"awl"
.quad after, big+0x100000008
.section .tbss,"awT",@nobits
.zero 0x100000000
t2: .quad 0
""", ".bss\nx: .zero 0x180000000\ny: .quad 0\n.data\n.quad x, y\n"], [
        "1.o", "1.o -Map=-", "1.o --gc-sections --sort-section=alignment", "1.o -r", "1.o --emit-relocs", "2.o -shared", "1.o 2.o -r"]),
    "large-entsize": ([start + "".join(f'.section .r{size},"aM",@progbits,{size}\n' + "".join(f".fill {size},1,{byte}\n" for byte in bytes)
        for size in (239, 240, 255, 300, 4096, 65535)) for start, bytes in ((START, (65, 65, 66)), ("", (66, 67)))], [
        "1.o 2.o", "-r 1.o 2.o", "-T t 1.o 2.o"], {"t": "SECTIONS { .r : { *(.r2*) } .text : { *(.text) } }"}),
    # The indices of some symbols, one of a thunk among them, are in .symtab_shndx.
    "symtab-shndx": ([A64_FAR + ".globl _start, far\n_start: bl far\n" + "".join(f'.section .s{i},"a"\n.byte 0\n' for i in range(65300)) +
        'l: .byte 0\n.globl g\ng: .byte 0\n.section .text.far,"ax"\nfar: bl _start\n'], [
        f"{o} 1.o" for o in ("-Ttext=0x10000000 --section-start=.text.far=0x20000000", "-T t", "-r", "-r -x", "-pie -z nosectionheader")],
        {"t": THUNK_SCRIPT.format("0x10000000")}),
    "why-live": (["""
.globl _start, g1, unused, _Z3foov, w, abs
.weak undefweak, __tls_get_addr, __start_named
.hidden g1
.comm com, 8, 8
.comm comkept, 4, 4
.comm comdead, 4, 4
abs = 5
_start: .reloc ., R_X86_64_NONE, .text.none
call _Z3foov
call lazy@plt
lea com(%rip), %rax
lea .Lin(%rip), %rax
mov undefweak@gotpcrel(%rip), %rax
data16 lea tls@tlsgd(%rip), %rdi
.value 0x6666
rex64 call __tls_get_addr@plt
.quad __start_named
.size _start, .-_start
.section .text.none,"ax"; none: ret; .size none, 1; none2: ret
.section .text.foo,"axG",@progbits,_Z3foov,comdat
_Z3foov: lea .L1(%rip), %rax
.long .rodata.str1.1+2-., .rodata.s2+100
lea .text.g1+1(%rip), %rax
.size _Z3foov, .-_Z3foov
.section .data.foo,"awG",@progbits,_Z3foov,comdat
foodata: .quad w, .text.dep
.section .rodata.g,"aGMS",@progbits,1,_Z3foov,comdat
gstr: .asciz "g"
.section .text.g1,"ax"
g1: nop; nop; ret; .size g1, 3
w: ret
.section .text.dep,"ax"; .L1: ret; dep: ret
.section meta,"ao",@progbits,.text.dep
metasym: .quad .text.viameta
.section .text.viameta,"ax"; viameta: ret
.section .rodata.str1.1,"aMS",@progbits,1
s1: .asciz "x"
s2: .asciz "y"
s3: .asciz "z"
.section .rodata.s2,"a"
.Lin: .quad 0; ro: .quad .text.kept2; .size ro, 8
.section .text.kept,"ax"; kept: call keptref; .section .text.keptref,"ax"; keptref: ret; .section .text.kept2,"ax"; kept2: ret
.section named,"aw"; n1: .quad .text.named
.section .text.named,"ax"; n2: ret
.section .note.x,"a",@note; note: .long 0
.section .init_array,"aw"; ia: .quad .text.ia; .section .text.ia,"ax"; iafn: ret
.section .tdata,"awT"; .globl tls; tls: .quad 1
.section .text.unused,"ax"; unused: ret
.section .debug_x,""; .quad unused; .text
.section .text.fde,"ax"; fdef: .cfi_startproc; .cfi_lsda 3, .Llsda; .cfi_personality 3, pers; ret; .cfi_endproc
.section .gcc_except_table,"a"; .Llsda: .quad .text.lp; lsda: .quad 0; .section .text.lp,"ax"; lp: ret
.section .text.pers,"ax"; pers: ret
""", """
.globl lazy, lazydead, _Z3foov
lazy: jmp *lazytab(%rip)
.section .text.foo,"axG",@progbits,_Z3foov,comdat
_Z3foov: ret; lost: ret
.data
lazytab: .quad com, lazy, .data+4
.comm com, 16, 8
""", ".globl never; never: call x\n", ".globl shared\nshared: ret\n"],
        [f"--threads=1 --gc-sections {o}" for o in (
            "1.o --start-lib 2.o 3.o --end-lib --why-live=*", "1.o --start-lib 2.o 3.o --end-lib lib4.so -T keep.t --why-live=*",
            "1.o 2.o -shared -Bsymbolic --why-live=*", "1.o 2.o -pie -E -s --why-live=*",
            "1.o 2.o --emit-relocs --why-live=* --init=unused --fini=never -z nostart-stop-gc", "1.o 2.o --why-live=com* --why-live=_Z* --no-demangle",
            "1.o 2.o -r -e _start -u none --defsym=x=g1 --why-live=*", "1.o 2.o --why-live=[ --why-live=none",
            "1.o 2.o --no-gc-sections --why-live=*")],
        {"keep.t": "SECTIONS { .text : { KEEP(*(.text.kept)) *(.text*) } .bss : { KEEP(*(COMMON)) } y = lazy; }"}),
    "retain-symbols": (["""
.file "a.s"
.globl _start, listed, unlisted, used, nonalloc, exported
.weak undef, undefweak
.hidden hidden
.globl hidden, hiddenlisted
.hidden hiddenlisted
.type ifunc,@gnu_indirect_function
.type ifunclisted,@gnu_indirect_function
.globl ifunc, ifunclisted
.symver versioned, versioned@@V1
_start: call used@plt
call undef@plt
call shared@plt
lea ifunc(%rip), %rax
lea ifunclisted(%rip), %rax
.reloc ., R_X86_64_NONE, local
hidden: ret
hiddenlisted: ret
listed: ret
unlisted: ret
used: ret
nonalloc: ret
exported: ret
versioned: ret
local: ret
locallisted: ret
ifunc: ret
ifunclisted: ret
abs = 5
abslisted = 6
.L1: ret
.section .text.unused,"ax",@progbits
.globl unusedlisted
unusedlisted: ret
.section .nonalloc,""
.quad nonalloc, undefweak, listed2
.section .rodata.str,"aMS",@progbits,1
.globl piece, piecelisted
piece: .asciz "a"
piecelisted: .asciz "b"
""", START.replace("_start", "listed2") + "l: ret\n", ".globl shared\n.type shared,@function\nshared: ret\n"],
        [f"1.o 2.o {o}" for o in (
            "lib2.so --retain-symbols-file=retain", "lib2.so -shared --retain-symbols-file retain --version-script=v",
            "lib2.so --emit-relocs --retain-symbols-file=retain -Map=- --cref", "-r --retain-symbols-file=retain",
            "-r --retain-symbols-file=retain -X", "-r --retain-symbols-file=retain --discard-none",
            "lib2.so --emit-relocs --gc-sections --retain-symbols-file=retain -x --version-script=v -shared",
            "lib2.so --emit-relocs --gc-sections --retain-symbols-file=retain --discard-none", "lib2.so --gc-sections --retain-symbols-file=retain -E",
            "lib2.so --emit-relocs -pie --retain-symbols-file=/dev/null", "lib2.so -s --retain-symbols-file=retain",
            "lib2.so --retain-symbols-file=file", "lib2.so --retain-symbols-file=none")],
        {"retain": "# a comment\n\nlisted\n  listed2 \nhiddenlisted\nifunclisted\nversioned\nlocallisted\nabslisted\nunusedlisted\n"
                   "piecelisted\n_DYNAMIC\n",
         "file": "a.s\nhidden\nlocallisted\n", "v": "V1 { global: *; local: exported; };"}),
    # Relocations of sections without SHF_ALLOC to a discarded section, an undefined symbol and one of lib2.so
    "dead-values": ([START + ".weak u\n.section .text.gc,\"ax\"\ngc: ret\n" + "".join(
                        f".section {name}\n.quad gc+1, u+2, a+3, _start\n.long gc+4\n.byte gc+5\n" for name in
                        (".debug_x", ".debug_loc", ".debug_names", "other", "other2")), ".globl a\na: ret\n"], [
        *(f"--threads=1 --gc-sections 1.o lib2.so {o}" for o in (
            "", "-z dead-reloc-in-nonalloc=other=5", "-z dead-reloc-in-nonalloc=.debug_*=0x3f -z dead-reloc-in-nonalloc=*r2=7",
            "-z dead-reloc-in-nonalloc=*=3 -z dead-reloc-in-nonalloc=.debug_[ln]*=4",
            "-z dead-reloc-in-nonalloc=*=0xffffffffffffffff", "-z dead-reloc-in-nonalloc=*=0x123456789",
            *("-z dead-reloc-in-nonalloc" + v for v in ("", "=", "=a", "==1", "=a=", "=a=-1", "=a=1=2", "=[=1"))))]),
    "package-metadata": ([START + '.section .note.a,"a",@note\n.long 4,0,1\n.asciz "abc"\n'], [
        f"--package-metadata={v} 1.o --build-id -M" for v in (
            "", "a", "abc", "abcd", "%7B%22a%22%3a1%7d", "%", "a%4", "a%41", "ab%4g --package-metadata=a", "a --package-metadata=b%g1")]),
    # 2.o needs 3.o, which needs 4.o; 5.o has definitions of 2.o and 4.o again. lib2.so is 7.o.
    "extractions": ([START + "call a\n" + WEAK.format("w"), ".globl a\na: call b\n", ".globl b,_Z1bv\nb: _Z1bv: call c\n",
                     ".globl c,w,c2\nc: w: c2: ret\n", ".weak a,c\na: c: call e\n",
                     ".globl __wrap_a,v\n__wrap_a: call __real_a\n.symver v,v@@V1\nv: ret\n", ".globl e\ne: call c\n"], [
        *(f"--warn-backrefs --print-archive-stats=- --why-extract=- {files}" for files in (
            "--start-lib 2.o --end-lib 1.o --start-lib 3.o --end-lib --start-lib 4.o --end-lib",
            "--start-lib 4.o --end-lib --start-lib 3.o --end-lib --start-lib 2.o --end-lib 1.o",
            "--start-lib 4.o --end-lib --start-lib 3.o --end-lib --start-lib 2.o --end-lib 1.o --start-lib 5.o --end-lib",
            "--start-lib 4.o 3.o --end-lib --start-group 1.o 2.o --end-group", "--start-group 4.o 3.o 2.o 1.o --end-group",
            "--start-lib 4.o 3.o 2.o 6.o --end-lib 1.o --wrap=a", "--start-lib 4.o --end-lib lib2.so 1.o 2.o 3.o",
            "--start-lib 4.o 3.o 2.o --end-lib -u b -u c2 -e _Z1bv", "--start-lib 4.o 3.o 2.o --end-lib -e b",
            "--start-lib 4.o 3.o 2.o --end-lib --undefined-glob=_Z* -e x --no-demangle",
            "--start-lib 4.o 3.o 2.o --end-lib 1.o --fatal-warnings", "--start-lib 4.o 3.o 2.o --end-lib 1.o 4.o",
            "--start-lib 4.o --end-lib --start-lib 3.o 2.o --end-lib 1.o --warn-backrefs-exclude=4.* --warn-backrefs-exclude [23].o",
            "root/lib/liba.a -u e --start-lib 4.o --end-lib root/lib/liba.a -Lroot/lib -la",
            "--whole-archive root/lib/liba.a --no-whole-archive root/lib/liba.a -u e --start-lib 4.o --end-lib",
            "root/lib/liba.a --start-lib 4.o --end-lib 2.o 3.o extracted", "--start-lib 4.o 3.o 2.o extracted --end-lib",
            "--start-lib 4.o --end-lib group", "group --start-lib 4.o 3.o --end-lib",
            "1.o archive-group", "root/lib/liba.a --start-lib 5.o --end-lib 1.o",
            "root/lib/liba.a --start-lib 5.o --end-lib 1.o root/lib/liba.a",
            "--start-lib 6.o --end-lib 1.o 2.o 3.o 4.o -u v")),
        "1.o --start-lib 2.o 3.o 4.o --warn-backrefs-exclude=[ --why-extract=/none/x --print-archive-stats=/none/y",
        "--start-lib 4.o 3.o 2.o --end-lib 1.o --warn-backrefs --no-warn-backrefs --why-extract=",
        "--start-lib 4.o 3.o 2.o --end-lib 1.o" + "".join(f" --{o}=-" for o in (
            "why-extract", "print-archive-stats", "dependency-file", "print-gc-sections", "Map")) + " --gc-sections"]),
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
    # f and g become undefined after the scan: f@V1 is an error in a live section, and others may not need a PLT entry.
    "demoted-version": ([START + ".weak f\n.symver f, f@V1\ncall f\n", START + '.section .text.dead,"ax"\n.weak f\n.symver f, f@V1\ncall f\n',
                         START + ".weak f, g\ncall f\nmov g@gotpcrel(%rip), %rax\n", ".globl f, g\n.type f,@function\n.type g,@function\nf: g: ret\n"], [
        "1.o lib2.so", "1.o --as-needed lib2.so", "-shared 1.o --as-needed lib2.so --gc-sections --unresolved-symbols=ignore-all", "2.o --as-needed lib2.so --gc-sections",
        "3.o --as-needed lib2.so", "3.o --as-needed lib2.so -z nodynamic-undefined-weak"], {"lib2.ver": "V1 { global: *; };"}),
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
    "text-relocation": ([START + ".quad _start\n", ""], ["-pie 1.o", "-pie --noinhibit-exec 1.o"]),
    "common": ([START + ".comm c1,4,4\n.comm c2,8,32\n.bss\n.quad 0\n.data\n.p2align 3\n.quad c1,d,w,h\n",
                ".data\n.p2align 3\n.quad c2\n.comm c1,400,16\n.comm c2,1,1\n.comm d,8,8\n"
                ".hidden h\n.comm h,1,1\n.comm unused,64,64\n",
                ".globl d\nd: nop\n.weak w\nw: nop\n.weak c1\nc1: nop\n",
                ".comm w,4,4\n.data\n.globl c1,c2\n.type c1,@object\n.size c1,1000\nc1: .zero 1000\nc2:\n"], [
        "-y c1 -y d -y w --warn-common 1.o 2.o 3.o lib.so", "-y c1 -y d -y w --warn-common 3.o 1.o 2.o 4.o -pie",
        "--gc-sections --print-gc-sections 2.o 1.o 3.o", "-y c1 -y c2 lib2.so 1.o 2.o 3.o -pie",
        "-y c1 1.o --start-lib 2.o --end-lib 3.o lib2.so", "--warn-common --fatal-warnings 1.o 2.o 3.o"]),
    "wrap": (["call foo\ncall __real_foo\ncall __wrap_foo\n.globl c\n.data\n.p2align 3\n.quad foo, c\n" + START,
              ".globl foo\nfoo: call foo\n.weak bar\nbar: ret\n", ".globl __wrap_foo\n.weak __real___wrap_foo\n__wrap_foo: call __real_foo\ncall __real___wrap_foo\n",
              ".weak foo, __real_c\ncall foo\ncall bar\ncall __real_c\n.comm c,8,8\n",
              ".globl __real_foo\n__real_foo: nop\n"], [
        "1.o 2.o 3.o 4.o --wrap foo --wrap bar --wrap=foo --wrap nosuch",
        "--threads=1 1.o 2.o 3.o 4.o --wrap c -y c -y __real_c -y __wrap_c",
        "-y foo -y __wrap_foo -y __real_foo 1.o --start-lib 5.o 2.o 3.o 4.o --wrap foo",
        "4.o --wrap foo --wrap bar --start-lib 2.o 3.o --gc-sections",
        "--threads=1 1.o 4.o 3.o lib2.so --wrap foo --wrap bar -pie",
        "1.o 2.o 4.o lib3.so --wrap foo --wrap _start -pie", "1.o 2.o 3.o 5.o --wrap foo --wrap __wrap_foo --wrap c",
        "1.o 2.o 3.o 4.o --wrap __wrap_foo --wrap foo --gc-sections --print-gc-sections", "--threads=1 1.o 2.o 3.o 4.o --wrap __wrap_foo --noinhibit-exec -Map=-",
        "1.o 2.o 3.o 4.o --wrap foo --gc-sections --why-live=*foo -y foo -y __real_foo"]),
    "tls-mismatch": ([START + ".type t,@object\nmov t, %rax\n",
                      ".globl t\n.section .tbss,\"awT\",@nobits\nt: .long 0\n",
                      START + "mov t@gottpoff(%rip), %rax\n", ".globl t\n.data\nt: .long 0\n"], [
        "1.o 2.o", "2.o 1.o", "2.o 3.o", "4.o 3.o", "3.o 4.o", "1.o --start-lib 2.o", "2.o 4.o",
        "2.o 2.o 1.o 4.o"]),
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
    "nonalloc": ([START + "mov a@gotpcrel(%rip), %rax\nabs = 0x1234\n.type _start,@function\n.size _start,1\n" +
                  NONALLOC, NONALLOC.replace("deadg", "g"),
                  ".globl a\n.type a,@object\n.size a,6\n.data\na: .zero 6\n"], [
        f"{pic} {o} 1.o {files}" for pic in ("-pie", "-no-pie") for o in ("", "--gc-sections", "--threads=1")
        for files in ("2.o 3.o", "2.o lib2.so")]),
    "excluded": ([START + ".section .x,\"axe\",@progbits\n.globl g\n.zero 4\nl: .zero 4\ng: ret\n"
                  ".section .debug_x,\"\",@progbits\n.quad .x+1, l+2, g+3\n.section other,\"\",@progbits\n"
                  ".quad .x+1, l+2, g+3\n"], ["1.o", "--gc-sections -pie 1.o"]),
    "absolute": ([START + ".globl abs\nmov abs@gotpcrel(%rip), %rax\nmov $abs, %rax\n.data\n.p2align 3\n"
                  ".quad abs+1, l\n"
                  "l = 0xfffffffffffffff0\n.section .debug_x,\"\",@progbits\n.quad abs, l+1\n",
                  ".globl abs\nabs = 0xffffffff80000000\n", ".globl abs\nabs = 0x1fffffffffffffff\n"], [
        "1.o 2.o", "1.o 2.o -pie", "--threads=1 1.o 3.o"]),
    # The LSDA of an FDE is in a group that another file provides.
    "discarded-lsda": ([START + G, G + """.text
f: ret
.section .eh_frame,"a",@unwind
c: .long 1f-.-4, 0
.byte 1
.asciz "zPLR"
.byte 1,120,16,7,27
.long .text-.
.byte 27,27
.p2align 2
1: .long 2f-.-4, .-c, f-., 1
.byte 4
.long .gcc_except_table.g-.
.p2align 2
2:
"""], ["1.o 2.o", "2.o 1.o", "1.o 2.o --gc-sections", "1.o 2.o --noinhibit-exec"]),
    "shared": ([*SHARED, ".globl undef\nundef: ret\n"], [
        f"{o} 1.o 2.o" for o in (
            "-shared", "-shared -z nopack-relative-relocs", "-shared -z nopack-relative-relocs --apply-dynamic-relocs",
            "-shared --apply-dynamic-relocs", "-shared -z nocombreloc -z nopack-relative-relocs", "-shared --gc-sections",
            "-shared --gc-sections --print-gc-sections", "-shared -Bsymbolic", "-shared -Bsymbolic-functions",
            "-shared -Bsymbolic-non-weak", "-shared -Bsymbolic-non-weak-functions", "-shared -Bsymbolic -Bno-symbolic",
            "-shared -soname=a.so -h b.so -rpath x --disable-new-dtags -F f1 --filter=f2 -f a1 --auxiliary=a2",
            "-shared -z now", "-shared -z now -z lazy -z relro", "-shared -z global",
            "-shared -z initfirst -z interpose -z nodefaultlib -z nodelete -z nodlopen -z origin", "-shared -e func",
            "-shared -e none", "-shared -z defs", "-shared --no-undefined --warn-unresolved-symbols",
            "-shared --unresolved-symbols=report-all", "-shared -z nodynamic-undefined-weak", "-shared -pie",
            "-shared -z dynamic-undefined-weak lib2.so", "-shared lib2.so", "-shared lib2.so --no-undefined",
            "-shared --as-needed lib2.so --hash-style=both", "-shared --export-dynamic", "-shared -u func2 --gc-sections",
            "-shared --noinhibit-exec -z defs", "-shared --init=func --fini=local", "-shared --dynamic-linker=x")] + [
        f"{o} 1.o 2.o 3.o -e func" for o in (
            "-pie", "-pie -E", "-pie --export-dynamic -z nopack-relative-relocs", "-no-pie -E lib.so", "-no-pie -E",
            "-pie -z nopack-relative-relocs --gc-sections", "-pie -z nopack-relative-relocs --apply-dynamic-relocs",
            "-E --no-export-dynamic -pie -z now", "-pie -z dynamic-undefined-weak", "-F x", "-f x", "-pie -soname=x",
            "-no-pie -z now lib.so", "-pie -z nodynamic-undefined-weak lib.so", "-Bsymbolic -pie -E")]),
    # References to a shared library that need a copy relocation or a canonical PLT entry
    "copy": ([START + """mov $f, %eax
lea f(%rip), %rax
call f@plt
call g@plt
mov g@gotpcrel(%rip), %rax
mov object(%rip), %eax
mov alias2@gotpcrel(%rip), %rax
mov $readonly, %eax
mov $relro, %eax
mov weak(%rip), %eax
.data
.quad f, g, object, weak
.section .rodata,"a"
.quad f, object, h+1
.section .debug_x,"",@progbits
.quad f, object
""", START + "lea f(%rip), %rax\nmov object(%rip), %eax\nmov last(%rip), %eax\n.bss\n.p2align 5\n.zero 3\n"
             '.section .bss.rel.ro,"aw",@nobits\n.zero 3\n', START + "mov $f, %eax\n", START + "mov object(%rip), %eax\n",
             START + "mov protected(%rip), %eax\nlea protectedf(%rip), %rax\nlea protectedn(%rip), %rax\n", START + "mov empty(%rip), %eax\n",
             START + "mov notype(%rip), %eax\n", START + "mov $alias1, %eax\nmov $object, %eax\nmov $alias2, %eax\n",
             """.globl f, g, h, object, alias1, last, readonly, relro, protected, protectedf, empty, notype
.weak weak, alias2
.protected protected, protectedf, protectedn
protectedn = notype
.globl protectedn
.type f,@function
.type g,@function
.type h,@function
.type protectedf,@function
f: ret
g: ret
h: ret
protectedf: ret
.data
.p2align 4
notype:
.quad 0
""" + "".join(f".type {s},@object\n.size {s},{n}\n{s}:{d}\n" for s, n, d in (
                 ("object", 8, ""), ("alias1", 4, ""), ("alias2", 8, ".quad 1"), ("last", 3, ".zero 3"),
                 ("weak", 4, ".long 1"), ("protected", 4, ".long 1"), ("empty", 0, ".long 1"))) +
             '.section .rodata,"a"\n.type readonly,@object\n.size readonly,4\nreadonly: .long 1\n'
             '.section .data.rel.ro,"aw"\n.p2align 6\n.type relro,@object\n.size relro,4\nrelro: .long 1\n'], [
        f"--threads=1 {o} {i}.o lib2.so" for i in range(1, 9)
        for o in ("-no-pie", "-pie", "-no-pie --gc-sections", "-no-pie -z nocopyreloc", "-no-pie --hash-style=both -z now",
                  "-no-pie --apply-dynamic-relocs", "-no-pie -z notext", "-no-pie --noinhibit-exec") if (i, o) != (6, "-no-pie -z nocopyreloc")]),
    "tls": ([START + "".join(seq.format(v) for v in ("t1", "t2", "t3", "local", "local2", "undef")
                             for seq in (GD, DESC, IE)) + LD.format("local") + TLS + '.section .debug_x,"",@progbits\n'
             ".long t1@dtpoff, 0, local2@dtpoff, 0\n",
             START + LD.format("local") + LDGOT.format("local2") + LDGOT.format("t1") + TLS,
             START + IE.format("local2") + IE.format("t1") + TLS, START + GD.format("t1") + DESC.format("local2") + TLS,
             START + DESC.format("_TLS_MODULE_BASE_") + "leaq local@dtpoff(%rax), %rcx\n" + TLS,
             START + ".weak w\n.hidden h\n.weak h\n" + "".join(
                 seq.format(v) for v in "wh" for seq in (GD, DESC, IE)),
             TLS.replace("t1", "undef").replace("t2", "a2").replace("t3", "a3")], [
        f"{o} {i}.o{lib}" for i, lib in ((1, ""), (2, ""), (3, ""), (4, ""), (5, ""), (6, ""), (1, " lib2.so"),
                                         (6, " lib2.so"))
        for o in ("-shared", "-shared --gc-sections", "-shared -Bsymbolic -z nopack-relative-relocs",
                  "-shared --apply-dynamic-relocs", "-pie", "-no-pie --gc-sections", "-pie --hash-style=sysv")]),
    "tls-error": ([START + "movl $t1@tpoff, %eax\nleaq local@tpoff(%rax), %rcx\n.quad t2@tpoff\n" + TLS,
                   START + "leal t1@tlsdesc(%rip), %eax\nmovq t1@tlsdesc(%rip), %rax\n" + TLS, ""], [
        f"--threads=1 {o} {i}.o" for i in (1, 2) for o in ("-shared", "-shared --noinhibit-exec", "-pie")]),
    # -z notext allows dynamic relocations in sections without SHF_WRITE.
    "notext": ([START + ".quad _start, func, local, data\nlocal: ret\n.byte 0\n.quad _start, local\n"
                ".globl data, func\n.data\ndata: .quad 0\n.type func,@function\nfunc: ret\n", ""], [
        f"{o} 1.o" for o in ("-shared", "-shared -z notext", "-pie -z notext", "-shared -z notext -z text",
                             "-shared -z notext -z nopack-relative-relocs", "-no-pie -z notext")]),
    # Not usable in a shared library
    "need-pic": ([START + "\n".join(f"{i} {s}{o}" for s in (
        "f", "p", "h", "u", "w", "a", "l", ".data") for i, o in (
        ("lea", "(%rip), %rax"), ("mov $", ", %eax"), (".long", ""), ("movabs $", ", %rax"))).replace("$ ", "$") + """
.globl f, p, h, a
.protected p
.hidden h
.weak w
a = 5
.type f,@function
f:
p:
h:
l: ret
.data
.long f, p, h, u, w, a, l, .data
.long f-., p-., h-., u-., w-., a-., l-., .data-.
""", ""], ["--threads=1 -shared 1.o", "--threads=1 -shared -Bsymbolic 1.o", "--threads=1 -shared --noinhibit-exec 1.o",
        "--threads=1 -shared -z notext 1.o", "--threads=1 -shared -z defs 1.o"]),
    # Lambdas, nested templates, Rust and D names
    "demangle": ([START + "".join(f"call {s}\n" for s in (
        '"?f@@YAXXZ"', "_ZZ4mainENKUlvE_clEv", "_Z1fSt6vectorIS_IiEE", "_RNvC1a4main", "_D8demangle4testFZv", "__Z1gv", "._Z1gv")),
                  "nop\n"], ["1.o", "1.o --no-demangle"]),
    # A definition or a reference lacks extern "C". Only the first two messages have a suggestion.
    "extern-c": ([START + 'call _ZN1n2cfEi\ncall h\n.globl _Z1hv, "n::cf"\n_Z1hv:\n"n::cf":\n',
                  START + "call _Z1fIiE\ncall fn\n.globl f, _ZN1a2fnEv\nf:\n_ZN1a2fnEv:\n", "nop\n"], ["1.o", "2.o"]),
    # An invalid member is an error only in a group that is not kept. Otherwise, the others are not linked.
    "group-member": ([START + G, G + "".join(f'.section .{x},"aG",@progbits,g,comdat\n.weak {x}\n{x}: .long 1\n' for x in "hi")
                      + "# PATCH member=99", "nop\n"],
                     ["2.o -e 0 --gc-sections -u h", "2.o 1.o --gc-sections", "1.o 2.o 2.o", "1.o 2.o --noinhibit-exec",
                      "-r --force-group-allocation 2.o"]),
    # The debug section of a live group keeps sections.
    "nonalloc-group": ([START + """call g
.section .text.g,"axG",@progbits,g,comdat
.globl g
g: ret
.section .debug_g,"G",@progbits,g,comdat
.quad .text.a, b, string
.section .text.a,"ax",@progbits
ret
.section .text.b,"ax",@progbits
.globl b
b: call c
.section .text.c,"ax",@progbits
c: ret
.section .rodata.str,"aMS",@progbits,1
.asciz "x"
string: .asciz "string"
"""], [f"{o} --print-gc-sections 1.o" for o in ("--gc-sections", "--gc-sections -pie", "-e 0")]),
    "nonalloc-error": ([
        START + ".section .debug_x,\"\",@progbits\n.quad 0\n.long _start-.\n.byte big, big+0x100\n.short big+0xffff\n"
        ".long big+0xffffffff\n.quad u-.\n.section other,\"\",@progbits\n.byte 0,_start-.,u-.\n.short _start-.\n",
        START + ".section .debug_x,\"\",@progbits\n" + "".join(
            f".reloc .,R_X86_64_{t},_start\n.quad 0\n" for t in ("PLT32", "GOTPCREL", "GOTTPOFF", "TPOFF32", "TLSGD",
                                                                 "RELATIVE", "NONE")),
        ".globl big\nbig = 1\n"], [
        *(f"--threads=1 {o} 1.o 3.o" for o in ("", "--noinhibit-exec", "-w", "--fatal-warnings")),
        "--threads=1 2.o", "--threads=1 2.o --noinhibit-exec"]),
    "lines": ([LINES.format(4, 11), LINES.format(5, 12), ".globl dup\n.text\ndup: ret\n"], [
        f"--threads=1 {o} {files}" for o in ("", "--vs-diagnostics", "--noinhibit-exec --gc-sections", "-z muldefs", "-S")
        for files in ("1.o", "2.o", "1.o 2.o", "2.o 3.o", "3.o 1.o")]),
    "merge-errors": ([START + '.section .a,"MS",@progbits,2\n.short 1\n',
                      START + '.data\n.quad .a+2,.a+1\n.section .a,"aMS",@progbits,2\n.short 1,2\n',
                      '.section .b,"aM",@progbits,4\n.short 1\n',
                      START + '.section .c,"awM",@progbits,4\n.long 7,7,8\n.data\n.quad .c+8\n'
                      '.section .c,"aM",@progbits,4,unique,1\n.long 7,8\n', ""], [
        f"--threads=1 {o} {files}" for o in ("", "--noinhibit-exec", "--gc-sections --noinhibit-exec")
        for files in ("1.o", "2.o", "1.o 3.o", "4.o", "4.o 3.o 2.o")]),
    # Instructions with a REX2 or an EVEX prefix, valid and invalid ones
    "apx": ([START + "".join(apx("4_GOTPCRELX", s, 0xd5, rex, op, modRm)
                             for s in ("local", "g") for rex in (0x48, 0x4c, 0x18, 0x59) for op in (0x8b, 0x85, 0x03, 0x3b, 0x2b)
                             for modRm in (0x05, 0x3d)) + "local: ret\n.globl g\ng: ret\n",
             START + "".join(apx("4_GOTTPOFF", s, 0xd5, rex, op, modRm)
                             for s in ("t1", "local") for rex in (0x48, 0x4c, 0x18, 0x5d) for op in (0x8b, 0x03)
                             for modRm in (0x05, 0x25)) +
             "".join(apx("4_GOTPC32_TLSDESC", s, 0xd5, rex, 0x8d, 0x05) for s in ("t1", "local") for rex in (0x48, 0x4c)) +
             "".join(apx("6_GOTTPOFF", s, 0x62, 0x64 | bits, 0xfc, flags, op, modRm)
                     for s in ("t1", "local") for bits in (0, 0x10, 0x80, 0x90) for flags in (0x04, 0x10, 0x14)
                     for op in (1, 3) for modRm in (0x05, 0x3d)) + TLS,
             START + apx("4_GOTTPOFF", "t1", 0xd4, 0x48, 0x8b, 5) + apx("4_GOTTPOFF", "t1", 0xd5, 0x48, 0x8d, 5) +
             apx("6_GOTTPOFF", "t1", 0x61, 0xf4, 0xfc, 0x10, 1, 5) + apx("6_GOTTPOFF", "t1", 0x62, 0xf4, 0xfc, 0, 1, 5) +
             apx("6_GOTTPOFF", "t1", 0x62, 0xf4, 0x7c, 0x10, 1, 5) + apx("6_GOTTPOFF", "t1", 0x62, 0xf4, 0xfc, 0x10, 2, 5) +
             apx("6_GOTTPOFF", "t1", 0x62, 0xf4, 0xfc, 0x10, 1, 6) + apx("6_GOTTPOFF", "t1", 0x62, 0xb4, 0xfc, 0x10, 1, 5) +
             apx("4_GOTPC32_TLSDESC", "t1", 0xd5, 0x48, 0x8b, 5) + TLS, TLS + ".text\n.globl g\ng: ret\n"], [
        f"--threads=1 {o} {f}" for o in ("-pie", "-no-pie", "-shared", "-no-pie --no-relax")
        for f in ("1.o", "2.o", "3.o", "1.o 2.o lib2.so")]),
    # Patterns whose text after a * also occurs before the place that matches
    "globs": ([functions(*("".join(s) for n in range(1, 7) for s in itertools.product("ab", repeat=n)), "_ZN3abc3defEv")],
              ["-shared --version-script=v 1.o"],
              {"v": "".join(f"v{i} {{ {p}; }};\n" for i, p in enumerate(
                  ("*ab*", "*a?b*b", "a*bb[a]*", "*[b]ba*aa", "*a\\ab*a", "*aba", "b*aab*ab", "*abb*",
                   'extern "C++" { *c::d*; }', "a*baab*", "; ".join(f"*c{i}c*" for i in range(64))))) }),
    # foo is the other version of a copied symbol
    "copy-version": ([START + "mov a(%rip), %eax\nmov foo@gotpcrel(%rip), %rax\n", ".type a,@object\n.type foo1,@object\n"
                      ".type foo2,@object\n.size a,4\n.size foo1,4\n.size foo2,4\n.globl a, foo1, foo2\n.symver foo1,foo@v1\n"
                      ".symver foo2,foo@@v2\n.data\nfoo1: a: .long 1\nfoo2: .long 2\n"],
                     ["-no-pie 1.o lib2.so", "-pie 1.o lib2.so"], {"lib2.ver": "v1 {}; v2 {};"}),
    "gotoff": ([START + "movabs $_start@gotoff, %rax\n", ""], ["-no-pie 1.o", "-pie 1.o"]),
    "versioned-undefined": ([START, '.weak "w@v1"\n', '.weak "w@v1"\ncall "w@v1"\n', ""], [
        "-shared 1.o 2.o", "-pie 1.o 2.o lib2.so", "-shared 1.o 3.o", "-pie 1.o 3.o lib2.so", "-pie --gc-sections 1.o 3.o lib2.so"]),
    "tls-weak": ([START + ".weak w\nmov $w@tpoff, %eax\n", ""], [
        f"--threads=1 {o} 1.o lib2.so" for o in ("-no-pie", "-pie", "-shared")]),
    # What large code uses: relocations relative to _GLOBAL_OFFSET_TABLE_, sizes
    "large": ([START + "".join(f"movabs ${s}{t}, %rax\n" for s in ("local", "f", "h", "w", "o", "i", "li", "a", "c") for t in (
                   "@gotoff", "@got", "@pltoff") if s + t != "o@pltoff") + SIZES + "local: ret\n.globl h, i, c\n.hidden h\n.weak w\nh: ret\n"
               ".type i,@gnu_indirect_function\n.type li,@gnu_indirect_function\ni: ret\nli: ret\n.type c,@object\n.size c, 7\n"
               ".size h, 1\n.size i, 1\n.size li, 1\n.data\nc: .zero 7\n",
               START + "movabs $_GLOBAL_OFFSET_TABLE_-_start, %rax\n.quad _GLOBAL_OFFSET_TABLE_-_start@gotpcrel\n"
               .replace("_start@gotpcrel", "."), START + "movl f@got, %eax\n.long _GLOBAL_OFFSET_TABLE_-.\n",
               START + ".long f@size\n.quad o@size+1\n.data\n.byte 0\n.quad f@size, o@size+4\n.long o@size+1\n",
               START + '.section .debug_x,"",@progbits\n.quad _start@gotoff, f@gotoff, w@gotoff\n.weak w\n',
               START + '.section .debug_x,"",@progbits\n.quad f@got, f@pltoff, _GLOBAL_OFFSET_TABLE_-.\n',
               START + "".join(f".byte 0x48, 0x8d, 0x3d\n.long {s}-4\nmovabs $__tls_get_addr@pltoff, %rax\naddq %rbx, %rax\n"
                               "callq *%rax\n" for s in ("t1@tlsgd", "local@tlsgd", "local@tlsld")) + TLS,
               START + "leaq local@tlsld(%rip), %rdi\ncall *%rax\nnop\nnop\nnop\nnop\n.quad _start\n" + TLS,
               ".globl a\na = 5\n", ".globl f, o, __tls_get_addr\n.type f,@function\n.size f, 3\nf: ret\n__tls_get_addr: ret\n.type o,@object\n"
               ".size o, 9\n.data\no: .zero 9\n" + TLS], [
        f"--threads=1 {o} {i}.o 9.o lib2.so" for i in range(1, 9)
        for o in ("-pie", "-no-pie", "-shared", "-shared -Bsymbolic -z notext", "-pie --apply-dynamic-relocs --no-relax")]),
    # Section ranks, segments and addresses; what the linker's own symbols are if a kind of segment is missing
    "layout": ([".hidden _end, _etext, _edata, __bss_start\n" + START + "mov foo@gotpcrel(%rip), %rax\nmov tls@gottpoff(%rip), %rax\n" +
                "".join(f"lea {s}(%rip), %rax\n" for s in ("_end", "_etext", "_edata", "__bss_start", "__ehdr_start")) +
                ".cfi_startproc\nnop\n.cfi_endproc\n" + "".join(f'.section {n},"{f}",@{t}\n{c}\n' for n, f, t, c in (
                    *((n, "ax", "progbits", "ret") for n in (".text.hot.", ".text.unlikely.x", ".text.split.x", ".text.exitx")),
                    (".rodata.hot.a", "a", "progbits", ".byte 1"), (".rodata.str1.1.hot.", "aMS", "progbits,1", '.asciz "a"'),
                    (".rodata.cst8.unlikely.", "aM", "progbits,8", ".quad 1"), (".rodata", "a", "progbits", ".byte 5"),
                    (".data", "aw", "progbits", ".p2align 4\n.quad 5"), ("custom", "aw", "progbits", ".quad __start_custom"),
                    *((n, "aw", "progbits", ".quad 5") for n in (
                        ".data.hot.x", ".data.unlikely", ".data.rel.ro.hot.x", ".data.rel.ro.unlikely.x", ".data.rel.ro.x")),
                    (".bss.hot.y", "aw", "nobits", ".zero 9"), (".bss", "aw", "nobits", ".zero 5000"),
                    (".tdata", "awT", "progbits", "tls: .long 1"), (".tbss", "awT", "nobits", ".p2align 5\n.zero 4"),
                    (".lrodata.x", "al", "progbits", ".quad 7"), (".ltext.hot.", "axl", "progbits", "ret"),
                    (".ltext", "axl", "progbits", "ret"), (".ldata", "awl", "progbits", ".quad 1"),
                    (".lbss.q", "awl", "nobits", ".zero 100"), (".wx", "awx", "progbits", "ret"), (".lwx", "awxl", "progbits", "ret"),
                    (".note.a", "a", "note", '.long 4,0,1\n.asciz "abc"'), (".init_array", "aw", "init_array", ".quad 0"))),
                START + '.section .data.rel.ro,"aw",@progbits\n.quad _end, _etext, _edata\n.section .x,"ax",@progbits\n.p2align 1\nret\n',
                ".globl _start\n.data\n_start: .quad _end, _etext, _edata, __bss_start\n",
                '.section .debug_x,"",@progbits\n.quad _end, _etext, _edata, __bss_start, __ehdr_start\n',
                START + '.section .tbss,"awT",@nobits\n.zero 4\n.section .interp,"a",@progbits\n.asciz "abc"\n',
                START + '.section .note.GNU-stack,"x",@progbits\n', ".globl foo\n.data\nfoo: .long 1\n"], [
        *(f"--threads=1 {m} {o} 1.o lib2.so" for m in ("-pie", "-no-pie") for o in LAYOUT),
        *(f"--threads=1 {o} {i}.o" for i in (2, 3, 4, 5) for o in ("", "-n", "-N", "-pie", "-shared -N", "-pie -n -z separate-code", "-z separate-code",
                                                       "--section-start=.data.rel.ro=0x600000", "-z norelro", "--no-rosegment",
                                                       "--gc-sections", "-n --gc-sections")),
        *(f"--threads=1 {o} 6.o" for o in ("", "--image-base=5", "-z max-page-size=3", "--noinhibit-exec", "-z execstack", "-z nognustack"))]),
    "range-negative": ([START + ".long _start-0x7fffffff\n", ""], ["1.o"]),
    # Every kind of line of the map; undefined symbols and errors that come before and after it
    "map": ([MAP[0], MAP[1], """.globl _start
_start: ret
.weak fn
.quad 0
.data
.quad fn
""", """.globl _start,lib2
_start: .quad hidd, __start_nonal, _end, __ehdr_start, _GLOBAL_OFFSET_TABLE_
call _ZN1a1bEi
call fn
call __wrap_fn
.quad lib2, lib2b
.weak unusedweak
.quad unusedweak
lib2: nop
.section nonal,"a"
.byte 1
.section .tdata,"awT",@progbits
.long 1,2
.globl t2,t3
t2: .long 1
.section .tbss,"awT",@nobits
t3: .long 0
""", """.globl hidd,lib2b,dead,__wrap_fn
.hidden hidd
__wrap_fn: hidd: lib2b: nop
.section .text.dead,"ax"
dead: ret
.globl vv2
vv2: nop
.symver vv2,vz@@V1
""", ".quad nosuch\n.data\n.quad .text\n", LINK_ORDER.replace("PIC", "#"),
             *(s + PROPERTY for s in MAP),
             """.globl cp, cp2, cpro, fn, _ZN1a1bEi
.type cp,@object
.type cp2,@object
.type cpro,@object
.type fn,@function
.type _ZN1a1bEi,@function
.data
cp: cp2: .quad 1
.size cp,8
.size cp2,8
.section .rodata,"a"
.p2align 5
cpro: .quad 2,3
.size cpro,16
.text
fn: _ZN1a1bEi: ret
"""], [
        f"--threads=1 {m} {o} {f}" for m in ("", "-pie -z notext", "-shared -z notext", "--gc-sections -z notext -s --no-demangle",
                                             "-z nosectionheader -z notext", "--wrap=fn --hash-style=both -z notext")
        for o in ("-M", "-Map=- --cref -z separate-code", "--cref --build-id --eh-frame-hdr --section-start=.data=0x201000 -M")
        for f in ("1.o 2.o lib2.so", "2.o 1.o lib2.so", "3.o --as-needed lib2.so", "4.o --start-lib 5.o --end-lib lib2.so",
                  "4.o 1.o -z muldefs 5.o --as-needed lib2.so", "7.o 6.o", "8.o 9.o lib2.so", "6.o --section-start=.text=0x10 --section-start=.data=0xfffffffffffffffc")
    ] + ["-Map=/nonexistent/x 1.o 2.o lib2.so"]),
    # A type unit, and a group whose dependent section is in another one
    "debug-groups": ([START, '.section .debug_info,"G",@progbits,g,comdat\n.L0: .long 1\n.section .debug_names,"",@progbits\n'
                      '.quad .L0\n.section .debug_x,"",@progbits\n.section .y,"oG",@progbits,.debug_x,h,comdat\n.long 2\n'], [
        f"{o} 1.o 2.o 2.o" for o in ("", "--gc-sections", "--gc-sections --print-gc-sections -M")]),
    # -O2: strings that end others, with characters of 1 and 2 bytes and alignment. Enough of them for a parallel sort.
    "tails": ([START + "".join(f'.section .str{i},"aMS",@progbits,{w}\n.p2align {p}\nl{i}:\n' + "".join(
                   f".balign {1 << p}\n.byte {', '.join(str(b) for c in t for b in (ord(c), 1)[:w])}{',0' * w}\n" if t else
                   f".balign {1 << p}\n.byte 0{',0' * (w - 1)}\n"
                   for t in ("abcdefghijk", "k", "bc", "", "c", "zbcdefghijk", "xbcdefghijk", "cdefghijk", "abc",
                   "defghijk"))
                   for i, (w, p) in enumerate(((1, 0), (1, 1), (2, 1), (1, 3))))
               + ".data\n.quad .str0+14, .str1+16, .str2+20, .str3+24, l3+40\n",
               '.section .str0,"aMS",@progbits,1\n.asciz "hijk"\n.asciz "y"\n.section .data.rel,"aw"\n.quad .str0+1,.str0+5\n'
               '.section .rodata.x,"aM",@progbits,8\n.quad 1,2,1\n',
               '.section .debug_str,"MS",@progbits,1\n'
               + "".join(f'.asciz "{i * 7919 % 10007:x}{"_suffix_of_many" * (i % 3 // 2)}{i % 100}"\n' for i in range(20000))
               + '.section .debug_x,"",@progbits\n.long ' + ", ".join(f".debug_str+{i * 97}" for i in range(1500)) + "\n"], [
        *(f"{o} 1.o 2.o 3.o {p}" for o in ("-O0", "-O-1", "-O1", "-O2", "-O2 --gc-sections -M") for p in ("", "-pie")),
        "-O3 -s 2.o 1.o 3.o 1.o --allow-multiple-definition", "-O2 --compress-debug-sections=zlib 3.o 1.o --threads=1",
        "-Ox 1.o", "-O 1.o"]),
    # c0 to c9 form a chain; circle1 and circle2 jump to each other; self to itself.
    "branches": ([START + "call c0\ncall local\ncall c9\ncall circle1\ncall circle2\ncall self\ncall ifunc\ncall toifunc\n"
                  "call topreempt\ncall weak\ncall toweak\ncall written\ncall middle\ncall short\ncall intochain\ncall .Llocal2\ncall c0+5\n"
                  "jmp c1\njne c1\n.byte 0xe8\n.reloc ., R_X86_64_PC32, c1-4\n.long 0\n.reloc ., R_X86_64_NONE, c0\n.long c2@plt-.\n"
                  ".weak weak\n.section .text.local,\"ax\"\nnop\nlocal: jmp c8\n.Llocal2: nop\n.Lin: jmp c3\n"
                  ".text\ncall .Lin\n.section .rodata,\"a\"\n.long c0@plt-.\n.long c1@plt+8-.\n.long c5@plt+4-.\n.data\n.long c4@plt-.\n",
                  "".join(f'.section .text.c{i},"ax"\n.globl c{i}\n.hidden c{i}\nc{i}: jmp c{i + 1}\nnop\n' for i in range(9))
                  + '.section .text.in,"ax"\nnop\n.Lin: jmp c1\n.section .text.into,"ax"\n.globl intochain\nintochain: jmp .Lin\n'
                  '.section .text.c,"ax"\n.globl c9,circle1,circle2,self,toifunc,ifunc,topreempt,toweak,middle,short,preempt\n'
                  ".hidden intochain,circle1,circle2,self,toifunc,ifunc,topreempt,toweak,middle,short,written\n"
                  "c9: ret\ncircle1: jmp circle2\ncircle2: jmp circle1\nself: jmp self\ntoifunc: jmp ifunc\n"
                  ".type ifunc,@gnu_indirect_function\nifunc: jmp c9\ntopreempt: jmp preempt@plt\ntoweak: jmp weak\n.weak weak\n"
                  "middle: .reloc ., R_X86_64_NONE, c0\n.byte 0xe9\n.reloc ., R_X86_64_NONE, c0\n.reloc ., R_X86_64_PC32, c5-1\n.long 0\n"
                  "short: .byte 0xeb\n.reloc ., R_X86_64_PC8, c9-1\n.byte 0\n.byte 0xe9\n"
                  '.section .wtext,"awx"\n.globl written\nwritten: jmp c9\n.section .text.p,"ax"\npreempt: jmp c9\n',
                  ".globl preempt\npreempt: ret\n"], [
        *(f"{o} {f}" for f in ("1.o 2.o", "2.o 1.o") for o in (
            "--branch-to-branch", "-O2 -pie", "-O2 -shared", "-O2 --no-branch-to-branch",
            "--branch-to-branch --gc-sections",
            "-O2 -shared -Bsymbolic -z notext", "-O2 -shared --noinhibit-exec --threads=1")),
            "--branch-to-branch --wrap=c3 -z undefs 1.o 2.o",
        "-O2 1.o 2.o lib2.so --wrap=c9 -z undefs"]),
    # --format=binary: the sections of such files follow those of all objects, but not their symbols.
    "binary": ([START + ".globl _binary_extracted_start\nmov $_binary_extracted_start, %eax\nmov $_binary_group_size, %eax\n"
                ".weak _binary_group_size\n.data\n.long 1\n",
                IBT + '.globl g\n.type g,@gnu_indirect_function\ng: ret\n.data\n.byte 2\n',
                ".globl _binary_extracted_start\n_binary_extracted_start: ret\n", ".globl z\nz: ret\n"], [
        "-b binary extracted --format=elf 1.o -M", "1.o -b binary extracted group -b default 2.o --cref -t",
        "1.o --gc-sections --print-gc-sections -b binary extracted group", "-b binary extracted 1.o",
        "-m elf_x86_64 -b binary extracted 1.o group lib2.so -M", "2.o -b binary extracted -z cet-report=warning",
        "-m elf_x86_64 -b binary extracted -z force-ibt -shared",
        "-b binary extracted --push-state -b elf --pop-state 1.o",
        "1.o -b binary extracted group extracted", "1.o -b binary --start-lib extracted --end-lib group",
        "1.o -b binary -Lroot/lib -la extracted", "1.o -b x extracted", "3.o -b binary extracted group",
        "-b binary extracted -b elf 1.o 3.o", "-u z 1.o -b binary extracted root/lib/liba.a -b elf root/lib/liba.a",
        "1.o -b binary none", "1.o -b binary 1.o -b elf 1.o",
        "1.o -b binary extracted --why-extract=- --warn-backrefs --dependency-file=-"]),
    # Protected symbols of a shared library whose address is taken, a read-only .dynamic, RELR without the glibc version
    "small-options": ([START + "mov $f, %eax\n.data\n.p2align 3\n.quad _start, _start\n", START + "mov $v, %eax\n",
                       ".globl f,v\n.protected f,v\n.type f,@function\nf: ret\n.data\n.type v,@object\n.size v,4\nv: .long 1\n"], [
        *(f"{o} {i}.o lib2.so" for i in (1, 2) for o in (
            "", "--ignore-function-address-equality", "--ignore-data-address-equality")),
        *(f"{o} -z rodynamic 3.o" for o in ("-shared", "-pie", "-pie -z norelro -M")),
        *(f"--pack-dyn-relocs={o} -shared 1.o -z undefs -z notext" for o in (
            "none", "relr", "relr -z pack-relative-relocs", "relr -z nopack-relative-relocs", "x",
            "x -z pack-relative-relocs")),
        *(f"3.o {o} endian" for o in ("-EL", "-EB", "-EB -EL", "-EL -EB")),
        "/ / missing missing",  # A directory has a size but no contents.
        *(f"3.o -z {o}" for o in (
            "start-stop-visibility", "dead-reloc-in-nonalloc=x -z cet-report=y -z start-stop-visibility=z"))]),
    "glibc": ([START + "call f\n.data\n.p2align 3\n.quad _start\n", ".globl f\nf: ret\n"], [
        f"-pie {o} 1.o lib2.so" for o in ("", "-z nopack-relative-relocs",
        "-z nopack-relative-relocs --pack-dyn-relocs=relr")],
        {"lib2.ver": "GLIBC_2.5 { f; };", "soname": "libc.so.6"}),
    # GNU properties and PLTs with retpolines
    "cet": ([START + "call foo@plt\ncall bar@plt\ncall ifunc\n.weak undef\ncall undef@plt\n.data\n.quad ifunc\n",
             '.section .note.gnu.property,"a"\n.p2align 3\n.long 4,16,5\n.asciz "GNU"\n.long 0xc0000002,4,1,0\n'
             ".text\n.globl ifunc,ifunc2\n.type ifunc,@gnu_indirect_function\n.type ifunc2,@gnu_indirect_function\n"
             "ifunc: ret\nifunc2: ret\ncall ifunc2\n",
             '.section .note.gnu.property,"a"\n.p2align 3\n.long 4,16,5\n.asciz "GNU"\n.long 0xc0000002,4,3,0\n'
             ".text\n.globl foo,bar\nfoo: ret\nbar: ret\n",
             '.section .note.gnu.property,"a"\n.p2align 3\n.long 4,16,5\n.asciz "GNU"\n.long 0xc0000002,4,1,0\n'
             ".text\ncall foo@plt\ncall bar@plt\ncall ifunc\n", ""], [
        *(f"{z} {f}" for z in ("-z force-ibt", "-z shstk", "-z cet-report=warning", "-z cet-report=error",
        "-z retpolineplt",
                               "-z retpolineplt -z now -M", "-z retpolineplt -z shstk -M")
          for f in ("1.o 2.o 3.o", "-pie 2.o 1.o -z undefs", "-shared 2.o 1.o -z undefs", "2.o 3.o",
                    "-shared 4.o 2.o 3.o", "-shared 4.o -z undefs")),
        *(f"-z mark-plt {o}" for o in ("1.o 2.o 3.o -shared", "2.o 3.o -shared", "4.o 2.o 3.o -z force-ibt -shared",
                                       "1.o -z rel", "1.o 2.o 3.o -z nomark-plt")),
        "-z cet-report=error --noinhibit-exec 1.o 2.o 3.o", "-z cet-report=error -z cet-report=none 1.o 2.o 3.o",
        "-z cet-report=warning -z force-ibt 1.o 2.o 3.o", "-z cet-report 1.o 2.o 3.o", "-z cet-report=x 1.o",
        "-z cet-report=x --noinhibit-exec 1.o 2.o 3.o", "-z force-ibt -z retpolineplt 1.o 2.o 3.o",
        "--orphan-handling=error 1.o 2.o 3.o", "--orphan-handling=warn 1.o 2.o 3.o", "--orphan-handling=x 1.o",
        *(f"-shared {z} lib2.so" for z in ("", "-z force-ibt", "-z shstk", "-z cet-report=error"))]),
    # Compressed input sections, of which two allocated ones and one whose relocation is past the compressed data
    "compressed": ([
        START + ".rept 3\nnop\n.endr\n" + compressed(".rodata.a", 2, b"abcd" * 9,
        32) + ".reloc 24, R_X86_64_64, _start+1\n"
        + compressed(".data.b", 3, b"0123456789abcdef", 8, 2) + compressed(".debug_str", 0x30, b"foo\0bar\0foo\0")
        + ".Lstr:\n" + compressed(".debug_info", 0, bytes(4000), 4) + ".reloc 3000, R_X86_64_64, _start\n"
        ".reloc 40, R_X86_64_32, .debug_str+4\n" + compressed("other", 0, b"x" * 100, 1, 2),
        compressed(".debug_str", 0x30, b"bar\0" + b"".join(b"string%d\0" % i for i in range(300)), 1,
        2) + compressed(".debug_line", 0, b"")
        + '.section .debug_big,"",@progbits\n.fill 500000, 8, 0x1234567\n.quad _start\n.Lx = 1\n'
        '.section .debug_random,"",@progbits\n.rept 40000\n.Lx = .Lx * 0x5851f42d4c957f2d + 1\n.quad .Lx >> 32\n.endr\n'
        '.section .debug_tiny,"",@progbits\n.p2align 4\n.byte 1\n',
        '.section .debug_info,"0x800",@progbits,unique,1\n.zero 23\n', compressed(".debug_info", 0, b"abc", 1, 3),
        compressed(".debug_info", 0, b"abcd" * 99, 1, 1, lambda z: z[:9] + b"\xff" + z[10:]),
        compressed(".debug_str", 0x30, b"abc\0" * 9, 1, 1, lambda z: z[:-4]), compressed(".data", 3, b"abcd", 1, 2,
        lambda z: z[:-1]), ""], [
        *(f"{o} {f}" for f in ("1.o 2.o", "2.o 1.o") for o in (
            "", "-pie", "--gc-sections", "-S", "--compress-debug-sections=zlib",
            "--compress-debug-sections=zstd --build-id -M",
            "--compress-debug-sections=zlib --compress-sections=.debug_big=none", "--compress-debug-sections=none",
            "--compress-sections=o?her=zstd:5 --compress-sections .debug_[ib]*=zlib:9", "--compress-sections=*=zlib")),
        *(f"--threads=1 1.o {o}" for o in (
            "3.o", "4.o", "5.o", "5.o --noinhibit-exec", "6.o", "7.o", "--compress-sections=.debug_info=zlib:10 -M",
            "--compress-debug-sections=x", "--compress-sections=a", "--compress-sections=a=",
            "--compress-sections=a=b=c",
            "--compress-sections=a=zlib:", "--compress-sections=a=x:-1", "--compress-sections=[=zlib"))]),
    # The hash is of chunks of 1 MiB.
    "build-id": ([START + ".data\n.fill 300000, 8, 0x1234567\n", START], [
        f"{o} {f}" for o in ("--build-id", "--build-id=fast", "--build-id=md5", "--build-id=tree -shared",
        "--build-id --build-id=none",
                             "--build-id=0x1234567 -s", "--build-id=0x -pie", "--build-id=0xABg1h2", "--build-id=1234",
                             "--build-id --section-start=.note.gnu.build-id=0x1000000")
        for f in ("1.o", "2.o")]),
    # --strip-*, --discard-* and -z nosectionheader with references to and symbols of what is removed
    "strip": ([""".globl _start, gd, gt
.text
_start: ret
l: .quad .debug_x, ld, gd
gt: .quad .Lm
.section .debug_x,"",@progbits
.quad 1
ld: .quad 2
gd: .quad l
.section .debug_str,"MS",@progbits,1
.asciz "abc"
.section .debug_g,"G",@progbits,g,comdat
.quad 3
.section .text.g,"axG",@progbits,g,comdat
.globl g
g: ret
.section nonalloc,"",@progbits
.quad ld
nl: .quad 1
.section .debugalloc,"a",@progbits
.quad 7
.section .rodata.s,"aMS",@progbits,1
.Lm: .asciz "q"
.file "a.c"
""", """.globl f
.type f,@gnu_indirect_function
f: ret
.text
.quad f
call f
.section .debug_x,"",@progbits
.quad 9
y: .quad y,x
.globl x
x:
.section nonalloc,"",@progbits
.quad 1
nl: .quad nl
.data
.quad nl, y, x, .Lt
.section .rodata.n,"MS",@progbits,1
.Lt: .asciz "zz"
.section c_ident,"",@progbits
.quad __start_c_ident, __stop_c_ident
.section .text.L,"ax",@progbits
.Lk: ret
.quad .Lk
""", LINK_ORDER.replace("PIC", "#"), ""], [
        f"{m} {o} {f}" for m in ("", "-pie -z notext", "-shared -Bsymbolic -z notext", "--gc-sections --print-gc-sections")
        for o in ("-s", "-S", "-S -s", "-x", "-X", "--discard-none", "-X --discard-none", "-z nosectionheader", "-s -z separate-code",
                  "-z nosectionheader -z sectionheader", "-z nosectionheader -z separate-loadable-segments")
        for f in ("1.o 2.o", "2.o 1.o", "3.o")]),
    # Symbols of sections whose index is 65280 or more, one of them the value of SHN_ABS
    "many-sections": ([START + "call f; call hot; lea s(%rip), %rax; mov tls@gottpoff(%rip), %rax\n.data\n.quad .L.s+2, .rodata.str+2, local, ifunc, g\n"
                       ".altmacro\n.rept 65600\n.section .text.\\+,\"ax\",@progbits\nl\\+: ret\n.endr\n"
                       '.section .rodata.str,"aMS",@progbits,1\n.asciz "a"\ns: .L.s: .asciz "bc"\n'
                       '.section .text.f,"axG",@progbits,f,comdat\n.globl f\nf: inF: .cfi_startproc\nret\n.cfi_endproc\n'
                       '.section .text.g,"axG",@progbits,g,comdat\n.weak g\ng: local: ret\n.type ifunc,@gnu_indirect_function\nifunc: ret\n'
                       '.section .text.hot,"ax",@progbits\n.globl hot\nhot: ret\n.section .tdata,"awT",@progbits\n.globl tls\ntls: .long 1\n'
                       '.section .dead,"aw",@progbits\n.quad undefined, inF, abs, gabs\nabs = 5\n.globl gabs\ngabs = 6\n'
                       '.section .debug_x,"",@progbits\n.quad l65300, l65514, l65515, l65516, l65517, l65518, l65519, l65520, l65521, tls@dtpoff\n',
                       '.section .text.f,"axG",@progbits,f,comdat\n.globl f\nf: ret\nx: ret\n.data\n.quad f\n', ""], [
        f"--unresolved-symbols=ignore-all {o}" for o in (
            "1.o", "2.o 1.o", "--gc-sections 1.o", "--gc-sections --print-gc-sections 2.o 1.o", "-pie -z notext 1.o", "1.o 1.o")] + ["2.o 1.o"]),
    # Without addends, a shift, a number that is longer than necessary, an invalid symbol of R_X86_64_NONE. Each file has
    # SHT_RELA sections as well.
    "crel-header": ([*(START + 'call f\n.data\n.quad f\n.quad _start+8\n.section .rodata,"a"\n.long f-.\n# PATCH crel=' + t for t in (
        "080b0304", "088b000304", "0d0f03047c", "0c970003047c", "0c178300047c", "0c113f")), ".globl f\nnop\nf: ret\n"],
        [f"{i}.o 7.o {o}" for i in range(1, 7) for o in ("", "-pie --gc-sections")]),
    "crel-output": ([
        START + 'call f\ncall t\n.section .text.t,"ax"\nt: call _start\n.section .rodata,"a"\n.quad .text.t+1, f-.\n'
        '.section .g,"aG",@progbits,g,comdat\n.quad f\n.section .debug_x,"",@progbits\n.quad .text.t+1, f, .text\n',
        CREL + '.globl f\nf: call _start\n.section .text.t,"ax"\nt: call f\n.section .rodata,"a"\n.quad .text.t+2, _start-.\n.zero 999\n.quad t\n'
        '.section .g,"aG",@progbits,h,comdat\n.quad f\n.section .debug_x,"",@progbits\n.quad .text.t+2, f, .text\n.section .rodata.n,"a"\n.quad 1\n',
        CREL + '.section .rodata,"a"\n.section .text.t,"ax"\nnop\n'], [
        f"{o} {i}" for i in ("1.o 2.o", "2.o 1.o", "1.o 2.o 1.o 3.o -z muldefs", "3.o 2.o 1.o")
        for o in ("-r", "--emit-relocs -pie -z notext", "-r --unique", "--emit-relocs --gc-sections", "-r -T discard.t", "-r -T rela.t",
                  "-r -T crel.t", "-r -T moved.t", "--emit-relocs -T moved.t", "-r --force-group-allocation", "-r -S",
                  "--emit-relocs --icf=all -M --threads=1", "-r -z nosectionheader")],
        {"discard.t": "SECTIONS { /DISCARD/ : { *(.text.t) } }", "rela.t": "SECTIONS { .rela.rodata : { *(.rela.rodata) } }",
         "crel.t": "SECTIONS { .crel.rodata : { *(.crel.rodata) } }",
         "moved.t": "SECTIONS { .a : { *(.rodata .text.t) } .debug_y 0 : { *(.debug_x) } }"}),
    # "# PATCH" changes st_shndx and adds a SHT_SYMTAB_SHNDX section, see patch().
    "reserved-index": ([*(START + "l: ret\n.globl g\ng: ret\n.data\n.quad l, g\n# PATCH " + t for t in (
        "l=0xff05", "g=0xff05", "l=0xfff2", "l=0xffff", "g=0xffff", "l=0xffff g=0xffff", "l=0xffff:2 g=0xffff:2", "l=0xffff:0 g=0xffff:0",
        "l=0xffff:4294967295", "g=0xffff:999", "l=0xffff:2 entries=2", "l=0xffff:2 entries=99", "g=0xfff1", "l=1 g=1", "l=99", "g=99")), ""],
        [*(f"{o} {i}.o" for i in range(1, 17) for o in ("", "-pie")), *(f"--noinhibit-exec {i}.o" for i in (1, 2, 3, 6, 7, 8, 9, 10, 11, 15, 16)),
         "2.o 2.o", "2.o 13.o"]),
    # SHF_LINK_ORDER, .ctors, and what __start_ symbols keep
    # A copy and a common symbol of more than 4 GiB. Another one follows each.
    "large-bss": ([START + ".comm c1,0x123456789,8\n.comm c2,8,8\n.data\n.quad big, small, c1, c2\n",
                   ".bss\n.globl big, small\n.type big,@object\n.type small,@object\nbig: .zero 0x133333333\n.size big,.-big\n"
                   "small: .zero 7\n.size small,.-small\n"], ["1.o lib2.so -z notext -no-pie -Map=-"]),
    # Input sections with the names of the linker's
    "synthetic-names": ([START + "call f@PLT\nmovq g@GOTPCREL(%rip), %rax\n.data\n.quad _start, f\n" + "".join(
        f'.section {name},"{flags}",@{type}\n.byte 0\n.p2align {p2}\n.byte 0\n' for name, flags, type, p2 in (
            (".interp", "a", "progbits", 0), (".got", "aw", "progbits", 4), (".got.plt", "aw", "nobits", 1),
            (".plt", "ax", "progbits", 5), (".eh_frame_hdr", "a", "progbits", 3), (".relro_padding", "aw", "nobits", 2),
            (".note.package", "a", "note", 1), (".iplt", "ax", "progbits", 0), (".bss.rel.ro", "aw", "progbits", 0))),
        functions("f") + ".globl g\ng:\n"],
        ["1.o -pie --unresolved-symbols=ignore-all", "1.o lib2.so -Map=-", "1.o lib2.so --package-metadata={} -Map=-",
         "1.o lib2.so -shared -z now --pack-dyn-relocs=relr", "1.o lib2.so -z nosectionheader"]),
    # A section without contents between others in .data and .text
    "nobits-in-progbits": ([START + "".join(
        f'.section .{name},"{flags}",@{type}\n.fill 99, 1, {value}\n'
        for name, flags in (("data", "aw"), ("text", "ax"))
        for name, type, value in ((name, "progbits", 1), (name + ".x", "nobits", 0), (name + ".y", "progbits", 2)))],
                           ["1.o"]),
    # .text has SHF_LINK_ORDER sections, and .text.N no priority like .ctors.N.
    "link-order-text": ([START + "".join(
        f'.section .text.{i},"ax{"o" * bool(to)}",@progbits{to}\n.byte {i}\n'
        for i, to in ((5, ""), (9, ""), (1, ""), (7, ",.text.1"), (3, ",.text.5")))], ["1.o"]),
    "link-order": ([LINK_ORDER.replace("PIC", ""), LINK_ORDER.replace("PIC", "#"), """.section .text.b2,"ax",@progbits
b2: ret
.section meta,"awo",@progbits,.text.b2
.quad b2
.section .ctors.00050,"aw",@progbits
.quad b2
.section foo,"aw",@progbits
.quad 5
.section .text.lsda,"ax",@progbits
.cfi_startproc
.cfi_lsda 0x1b, x1
ret
.cfi_endproc
.section .gcc_except_table.x,"ao",@progbits,.text.lsda
x1: .byte 255,255,1,0
.section .text.lsda2,"ax",@progbits
.cfi_startproc
.cfi_lsda 0x1b, x2
ret
.cfi_endproc
.section .gcc_except_table.y,"ao",@progbits,.text.lsda2
.globl x2
.hidden x2
x2: .byte 255,255,1,0
""",
                    *2 * ['.section .text.g,"axG",@progbits,g,comdat\n.globl g\ng: ret\n.section m,"ao",@progbits,.text.g\n.quad 1\n'],
                    START + '.section .rodata.str,"aMS",@progbits,1\n.asciz "a"\n.section m,"ao",@progbits,.rodata.str\n.quad 1\n', ""], [
        *(f"--threads=1 {o} {f}" for o in ("", "--gc-sections --print-gc-sections", "--gc-sections -z nostart-stop-gc") for f in (
            "1.o 3.o", "3.o 1.o", "1.o 4.o 5.o", "1.o 4.o -u g", "--section-start=.text=0x900000 -Tdata=0x800000 1.o 3.o")),
        *(f"--threads=1 {o} {g} 2.o 3.o" for o in ("-pie", "-shared") for g in (
            "", "--gc-sections", "--gc-sections -z nostart-stop-gc", "-z nopack-relative-relocs", "--section-start=meta=0x900000")),
        "-pie --gc-sections 1.o 3.o lib2.so", "-u __start_foo --gc-sections 1.o", "6.o",
        *(f"-shared -z start-stop-visibility={v} 2.o" for v in ("default", "internal", "hidden", "protected", "x"))]),
    # The text is longer than the buffer of a FILE.
    "disk-full": ([START, ""], ["--dependency-file=/dev/full 1.o " + " ".join(LONG_NAMES), "-Map=/dev/full 1.o"],
                  {name: "SECTIONS {}" for name in LONG_NAMES}),
    # What sections that are kept without a reference keep: by SHF_ALLOC, SHF_GNU_RETAIN, type and group
    "roots": ([START + "".join(f'.section {n},"{f}",@{t}\n.quad .text.{i}\n.section .text.{i},"ax",@progbits\nret\n'
                               for i, (n, f, t) in enumerate((
                                   (".n1", "", "note"), (".n2", "a", "note"), (".n3", "G", "note,g3"), (".n4", "aG", "note,g4"),
                                   (".n5", "R", "note"), (".x6", "", "progbits"), (".x7", "R", "progbits"), (".x8", "a", "progbits"),
                                   (".x9", "aR", "progbits"), (".xa", "GR", "progbits,ga"), (".jcr", "", "progbits"),
                                   (".init_array.1", "aw", "progbits"), (".x9", "G", "progbits,gb")))), ""],
              ["-no-pie --gc-sections --print-gc-sections 1.o"]),
    # The first reference to foo is that of an FDE, which does not keep it.
    "fde-first": ([START + """.section .text.foo,"ax"
.globl foo
foo: ret
.section .eh_frame,"a",@unwind
.long 16, 0
.byte 1
.asciz "zR"
.byte 1, 0x78, 16, 1, 0x1b, 0, 0, 0
.long 16, 24, foo-., 1
.quad 0
""", '.section .init_array,"aw",@init_array\n.quad foo\n', ""], ["--gc-sections 1.o 2.o", "--gc-sections 1.o"]),
    # Global, hidden, local and exported ifuncs, by all combinations of calls, GOT loads and addresses
    "ifunc": ([START + """.macro ifunc names:vararg
.irp n, \\names
.type \\n,@gnu_indirect_function
\\n: nop
.size \\n, 1
.endr
.endm
.globl f1, f2, f3, f4, f5, f6, h1, h2, unused
.hidden h1, h2
ifunc f1, f2, f3, f4, f5, f6, h1, h2, l1, l2, l3, l4, l5, unused, unused2
call f1@plt
call f2@plt
mov f2@gotpcrel(%rip), %rax
call *f3@gotpcrel(%rip)
cmp f4@gotpcrel(%rip), %rax
call h1
mov h2@gotpcrel(%rip), %rax
lea h2+1(%rip), %rax
call l1
mov l2@gotpcrel(%rip), %rax
mov l3@gotpcrel(%rip), %rax
call l3
mov l4@gotpcrel(%rip), %rax
lea l4(%rip), %rax
call l4+2
call g
mov g@gotpcrel(%rip), %rax
.data
.quad f4, f5+3, l4, l5, h1
.section .debug_x,"",@progbits
.quad f1, f5, l1, l5, f1, unused, unused2
""", ".globl c1, c2\n.type c1,@gnu_indirect_function\nc1: ret\nlocal: ret\n.type local,@gnu_indirect_function\n.globl f7\n"
               ".hidden f7\n.type f7,@gnu_indirect_function\nf7: ret\nc2: call c1\nmov $c1, %eax\nmov $local, %eax\ncall local\ncall f7\n"
               # A section and a CIE that refer to nothing else
               ".text\nlocal2: ret\n.type local2,@gnu_indirect_function\n.globl g2\n.section .text.g2,\"ax\",@progbits\ng2: .cfi_startproc\n.cfi_personality 0x1b, local3\ncall local2\n"
               ".cfi_endproc\n.text\nlocal3: ret\n.type local3,@gnu_indirect_function\n"
               ".data\n.quad g2\n",
               START + "call c1\n.globl r\nr: .long __rela_iplt_start-., __rela_iplt_end-.\n", IBT + START + "call i\ncall j\n.type i,@gnu_indirect_function\n"
               "i: ret\n.data\n.quad i, _GLOBAL_OFFSET_TABLE_\n", START + "mov $f, %eax\n.quad __rela_iplt_end\n",
               ".globl g\n.type g,@gnu_indirect_function\ng: ret\n.globl f1, j\nj: call f1\n"], [
        f"--threads=1 {o} {f}" for o in ("-static", "-pie", "-no-pie --gc-sections", "-shared", "-shared -Bsymbolic", "-pie --export-dynamic -z now",
                             "-pie --apply-dynamic-relocs -z nopack-relative-relocs", "-static --apply-dynamic-relocs",
                             "-pie --gc-sections --export-dynamic", "-static -z nopack-relative-relocs")
        for f in ("1.o lib2.so", "2.o 3.o", "4.o lib2.so", "1.o 2.o 6.o", "5.o 2.o")] + [
        f"1.o lib2.so {o}" for o in ("--unique -z now -Map=-", "--shuffle-sections=.got.plt=-1 -Map=-")]),
    "versions": ([START + functions(*"foo1 foo2 foo3 a ab abc _Z1fv _Z1gi _ZN2ns1hEv dyn1 dyn2 plain".split()) + """
.symver foo1,foo@v1
.symver foo2,foo@@v2
.symver foo3,ab3@v1
.hidden hidden
.globl hidden, common, c1
.weak weak, undef
hidden: weak: ret
.comm common,4,4
.symver c1,plain@v1
c1: ret
call undef
call foo
call x
call __bss_start
.data
.quad foo, foo1, a, x, common, plain
""", REFER, functions(*"ar1 ar2 arv".split()) + ".symver arv,ar3@@v1\n",
                  START + "call ar1\n.globl e, e2\ne:\ne2: ret\n.symver e2,e@@none\n", START + "call x@plt\n.weak n\ncall n\nmov ydata@gotpcrel(%rip), %rax\n"
                  "mov $ydata, %eax\nmov $y, %eax\n.symver xo,x@v1\ncall xo\n.symver zo,z@v1\ncall zo\n.weak \"w@v1\"\ncall \"w@v1\"\n",
                  functions(*"x1 x2 y z1".split()) + ".symver x1,x@v1\n.symver x2,x@@v2\n.symver z1,z@v1\n.data\n.globl ydata\n"
                  ".type ydata,@object\n.size ydata,4\nydata: .long 1\n"], [
        *(f"--threads=1 {o} --version-script={v}.ver {f}" for v in range(1, 9) for f in ("1.o lib2.so", "1.o 2.o lib2.so")
          for o in ("-shared", "-pie --export-dynamic")),
        *(f"--threads=1 -shared {o} 1.o 4.o root/lib/liba.a lib2.so" for o in (
            "", "--dynamic-list=dyn", "--dynamic-list=dyn -Bsymbolic", "--export-dynamic-symbol=dyn1",
            "--export-dynamic-symbol='d*' -Bsymbolic", "--export-dynamic-symbol-list=dyn -Bsymbolic-functions",
            "--dynamic-list=dyn --version-script=1.ver", "--exclude-libs=ALL", "--version-script=2.ver --undefined-version",
            "--trace-symbol=foo@v1 --trace-symbol=foo --trace-symbol=x@v1")),
        *(f"--threads=1 -shared {o} 1.o 2.o root/lib/liba.a" for o in (
            "--version-script=3.ver", "--version-script=3.ver --dynamic-list=dyn",
            "--version-script=3.ver --export-dynamic-symbol='d*' -Bsymbolic", "--version-script=3.ver --exclude-libs=ALL",
            "--version-script=4.ver --exclude-libs=ALL", "--version-script=3.ver --dynamic-list=dyn -Bsymbolic")),
        *(f"--threads=1 -shared {o} --version-script=10.ver 1.o root/lib/liba.a" for o in ("", "--exclude-libs=ALL")),
        *(f"--threads=1 {o} --dynamic-list=dyn 1.o lib2.so" for o in ("-pie", "-no-pie", "-pie --gc-sections", "-no-pie --gc-sections -u foo@v1")),
        *(f"--threads=1 {o} 5.o lib2.so" for o in ("-no-pie", "-pie", "-shared --version-script=1.ver --undefined-version",
                                                   "-no-pie --gc-sections", "-no-pie --hash-style=both", "-shared -soname=v1")),
        *(f"--threads=1 -shared --version-script={v}.ver 1.o" for v in ("no", "e1", "e2", "e3", "e4", "e5", "e6", "e7", "e8")),
        *(f"--threads=1 -shared --dynamic-list={v} 1.o" for v in ("no", "e1.ver", "e9.ver", "3.ver"))], {
        "lib2.ver": "v1 { y*; }; v2 {};",
        "1.ver": 'v1 { foo; a; extern "C++" { ns::*; "g(int)" }; global: ab*; local: *; };\n# c\nv2 { dyn2; } v1;',
        "2.ver": "{ global: a*; extern \"C\" { \"foo\"; }; /* */ local: *; };", "3.ver": "v1 {}; v2 {};",
        "4.ver": "v1 { local: foo*; a; }; v2 { global: *; a; none; local: *; };", "5.ver": "v1 { *; }; v2 { *; };",
        "6.ver": "v1 { local: *; }; v2 { local: foo; }; v3 { extern \"C++\" { *; }; plain; };", "7.ver": "{ local: foo; };",
        "8.ver": "v2 { [a-c]*; ?oo; }; v1 { a?; }; v0 { hidden; common; weak; };",
        "dyn": '{ dyn1; a*; "foo"; extern "C++" { "f()"; ns*; }; none; };',
        "e1.ver": "v1 { a; ", "e2.ver": "v1 { a; } v0 x;", "e3.ver": "{ a; }; v1 { b; };", "e4.ver": "v1 { b; }; { a; };",
        "e5.ver": 'v1 { extern "D" { a; }; };', "e6.ver": "/* v1", "e7.ver": '\n v1 { "a; };', "e8.ver": "v1 { a[; };\n",
        "e9.ver": "{ a; local: b; };", "10.ver": "v1 {}; v2 { x; y*; };"}),
    "defsym": ([START + """call f
mov a1@gotpcrel(%rip), %rax
mov r1@gotpcrel(%rip), %rax
movzbl a1@gotpcrel(%rip), %eax
lea r2(%rip), %rax
.globl var, abs, t
abs = 0x1234
.type var,@object
.size var,8
.data
.p2align 3
var: .quad a1, r1, r2, high, t2, w
.weak w
.section .tdata,"awT",@progbits
.long 7
t: .long 1
""", ".globl r2, dup\nr2: ret\ndup: nop\n", ".globl f, g\n.type f,@function\nf: ret\n.section .text.g,\"ax\"\ng: ret\n"], [
        f"{pic} {o} --defsym a1=0x10 --defsym=r1=var+8 --defsym high=0xffffffff80000000 --defsym t2=t 1.o 2.o {files}"
        for pic in ("-pie", "-no-pie", "-shared -Bsymbolic -z notext")
        for o, files in (("", "3.o"), ("--threads=1 -Map=- --cref", "lib2.so"),
                         ("--gc-sections --print-gc-sections", "3.o"),
                         ("--defsym r2=a1 -y r2 -y f -z nopack-relative-relocs", "3.o"),
                         ("--defsym r2=r1-a1 --defsym f=abs --version-script=v.ver", "3.o"),
                         ("--defsym w=abs|1 --defsym dup=f --export-dynamic", "3.o"))] + [
        f"--threads=1 --defsym a1=0 --defsym r1=0 --defsym high=0 --defsym t2=0 {o} 1.o 2.o 3.o"
        for o in ("--defsym x=nosuch", "--defsym x", "--defsym x=", "--defsym =1", "--defsym x=1+", "--defsym 'x=(1'",
                  "--defsym x=1/0", "--defsym x=1%0", "--defsym x=.", "--defsym x=r2+f", "--defsym x=1x", "--defsym '1x=1'",
                  "--defsym x=r2-f --defsym y=x*2", "--defsym g=1 --gc-sections", "--defsym x=g --gc-sections",
                  "--defsym x=x", "--defsym x=y --defsym y=1", "--defsym _start=f", "--defsym end=5 --defsym _end=end",
                  "--defsym x=_end --defsym y=__ehdr_start+1 --defsym z=_etext-y", "--defsym x=lib_f",
                  "--defsym dup=1 2.o", "--defsym x=1 2.o", "--defsym __wrap_f=g --wrap f", "--defsym f=r2 --wrap f",
                  "--defsym __real_f=g --wrap f", "--defsym r2=1 --wrap r2", "--defsym x=nosuch -u nosuch",
                  "--defsym x=1 --undefined-glob x", "--defsym x=1 --defsym x=x+1 -y x", "--defsym x=f --icf=none -shared",
                  "--defsym __start_foo=1 --defsym _GLOBAL_OFFSET_TABLE_=2", "--defsym _DYNAMIC=1 -shared",
                  "--defsym __ehdr_start=5 --defsym etext=6 --defsym __bss_start=7", "--defsym x=abs --strip-all -pie",
                  "--defsym x=f --discard-all --version-script=v.ver -shared")],
        {"v.ver": "{ global: var; r2; local: *; };"}),
    "assignments": ([START + """.globl d
.quad p1, p2, p5
.data
.p2align 4
d: .quad 1
.bss
.globl b
b: .zero 24
""", ".globl big, p2\n.data\nbig: .quad late\np2: .quad 0\n", ".globl f\nf: ret\n"], [
        f"{o} -T {t}.t 1.o {files}" for t in ("ops", "sections", "provide", "dot")
        for o, files in (("-pie", "2.o"), ("-no-pie", "--start-lib 2.o --end-lib"),
                         ("--threads=1 -Map=-", "2.o"), ("-shared --gc-sections --print-gc-sections -z notext", "2.o lib2.so"))] + [
        f"--threads=1 {o} -T {t}.t 1.o 2.o" for o in ("", "--noinhibit-exec")
        for t in ("bad-align", "bad-section", "bad-assert", "moving", "bad-constant", "bad-name", "bad-end")],
        {"ops.t": """a = 7 + 3 * 2 - 1; b1 = (7 + 3) * 2 % 6; c = 1 << 3 | 1 ^ 7 & 12; d1 = 1 < 2 && 3 >= 4 || !5; e = ~0 >> 60;
f = 1 ? 2 ? 3 : 4 : 5; g = -1; h = 0x1F + 1fH + 2K + 1M; i = MAX(3, 9) - MIN(4, 2); j = LOG2CEIL(9) + LOG2CEIL(1);
k = ALIGN(0x1234, 0x1000); l = DEFINED(a) + DEFINED(late) * 2 + DEFINED(d) * 4 + DEFINED(nosuch) * 8; late = 1;
m = CONSTANT(MAXPAGESIZE) + CONSTANT(COMMONPAGESIZE); n = SEGMENT_START("text", 0x77); o = 5; o += 2; o *= 3; o <<= 2;
o -= 4; o /= 5; o |= 0x30; o &= 0x3c; o ^= 1; q = d; q += 8; r = d; r |= 1; s = d | 3; t = d & ~15; u = d - b; v = +d;
"quoted" = "a" + 1; p1 = 1; p5 = 1; w = d ^ 5; x = ABSOLUTE(d) + 1; y = ALIGN(d, 64); z = a != 12; HIDDEN(hid = d + 1);
/* a comment */ # another
ASSERT(a == 12, "a"); chk = ASSERT(1, "unused");
""", "sections.t": """p1 = ADDR(.data); p2 = LOADADDR(.data); p5 = SIZEOF(.data); a = SIZEOF(.nosuch); b1 = ALIGNOF(.data); c = SIZEOF(.bss);
e = SIZEOF_HEADERS; f1 = ADDR(.bss) + SIZEOF(.bss); g = ADDR(.text) - ADDR(.data); late = _end - _edata; h = d + g; i = etext;
j = __bss_start; k = __ehdr_start + 4; l = __executable_start; m = SIZEOF(.dynsym);
""", "provide.t": """PROVIDE(p1 = q1 + 1); PROVIDE(q1 = d); PROVIDE(unused = nosuch); PROVIDE_HIDDEN(p2 = 9); PROVIDE(p5 = big);
PROVIDE(d = 1); PROVIDE(late = b); PROVIDE(p1 = 5); HIDDEN(z = q1); PROVIDE(_end = 3); PROVIDE(b = 1);
""", "dot.t": """p1 = .; . = ALIGN(4096); p5 = .; . += 16; late = . + 1; q = ABSOLUTE(.); . = . | 3; r = .; PROVIDE(p2 = .); s = ALIGN(8);
ASSERT(. > 1, "dot"); t = ALIGN(., 32);
""", "bad-align.t": "p1 = 1; p5 = 1; late = 1; a = ALIGN(3); b = ALIGN(5, 6);", "bad-section.t":
        "p1 = ADDR(.nosuch); p5 = ALIGNOF(.nosuch2); late = LOADADDR(.nosuch); a = SIZEOF(.nosuch);", "bad-assert.t":
        'p1 = 1; p5 = 1; late = 1; ASSERT(0, "first"); ASSERT(d < b, "not shown"); ASSERT(p1 == 2, "second");', "moving.t":
        "p1 = p5 + 1; p5 = p1 + 1; late = p1;", "bad-constant.t": "p1 = CONSTANT(FOO);", "bad-name.t": "p1 = @;",
        "bad-end.t": "p1 = 1; p5 = 1; late = 1; /* no end"}),
    "layout-errors": (["""
.globl _start
_start: call nosuch
.data
.quad 1
.section foo,"aw"
.quad 2, alsonot
"""], [f"--threads=1 {o} 1.o" for o in ("--section-start=.data=0x500000 --section-start=foo=0x500004", "--section-start=.data=0x1000",
        "--defsym x=y", "-shared --section-start=foo=0x10", "--gc-sections --icf=none -e nosuch")]),
    "just-symbols": ([START + ".globl own\nown: call f\nmov v@gotpcrel(%rip), %rax\nlea v(%rip), %rax\n.data\n.quad v, f\n",
        ".globl f, v\nf: call undef\nlocal: ret\n.data\n.quad 1\n.type v,@object\n.size v,8\nv: .quad local\n.comm c,8,8\n"], [
        f"{o} 1.o --just-symbols{s}2.o" for o in ("-no-pie", "-pie -z notext", "-shared -z notext --cref", "--gc-sections -Map=-") for s in ("=", " ")] + [
        "1.o 2.o --just-symbols=2.o", "1.o --just-symbols=1.o", "--just-symbols=2.o", "1.o --just-symbols=nosuch", "1.o --just-symbols=t",
        "-b binary t -b elf --no-pie 1.o -b binary --just-symbols=2.o", "1.o --start-lib --just-symbols=2.o --end-lib"], {"t": "f = 1;"}),
    "emit-relocs": (["""
.globl _start, f, tls, ifunc
.hidden hidden
.globl hidden
.section .text.a,"ax",@progbits
_start: .cfi_startproc
call f
call weak
lea .Lstr(%rip), %rax
lea lstr+1(%rip), %rax
lea .rodata.str1.1+5(%rip), %rax
mov .data@gotpcrel(%rip), %rax
mov f@gotpcrel(%rip), %rax
mov tls@gottpoff(%rip), %rax
leaq tls@tlsgd(%rip), %rdi
call __tls_get_addr@plt
lea ifunc(%rip), %rax
call ifunc
nop
.reloc .-1, R_X86_64_NONE, f
.cfi_endproc
local: call local
hidden: ret
.type ifunc,@gnu_indirect_function
.set ifunc, hidden
.section .rodata.str1.1,"aMS",@progbits,1
.asciz "unused"
.Lunused: .asciz "abc"
.Lstr: lstr: .asciz "abc"
.data
.Ldata: .quad local, .Lstr, .rodata.str1.1+7, .bss+4, tls@size
.section .debug_info,"",@progbits
.quad .text.a, local, .Lstr, tls@dtpoff, .debug_str+1, dead2
.section .debug_str,"MS",@progbits,1
.asciz "ab"
.section .tdata,"awT",@progbits
tls: .quad 1
.bss
.space 8
.comm common, 16, 8
.weak weak
""", """.globl f
.section .text.f,"ax",@progbits
.p2align 4
f: .cfi_startproc
.cfi_personality 0x1b, person
.cfi_lsda 0x1b, .Lexc
call .text.f+4
call hidden
lea common(%rip), %rax
.cfi_endproc
.section .gcc_except_table,"a",@progbits
.Lexc: .long .text.dead-., 0
.section .text.dead,"ax",@progbits
.globl dead2
dead2: .cfi_startproc
.cfi_personality 0x1b, person
call dead2
.cfi_endproc
.text
person: ret
.section .rodata.str1.1,"aMS",@progbits,1
.asciz "abc"
.Lxyz: .asciz "xyz"
.data
.quad .Lxyz
.section custom,"aw"
.quad custom, f
.section .debug_info,"",@progbits
.quad .text.dead, .Lxyz, custom
.section nonalloc
.quad 0, f
.comm common, 8, 16
""", """.section .text.g,"axG",@progbits,g,comdat
.weak g
g: .cfi_startproc
call .Lg
.Lg: ret
.cfi_endproc
.section .rodata.g,"aG",@progbits,g,comdat
.quad g
.section .meta,"ao",@progbits,.text.g
.quad .text.g
.section .gcc_except_table,"a",@progbits
.quad .text.g
.section .debug_x
.quad .text.g, .rodata.g
.section .init_array.5,"aw",@init_array
.quad g
.section .init_array.3,"aw",@init_array
.quad .Li
.section .init,"ax"
.Li: call g
""", ".globl ext\next: ret\n"], [f"--emit-relocs {o} 1.o 2.o" for o in ("", "-q --hash-style=sysv", "--gc-sections", "--gc-sections --print-gc-sections", "--discard-all", "--discard-locals",
        "--discard-none", "--strip-debug", "--strip-debug --gc-sections", "-O0", "--unique", "--unique --gc-sections", "-pie", "-Map=- --cref", "--no-relax", "--image-base=0x1000000 -z separate-code",
        "--compress-debug-sections=zlib", "--compress-sections=.rela.data=zlib", "--compress-sections=nonalloc=zlib", "-z keep-text-section-prefix",
        "--defsym weak=f --wrap f --defsym __wrap_f=0", "-z dead-reloc-in-nonalloc=nonalloc=5", "--build-id=sha1 --eh-frame-hdr", "--no-gnu-unique --orphan-handling=warn",
        "-z nosectionheader", "--strip-all", "-T default.t", "-T default.t --gc-sections --orphan-handling=warn", "-T discard.t", "-T relocs.t", "-T relocs.t --unique", "-T eh.t", "insert.t", "-T default.t -Map=-",
        "-dynamic-linker=/ld.so lib.so", "-dynamic-linker=/ld.so lib.so -T default.t", "-O2 --no-branch-to-branch", "-O1 --icf=none")] + [
        f"--emit-relocs {o}" for o in ("1.o 2.o 3.o 3.o", "3.o 1.o 2.o 3.o", "3.o 3.o 1.o 2.o --gc-sections", "3.o 3.o 1.o 2.o -T default.t", "-shared 2.o", "-shared -z notext 1.o 2.o 3.o -Bsymbolic",
        "3.o -e 0 lib.so", "2.o 1.o -b binary default.t", "3.o -e g --gc-sections -u g", "2.o 1.o --start-lib 3.o --end-lib", "2.o 1.o 3.o --force-group-allocation -z nognustack")],
        {"default.t": "SECTIONS { . = 0x10000; .text : { *(.text .text.*) } .data : { *(.data) } .rodata : { *(.rodata .rodata.*) } .bss : { *(.bss COMMON) } }",
         "discard.t": "SECTIONS { /DISCARD/ : { *(.debug_info) *(custom) *(.comment) } .data : { *(.data) *(.tdata) } .text : { *(.text*) } }",
         "relocs.t": "SECTIONS { .rela.text : { *(.rela.text*) BYTE(1) } .rela.dyn : { *(.rela*) } .text : { *(.text*) } .rela.data : { *(.rela.dyn) } .data : { *(.data) } }",
         "eh.t": "SECTIONS { .text : { *(.text*) } .eh : { *(custom) *(.eh_frame) } . = 0x400000; .data : { *(.data) } }",
         "insert.t": "SECTIONS { .foo : { *(custom) } } INSERT AFTER .rela.text; SECTIONS { .foo2 : { *(nonalloc) } } INSERT BEFORE .debug_info;"}),
    # What -r writes for relocations to discarded sections, depending on the section and the kind of relocation
    "relocatable-dead": ([*2 * ['.section .text.d,"axG",@progbits,d,comdat\nnop\nd: nop\n' + "".join(
        f'.section {name},""\n.quad d + 1\n.long d - ., d + 2\n.reloc ., R_X86_64_GOTOFF64, d\n.quad 5\n' for name in (".debug_x", ".debug_loc", ".other"))], ""],
                         ["-r 1.o 2.o", "-r --noinhibit-exec 1.o 2.o", "-r -z dead-reloc-in-nonalloc=.other=7 1.o 2.o"]),
    "relocatable": (["""
.globl _start, f, tls, ver, ifunc
.hidden hidden
.internal internal
.globl hidden, internal
.section .text.a,"ax",@progbits
_start: .cfi_startproc
call f
call weak
lea .Lstr(%rip), %rax
lea lstr+1(%rip), %rax
mov .data@gotpcrel(%rip), %rax
mov tls@gottpoff(%rip), %rax
call ifunc
.cfi_endproc
local: call local
hidden: ret
internal: ret
.type ifunc,@gnu_indirect_function
.set ifunc, hidden
ver: ret
.symver ver, ver1@v1
.symver ver, ver2@@v2
.section .rodata.str1.1,"aMS",@progbits,1
.asciz "unused"
.Lstr: lstr: .asciz "abc"
.data
.quad local, .Lstr, .rodata.str1.1+7, .bss+4, undefined
.section .debug_info,"",@progbits
.quad .text.a, local, .Lstr, tls@dtpoff, .debug_str+1, dead2
.long undefined
.section .debug_str,"MS",@progbits,1
.asciz "ab"
.section .tdata,"awT",@progbits
tls: .quad 1
.bss
.space 8
.comm common, 16, 8
.local localcommon
.comm localcommon, 4, 4
.weak weak
.section .excluded,"axe",@progbits
.byte 1
.section .note.GNU-stack,"x"
.section .init_array.5,"aw",@init_array
.quad f
.section .init_array.3,"aw",@init_array
.quad f
.type gnuunique,@gnu_unique_object
gnuunique:
.addrsig
.addrsig_sym f
""", """.file "2.c"
.globl f
.section .text.f,"ax",@progbits
.p2align 4
f: .cfi_startproc
.cfi_personality 0x1b, person
.cfi_lsda 0x1b, .Lexc
call .text.f+4
call hidden
lea common(%rip), %rax
.cfi_endproc
.section .gcc_except_table,"a",@progbits
.Lexc: .long .text.f-., 0
.text
person: ret
.section .rodata.str1.1,"aMS",@progbits,1
.asciz "abc"
.Lxyz: .asciz "xyz"
.data
.quad .Lxyz
.section custom,"aw"
.quad custom, f
.section .debug_info,"",@progbits
.quad .text.f, .Lxyz, custom
.section .debug_ranges,"",@progbits
.quad undefined, f
.section nonalloc
.quad 0, undefined, f
.section .plt,"ax",@progbits
.quad f
.section .text.jt,"ax",@llvm_cfi_jump_table,8
jmp f
.balign 8, 0xcc
.section retained,"aR"
.quad f
.comm common, 8, 16
.section .note.gnu.property,"a",@note
.long 4, 16, 5
.asciz "GNU"
.long 0xc0000002, 4, 3, 0
.section .deplibs,"MS",@llvm_dependent_libraries,1
.asciz "a"
.addrsig
.addrsig_sym custom
""", """.data
.quad g
.section .text.nocomdat,"axG",@progbits,n
n: call g
.section .text.g,"axG",@progbits,g,comdat
.weak g
g: .cfi_startproc
call .Lg
.Lg: ret
glocal: .quad common
.cfi_endproc
.section .rodata.g,"aG",@progbits,g,comdat
.quad g, glocal
.section .meta2,"aoG",@progbits,.text.g,g,comdat
.quad .text.g
.section .meta,"ao",@progbits,.data
.quad .data
.section .meta,"ao",@progbits,.text.nocomdat
.quad 5
.section .data.signature,"awG",@progbits,signature,comdat
.byte 1
.section .data.n,"awG",@progbits,n
.quad n
.section .gcc_except_table,"a",@progbits
.quad .text.g
.section .debug_x
.quad .text.g, .rodata.g
""", """.globl ext
ext: ret
.section .text.h,"axG",@progbits,h,comdat
h: ret
.section .meta,"ao",@progbits,.text.h
.quad 1
"""], [f"-r {o} 1.o 2.o 3.o 3.o" for o in ("", "--gc-sections -e _start", "--gc-sections -e _start --print-gc-sections", "--gc-sections", "--gc-sections -u g", "--discard-all", "--discard-locals",
        "--discard-none", "--strip-debug", "--strip-all", "--emit-relocs", "-O0", "-O2", "--unique", "--unique --gc-sections -e g", "-Map=- --cref", "--print-map --unique",
        "--force-group-allocation", "--force-group-allocation --gc-sections -e g", "--build-id", "--build-id=0x1234", "--compress-debug-sections=zlib", "--compress-sections=nonalloc=zlib",
        "--defsym new=f --defsym abs=5", "--wrap f --defsym __wrap_f=0", "-z dead-reloc-in-nonalloc=nonalloc=5 -z dead-reloc-in-nonalloc=.debug*=7", "--no-gnu-unique", "--orphan-handling=warn", "--image-base=0x10000",
        "-shared", "-pie", "--export-dynamic", "-z nosectionheader", "-shared -pie -E --icf=none", "--emit-relocs --strip-all", "--no-undefined", "-z defs --noinhibit-exec", "-d --warn-common",
        "-T default.t", "-T default.t --unique", "-T default.t --gc-sections -e f --orphan-handling=warn", "-T discard.t", "-T relocs.t", "-T groups.t", "-T eh.t", "-T got.t", "-T default.t -Map=-", "-T regions.t", "insert.t", "-T relro.t",
        "--version-script=v.ver", "-dynamic-linker=/ld.so", "--package-metadata=x", "-z execstack -z wxneeded -z nobtcfi", "-z nognustack", "-z max-page-size=4096 -z separate-code", "--no-rosegment -z norelro", "--entry=nothing",
        "-Ttext=0x1000", "--section-start=custom=0x100", "--hash-style=both", "-z force-ibt -z cet-report=error", "--no-merge-exidx-entries", "--color-diagnostics=never -z rel -z rela", "--threads=1")] + [
        f"-r {o}" for o in ("3.o 1.o", "2.o", "4.o", "4.o 4.o", "-T relro.t 4.o 4.o", "-T default.t 4.o 4.o --noinhibit-exec", "3.o 2.o --whole-archive -Lroot/lib -la", "-u ext 3.o -Lroot/lib -la", "2.o 1.o -b binary default.t", "2.o 1.o --start-lib 3.o --end-lib", "2.o -u g --start-lib 3.o --end-lib", "1.o lib.so",
        "1.o -Bdynamic -L. -l:lib.so", "nothing.o", "1.o 1.o", "1.o -b binary discard.t default.t --unique", "2.o 3.o -e f", "--just-symbols=3.o 2.o", "4.o 1.o -init=f -fini=ext", "-T default.t 4.o", "-T assign.t 4.o 1.o", "2.o -T default.t -Map=-")],
        {"default.t": "SECTIONS { . = 0x10000; .text : { *(.text .text.*) } .data : { *(.data) . = ALIGN(64); sym = .; } .rodata : { *(.rodata .rodata.*) } .bss : { *(.bss COMMON) } }",
         "discard.t": "SECTIONS { /DISCARD/ : { *(.debug_info) *(custom) *(.comment) *(.meta) *(.data.n) } .data : { *(.data) *(.tdata) } .text : { *(.text*) } }",
         "relocs.t": "SECTIONS { .rela.text : { *(.rela.text*) BYTE(1) } .rela.foo : { *(.rela*) } .text : { *(.text*) } .rela.data : { *(.rela.dyn) } .data : { *(.data) } }",
         "groups.t": "SECTIONS { .meta : { *(.meta*) } .rodata.g : { *(.text.n*) } .init_array : { *(SORT_BY_INIT_PRIORITY(.init_array.*)) } }",
         "eh.t": "SECTIONS { .text : { *(.text*) } .eh : { *(custom) *(.eh_frame) } . = 0x400000; .data : { *(.data) } }",
         "got.t": "SECTIONS { .x : { *(.got) *(.rodata*) } .y : { *(.plt) *(custom) } .z : { *(.got.plt .iplt .rela.plt) } }",
         "regions.t": "MEMORY { m : ORIGIN = 0x1000, LENGTH = 0x100000 } PHDRS { p PT_LOAD; } SECTIONS { .text : { *(.text*) } > m : p .data : { *(.data) } }",
         "insert.t": "SECTIONS { .foo : { *(custom) } } INSERT AFTER .data; SECTIONS { .foo2 : { *(nonalloc) } } INSERT BEFORE .debug_info;",
         "relro.t": "SECTIONS { . = SIZEOF_HEADERS; .text : { *(.text*) } . = DATA_SEGMENT_ALIGN(4096, 4096); .data : { *(.data) LONG(SIZEOF(.text)) } empty : {} e2 : { e2sym = .; } ASSERT(. < 5, \"dot\") }",
         "assign.t": "a = 5; SECTIONS { b = .; .text : AT(0x5000) { c = .; *(.text) d = .; QUAD(e) } PROVIDE(ext2 = 1); PROVIDE_HIDDEN(weak = 2); e = . + 1; __bss_start = ADDR(.bss); }",
         "v.ver": "v3 { global: f; local: *; };"}),
    "icf": (["""
.addrsig
.addrsig_sym taken2
.globl _start
_start: call f1; call f2; call g1; call g2; call h1; call h2
.quad f1, f2, r1, r2, d1, d2, w1, w2, m1, m2, abs1, abs2, taken1, taken2, a1, a2, e1, e2, rec1, rec2, n1, n2, u1, u2, z1, z2, got1, got2, .text.got1, .text.got2
""" + "".join(f"""
.section .text.got{i},"ax",@progbits
got{i}: pushq f{i}@GOTPCREL(%rip); pushq g{i}@GOTPCREL(%rip); pushq ext@GOTPCREL(%rip)
.section .text.f{i},"ax",@progbits
.globl f{i}
.type f{i},@function
f{i}: .cfi_startproc
call g{i}
.cfi_def_cfa_offset 16
jmp ext
.cfi_endproc
.size f{i}, .-f{i}
.section .text.g{i},"ax",@progbits
.p2align {i + 2}
.type g{i},@function
g{i}: movl $5, %eax; ret
local{i}: nop
.section .text.h{i},"ax",@progbits
.globl h{i}
h{i}: .cfi_startproc
.cfi_lsda 0x1b, .Llsda{i}
.cfi_personality 0x9b, DW.ref
nop
ret
.cfi_endproc
.section .gcc_except_table.h{i},"a",@progbits
.Llsda{i}: .long 1
.section .rodata.r{i},"a",@progbits
r{i}: .quad 1, local{i}
.section .data.rel.ro.d{i},"aw",@progbits
d{i}: .quad r{i}, g{i}+4
.section .data.w{i},"aw",@progbits
w{i}: .quad 7
.section .rodata.str,"aMS",@progbits,1
.if {i} == 2
.asciz "x"
.endif
.Ls{i}: .asciz "same"
.section .rodata.m{i},"a",@progbits
m{i}: .quad .Ls{i}, .Ls{i}+1
.quad .rodata.str+{(i - 1) * 2}
.section .text.abs{i},"ax",@progbits
abs{i}: .quad const{i}, const{i}+1
const{i} = 0x55
.section .text.taken{i},"ax",@progbits
.globl taken{i}
taken{i}: .byte 1, 2, 3
.section .text.a{i},"ax",@progbits
a{i}: call b{i}; nop
.section .text.b{i},"ax",@progbits
b{i}: call a{i}; nop
.section .text.e{i},"ax",@progbits
e{i}: .quad ext, weak{i}
.weak weak{i}
.section .text.rec{i},"ax",@progbits
rec{i}: call rec{i}; .byte 9
.section .text.n{i},"ax",@progbits
.globl n{i}
.hidden n{i}
n{i}: jmp n{3 - i}; .byte 8
.section cident{i},"ax",@progbits
.globl u{i}
u{i}: .byte 4, 4
.section .text.z{i},"ax",@progbits
z{i}:
.section .text.o{i},"ax",@progbits
.byte 7, 7
.section .debug_info,"",@progbits
.quad g{i}, .text.g{i}+1, f{i}, r{i}
.section .debug_line,"",@progbits
.quad g{i}, f{i}
.section .debug_ranges,"",@progbits
.quad .text.g{i}, .text.g{i}+3
""" for i in (1, 2)) + """
.section .text.short,"ax",@progbits
.byte 1, 2
.section .init,"ax",@progbits
.byte 7, 7
.section .fini,"ax",@progbits
.byte 7, 7
.data
.globl DW.ref
.hidden DW.ref
DW.ref: .quad ext
""", """.globl ext, g3
ext: ret
.section .text.g3,"ax",@progbits
g3: movl $5, %eax; ret
.byte 0x90
.section .text.same,"ax",@progbits
call g3
.section .text.same2,"ax",@progbits
call g3
.section .text.big,"ax",@progbits
.p2align 6
.byte 7, 7
""", START + """.section .text.x,"ax",@progbits
.globl x
x: jmp y
.section .text.y,"ax",@progbits
.globl y
y: jmp x
.section .text.x2,"ax",@progbits
.globl x2
x2: jmp y
.section .text.k,"ax",@progbits
call x
.section .text.l,"ax",@progbits
call x2
"""] + ['.section .text.a,"ax",@progbits\nnop\n.section .text.b,"ax",@progbits\nnop\n.section .addr,"e",@0x6fff4c03\n' + b for b in (".byte 0x80\n", ".byte 9\n")]
        + [START + refs + "".join(f"""
.section .text.q{i},"ax",@progbits
.byte 7, 7
.section .order,"awo",@progbits,.text.q{i},unique,{i}
.globl ord{i}
ord{i}: .quad .text.q{i}
lord{i}: .byte 0
.section .debug_info,"",@progbits
.quad ord{i}, lord{i}
""" for i in (1, 2)) for refs in ("", ".data\n.quad ord1, ord2, lord1, lord2\n")],
        [f"--icf={i} --print-icf-sections {o}" for i in ("all", "safe") for o in (
            "1.o 2.o", "1.o 2.o -pie -z notext", "1.o 2.o -shared", "1.o 2.o -shared -z notext", "1.o 2.o -shared -z notext -Bsymbolic", "1.o 2.o --gc-sections --print-gc-sections", "1.o 2.o --ignore-data-address-equality", "2.o 1.o -Map=-",
            "1.o 2.o --keep-unique f2 --keep-unique=none --keep-unique ext", "1.o 2.o --emit-relocs", "1.o 2.o --emit-relocs --gc-sections -O2 --no-branch-to-branch", "1.o 2.o -O2", "1.o 2.o -O0",
            "1.o 2.o --branch-to-branch -pie", "1.o 2.o --export-dynamic-symbol=f*", "1.o 2.o -E", "1.o 2.o --unique", "1.o 2.o -T place.t", "1.o 2.o -T discard.t", "1.o 2.o -T split.t -Map=-", "1.o 2.o -T split.t -pie -z notext",
            "1.o 2.o --wrap ext --defsym __wrap_ext=5", "1.o 2.o --defsym g3=ext", "1.o 2.o --strip-all --threads=1", "1.o 2.o --discard-all", "1.o 2.o --cref", "3.o", "3.o --wrap x2 --defsym __wrap_x2=y",
            "3.o 3.o --noinhibit-exec", "4.o 3.o", "5.o 3.o", "6.o", "7.o", "6.o --gc-sections", "7.o --gc-sections -pie --noinhibit-exec", "1.o 2.o 6.o --noinhibit-exec", "4.o 5.o 3.o --noinhibit-exec", "1.o 2.o --compress-debug-sections=zlib", "1.o 2.o -z dead-reloc-in-nonalloc=.debug_info=9",
            "1.o 2.o --eh-frame-hdr", "1.o 2.o --icf=none", "1.o 2.o --no-print-icf-sections", "1.o --just-symbols=2.o", "1.o 2.o --orphan-handling=warn -z keep-text-section-prefix")]
        + ["-r --icf=all 1.o", "--icf=none 1.o 2.o --print-icf-sections", "--keep-unique none 1.o 2.o"],
        {"place.t": "SECTIONS { .text : { *(.text .text.*) } .r : { *(.rodata .rodata.*) } }",
         "discard.t": "SECTIONS { /DISCARD/ : { *(.text.g1 .debug_info .order) } }",
         "split.t": "SECTIONS { .a : { *(.text.f1 .text.g2) } .b : { *(.text.f2 .text.g1) } .text : { *(.text.*) *(.text) } .empty : { *(.data.rel.ro.d2) } }"}),
    "section-order": ([START + "abs = 5\n.weak weak\n.quad weak, shared, __bss_start\n.comm common,8,8\n.comm common2,4,4\n" + "".join(f"""
.section .text.f{i},"ax",@progbits
.globl f{i}
.p2align {i % 5}
f{i}: .fill {i * 37 % 23 + 1}, 1, {i}
.size f{i}, .-f{i}
local{i}:
""" for i in range(30)) + "".join(f"""
.section .data.d{i},"aw"
d{i}: .quad f{i}
.section .rodata.r{i},"a"
r{i}: .byte {i}
.section .init_array.{i % 2},"aw",@init_array
ia{i}: .quad f{i}
.section .init,"ax",@progbits,unique,{i}
in{i}: .byte {i}
.section .rodata.str,"aMS",@progbits,1,unique,{i}
s{i}: .asciz "{i}"
.section .order,"ao",@progbits,.text.f{i},unique,{i}
o{i}: .quad f{i}
.section .bss.b{i},"aw",@nobits
b{i}: .long 0
""" for i in range(5)) + "".join(f".cg_profile f{a}, f{b}, {n}\n" for a, b, n in (
            (1, 2, 10), (2, 3, 40), (3, 1, 5), (4, 4, 100), (20, 3, 7), (7, 8, 9), (8, 9, 9), (9, 7, 9), (12, 13, 0), (15, 16, 1000), (16, 17, 900), (17, 18, 1),
            (1, 2, 11), (18, 15, 50), (21, 22, 3), (23, 22, 4), (24, 22, 2), (25, 24, 100), (26, 25, 1))) + ".cg_profile d1, f3, 80\n.cg_profile s1, r2, 3\n.cg_profile f5, undef, 5\n.cg_profile abs, f5, 4\n.weak undef\n",
        "".join(f'.section .text.g{i},"ax",@progbits\n.globl g{i}\ng{i}: .fill {i * 11 % 19 + 1}, 1, 0x90\nlocal{i}: nop\n' for i in range(20)) +
        '.section .text.f1,"ax",@progbits\ncall f1\n' + "".join(f".cg_profile g{i}, f{i * 7 % 30}, {i * i % 31}\n.cg_profile f{i}, g{i * 3 % 20}, {i * 5 % 17}\n" for i in range(20)),
        '.section .text.x,"axG",@progbits,g,comdat\n.globl g\ng: ret\nin_group: nop\n',
        # Without relocations, and with too few
        '.section .cg,"eM",@0x6fff4c09,8\n.quad 1\n', '.globl f\nf: .section .cg,"eM",@0x6fff4c09,8\n.quad 1\n.quad 2\n.reloc 0, R_X86_64_NONE, f\n.reloc 8, R_X86_64_NONE, f\n',
        '.section .cg,"e",@0x6fff4c09\n.quad 1\n', ".globl shared\nshared: ret\n"],
        ["1.o 2.o", "2.o 1.o --gc-sections -e f3", "1.o 2.o --threads=1"] + [f"--unresolved-symbols=ignore-in-object-files {o} {f}" for f in ("1.o 2.o 3.o 3.o lib2.so", "lib2.so 2.o 3.o 1.o --gc-sections") for o in (
            "", "--call-graph-profile-sort=hfsort", "--call-graph-profile-sort=cdsort", "--call-graph-profile-sort=none", "--no-call-graph-profile-sort", "--call-graph-profile-sort=x",
            "--call-graph-profile-sort=hfsort --print-symbol-order=order.out", "--call-graph-profile-sort=hfsort --print-symbol-order=/", "--icf=all", "-T sections.t",
            "--call-graph-ordering-file=calls", "--call-graph-ordering-file calls --call-graph-profile-sort=hfsort --print-symbol-order=-", "--call-graph-ordering-file calls --no-warn-symbol-ordering",
            "--call-graph-ordering-file bad", "--call-graph-ordering-file bad2", "--call-graph-ordering-file none", "--call-graph-ordering-file=calls --call-graph-profile-sort=none",
            "--symbol-ordering-file symbols", "--symbol-ordering-file=symbols --no-warn-symbol-ordering --call-graph-profile-sort=hfsort", "--symbol-ordering-file symbols --icf=all --no-call-graph-profile-sort",
            "--symbol-ordering-file symbols -T sections.t", "--symbol-ordering-file none", "--symbol-ordering-file symbols --call-graph-ordering-file calls", "--symbol-ordering-file=empty",
            "--symbol-ordering-file symbols --unresolved-symbols=ignore-all", "--symbol-ordering-file symbols --shuffle-sections=.text.*=3", "--unique", "--emit-relocs", "-O2", "--branch-to-branch", "-Map=-")]
        + [f"--no-call-graph-profile-sort --warn-unresolved-symbols {o} 1.o 2.o 3.o" for o in ("--shuffle-sections=*=1", "--shuffle-sections=*=-1", "--shuffle-sections .text*=7 --shuffle-sections .data*=-1",
            "--shuffle-sections=*=1 --gc-sections", "--shuffle-sections=*=5 --icf=all", "--shuffle-sections=*=5 --strip-all -pie", "--shuffle-sections=*=5 -T sections.t", "--shuffle-sections=.init_array*=-1",
            "--shuffle-sections=x", "--shuffle-sections==1", "--shuffle-sections=x=", "--shuffle-sections=x=a", "--shuffle-sections=x=1=2", "--shuffle-sections=[=1",
            "--shuffle-sections=*=0x10", "--shuffle-sections=*=-0x7fffffff", "--shuffle-sections=.bss*=2 --shuffle-sections=COMMON=-1", "--shuffle-sections=*=9 --emit-relocs", "3.o --shuffle-sections=*=2")]
        + ["-r --call-graph-ordering-file=calls 3.o", "4.o", "5.o", "6.o", "--no-call-graph-profile-sort 4.o"],
        {"sections.t": "SECTIONS { . = 0x10000; .text : { *(.text.f1*) . += 16; *(.text .text.*) } .data : { *(.data .data.*) } .init_array : { *(.init_array.*) } abs2 = 5; insec = .; }",
         "calls": "f1 f2 10\n  # comment\nf2 f3 0x20 \n\ng1 f3 9\nf1 f2 5\nlocal3 g5 8\nabs f1 5\nmissing f2 5\nweak f1 5\nf9 common 4\ng f1 3\nin_group g 2\ncommon common2 9\ng6 g6 5\ng7 local0 100\nr1 r2 5\ns1 s2 4\n",
         "bad": "f1 f2 3\nf1 f2\n", "bad2": "f1  f2 3\n", "empty": "# nothing\n\n",
         "symbols": "f5\ng3\nf5\nlocal3\n  f1\t\n# comment\nabs\nmissing\nweak\n__bss_start\nundef\nin_group\ncommon2\ncommon\n_end\nmissing2\nmissing3\nd3\nd1\nr4\nia3\nia2\nin4\nin2\ns3\ns1\no4\no2\nb3\ng\nshared\nlocal1\nlocal2\na.c\n"}),
    "insert": ([START + """call f
call ext@plt
mov c@gotpcrel(%rip), %rax
.section .text.b,"ax",@progbits
.p2align 5
b: call f
.data
.quad _start, b, rx
.section .rodata.x,"a"
rx: .long .data.y - .
.section .rodata.str,"aMS",@progbits,1
.asciz "abc"
.section .data.y,"aw"
.quad _start
.section .init_array.9,"aw",@init_array
.quad _start
.section .init_array.5,"aw",@init_array
.quad b
.section .ctors.5,"aw"
.quad b
.section .tdata,"awT"
.quad 1
.section .tbss,"awT",@nobits
.zero 24
.section foo,"aw"
.quad 7, f
.section bar,"a"
.byte 1
.section .note.a,"a",@note
.long 4, 0, 1, 0x58
.section nonalloc
.long 5
.quad b
.comm c, 8, 8
.weak ext, __start_foo, _end
.quad __start_foo, _end
""", """.globl f
f: ret
call _start
.section .init_array.5,"aw",@init_array
.quad f
.section .ctors.7,"aw"
.quad f
.section .rodata.str,"aMS",@progbits,1
.asciz "bc"
.section .rodata.x,"a"
.byte 1
.section foo,"aw"
.byte 7
.bss
.zero 20
"""], [
        f"{o} -T {t}.t 1.o 2.o" for t in ("after", "before", "many", "with", "overwrite", "overwrite-with", "phdrs", "memory", "symbols")
        for o in ("-no-pie", "-pie -Map=-", "-shared -z separate-code", "-pie --unique -z separate-loadable-segments")] + [
        f"-T after.t 1.o 2.o {o}" for o in ("-Ttext=0x500000", "--section-start=foo=0x600000", "-z norelro -N", "-n", "--no-rosegment",
                                            "-z keep-text-section-prefix", "--orphan-handling=error", "-T default.t",
                                            "--image-base=0x10000 --section-start=.foo=0x20001", "-T default.t --orphan-handling=error")] + [
        f"{o} 1.o 2.o" for o in ("--unique", "--unique -T default.t", "-pie --unique --gc-sections -Map=-")] + [
        f"--threads=1 -T {t}.t 1.o 2.o {o}" for t in ("cross", "cross-to", "cross-overlay") for o in ("", "--noinhibit-exec -no-pie")] + [
        "--threads=1 cross-default.t 1.o 2.o"] + [f"--threads=1 -T bad{n}.t 1.o 2.o" for n in range(1, 10)],
        {"after.t": """SECTIONS { .foo : { before = .; *(foo) BYTE(1) after = .; } last = .; } INSERT AFTER .data;""",
         "before.t": """SECTIONS { .ro2 : { *(.rodata.x) } .d2 ALIGN(64) : ALIGN(32) { *(.data.y) . += 4; } } INSERT BEFORE .text
SECTIONS { bar : {} } INSERT AFTER .bss;""",
         "many.t": """SECTIONS { .a : { *(foo) } .b : { *(.data.y) } } INSERT AFTER .rodata;
SECTIONS { .c : { *(bar) } } INSERT BEFORE .b; SECTIONS { .a : { *(.init_array.5) } } INSERT BEFORE .data
SECTIONS { x = ADDR(.c); } INSERT AFTER .text; SECTIONS { .none : { *(none) } } INSERT AFTER .none2; SECTIONS { .none2 : { q = 1; } } INSERT AFTER .text;""",
         "default.t": """SECTIONS { . = 0x10000 + SIZEOF_HEADERS; .text : { *(.text .text.*) } .data : { *(.data) } .rodata : { *(.rodata .rodata.*) } }""",
         "with.t": """SECTIONS { .foo : { *(foo) } } INSERT AFTER .rodata;
SECTIONS { .x : { *(.ctors*) } .y : { *(.data.y) } } INSERT BEFORE .text; INCLUDE default.t""",
         "overwrite.t": """OVERWRITE_SECTIONS { .data : ALIGN(64) { start = .; *(foo .data .data.y) end = .; } .new : { *(bar) } .init_array : { *(.init_array.*) }
  /DISCARD/ : { *(.note.a) } .none : { *(none) } }""",
         "overwrite-with.t": """OVERWRITE_SECTIONS { .data : { *(.data) *(.ctors.*) } .rodata : ONLY_IF_RW { *(.rodata.str) } } a = ADDR(.data);
OVERWRITE_SECTIONS { .text : { *(.text.b) BYTE(0xcc) *(.text) } .new : { *(foo) } }
SECTIONS { . = 0x10000; .rodata : { *(.rodata.x) } .text : { *(bar) KEEP(*(.data.y)) } .data : { *(.data) } }""",
         "phdrs.t": """PHDRS { headers PT_PHDR PHDRS; text PT_LOAD FILEHDR PHDRS; dynamic PT_DYNAMIC; tls PT_TLS; }""",
         "memory.t": """MEMORY { a (rx) : ORIGIN = 0x300000, LENGTH = 1M b (w!r) : ORIGIN = 0x500000, LENGTH = 1M }""",
         "symbols.t": """one = ADDR(.data); two = .; . = ALIGN(0x1000); three = .; four = SIZEOF(foo) + LOADADDR(.text); PROVIDE(ext = 3);
SECTIONS { inside = .; bar : { *(bar) mid = .; } } INSERT AFTER .text;""",
         "cross.t": """SECTIONS { .text : { *(.text) } .b : { *(.text.b) } .data : { *(.data) } } NOCROSSREFS(.text .b .data .rodata) NOCROSSREFS(.data nonalloc .b)""",
         "cross-to.t": """SECTIONS { .text : { *(.text) } .b : { *(.text.b) } .data : { *(.data) } here = ADDR(.b); } NOCROSSREFS_TO(.text .b .data) NOCROSSREFS_TO(.b nosuch)""",
         "cross-overlay.t": """SECTIONS { .text : { *(.text) } OVERLAY : NOCROSSREFS { .b { *(.text.b) } .d { *(.data) } .foo { *(foo) } } }""",
         "cross-default.t": "NOCROSSREFS(.text .data .rodata)",
         **{f"bad{i + 1}.t": text for i, text in enumerate((
             "SECTIONS { .a : { *(foo) } } INSERT AFTER .nosuch;", "SECTIONS { .a : { *(foo) } .b : { *(bar) } } INSERT BEFORE .nosuch;",
             "SECTIONS { .a : { *(foo) } } INSERT .data;", "SECTIONS { .a : { *(foo) } } INSERT AFTER", "NOCROSSREFS(.text)", "NOCROSSREFS_TO()",
             "NOCROSSREFS .text", "OVERWRITE_SECTIONS { .a : { *(foo) } .a : { *(bar) } }", "OVERWRITE_SECTIONS { a = 1; }"))}}),
    "phdrs-memory": ([START + """call f
call ext@plt
mov t@gottpoff(%rip), %rax
.section .text.b,"ax",@progbits
.p2align 5
nop
.data
.quad _start
.section .rodata,"a"
.zero 20
.section .tdata,"awT"
.p2align 4
t: .quad 1
.section .tbss,"awT",@nobits
.zero 24
.section .note.a,"a",@note
.p2align 2
.long 4, 0, 1, 0x58
.section .init_array,"aw",@init_array
.quad _start
.section orphan,"aw"
.p2align 3
.byte 1
.section orphan_ro,"a"
.byte 2
.section nonalloc
.long 5
.bss
.zero 50
.weak ext
""", ".globl f\nf: ret\n.data\n.byte 1\n.section .big,\"aw\"\n.zero 3000\n"], [
        f"-T {t}.t 1.o 2.o {o}" for t in ("phdrs", "phdrs-few", "phdrs-lma", "phdrs-order", "regions", "attributes", "lma", "overlay", "both")
        for o in ("", "-pie -Map=-", "-shared -z separate-code", "-N --print-memory-usage")] + [
        f"-T {t}.t 1.o 2.o --print-memory-usage {o}" for t in ("regions", "lma", "both")
        for o in ("-z norelro -z noseparate-code -n", "--no-rosegment", "-Ttext=0x3000 -Tdata=0x9000", "--section-start=orphan=0x5000",
                  "-z max-page-size=65536 -z separate-loadable-segments")] + [
        f"--threads=1 -T bad{n}.t 1.o 2.o" for n in range(1, 24)] + ["--print-memory-usage 1.o 2.o", "--threads=1 --noinhibit-exec -T bad1.t 1.o 2.o"],
        {"phdrs.t": """PHDRS { headers PT_PHDR PHDRS; interp PT_INTERP; text PT_LOAD FILEHDR PHDRS; data PT_LOAD; dynamic PT_DYNAMIC; tls PT_TLS;
  notes PT_NOTE; relro PT_GNU_RELRO FLAGS(4); stack PT_GNU_STACK FLAGS(6); custom 0x6abc FLAGS(0x100001); }
SECTIONS {
  . = 0x10000 + SIZEOF_HEADERS;
  .interp : { *(.interp) } :text :interp
  .note.a : { *(.note.a) } :text :notes
  .text : { *(.text .text.*) } :text :custom
  .none : { *(.none) } :data
  . = ALIGN(0x1000) + (. & 0xfff);
  .tdata : { *(.tdata) } :data :tls :relro
  .tbss : { *(.tbss) }
  .init_array : { *(.init_array) } :data :relro
  .dynamic : { *(.dynamic) } :data :dynamic :relro
  .data : { *(.data) } : data
  .bss : { *(.bss) } :data
}
""", "phdrs-few.t": """SECTIONS { . = 0x10000; .text : { *(.text) } .data : { *(.data) } }
PHDRS { all PT_LOAD; tls PT_TLS; empty PT_LOAD; }
""", "phdrs-lma.t": """PHDRS { a 1 FILEHDR AT(0x700000); b PT_LOAD PHDRS AT(0x800000 + 1); c PT_LOAD FLAGS(6); tls PT_TLS; }
SECTIONS {
  . = 0x20000;
  .text : AT(0x500000) { *(.text) } :b
  .data : { *(.data) } :c
  .tdata : AT(ADDR(.tdata) + 0x1000) { *(.tdata) } :c :tls
  .tbss : { *(.tbss) } :tls
  .bss : { *(.bss) } :c
}
""", "phdrs-order.t": """PHDRS { b PT_LOAD; a PT_LOAD; t PT_TLS; both PT_LOAD; }
SECTIONS {
  . = 0x30000;
  .text : { *(.text) } :a
  .rodata : { *(.rodata) } :NONE
  .none : ALIGN(64) { *(.none) } :a
  .data : { *(.data) } :b :both
  .tls : { *(.tdata) } :b :t
  .tbss : { *(.tbss) } :b :t
  .big : { *(.big) }
}
""", "regions.t": """MEMORY { rom (rx) : ORIGIN = 0x1000, LENGTH = 16K ram (wx) : org = 0x20000, len = 1M small : o = 0x80000, l = 0x40 }
REGION_ALIAS("ALIAS", rom) REGION_ALIAS(DATA, ram);
SECTIONS {
  start = ORIGIN(ALIAS);
  .text : { *(.text) } > ALIAS
  .text.b : { *(.text.b) } >rom
  .far 0x2000 : { *(.none) . += 4; } >rom
  .data : { *(.data) . = ALIGN(64); LONG(LENGTH(DATA)) } > DATA
  .small : { *(.big) } > ram
  .tbss : { *(.tbss) } > ram
  .bss : { *(.bss) } > small
  end = ORIGIN(ram) + LENGTH(ram);
  .nonalloc 0 : { *(nonalloc) } > rom
}
""", "attributes.t": """MEMORY { x (x!w) : ORIGIN = 0x1000, LENGTH = 1M w (w!x) : ORIGIN = 0x200000, LENGTH = 1M r (R) : ORIGIN = 0x300000, LENGTH = 1M
  INCLUDE more.t }
SECTIONS { .text : { *(.text .text.*) } .rodata : { *(.rodata) } .data : { *(.data .big) } .note.a : { *(.note.a) } > more }
""", "more.t": "more (!a) : ORIGIN = 0x400000 + 2 * 8, LENGTH = CONSTANT(MAXPAGESIZE)", "lma.t": """MEMORY { flash : ORIGIN = 0x8000, LENGTH = 1M ram : ORIGIN = 0x200000, LENGTH = 1M }
SECTIONS {
  .text : { *(.text .text.*) } > flash
  .rodata : { *(.rodata) } > flash
  .data : { d = .; *(.data) } > ram AT> flash
  .init_array : { *(.init_array) } > ram AT> flash
  .tdata : { *(.tdata) } > ram
  .tbss : { *(.tbss) } > ram
  .big : AT(0x30000) { *(.big) } > ram
  .after : { *(orphan) } > ram
  load = LOADADDR(.data);
  .bss : { *(.bss) } > ram
}
""", "overlay.t": """MEMORY { a : ORIGIN = 0x1000, LENGTH = 1M b : ORIGIN = 0x200000, LENGTH = 1M }
SECTIONS {
  .text : { *(.text .text.*) } > a
  OVERLAY : { .o1 { *(.data) } .o2 { *(.big) } .o3 { *(.rodata) } } > b
  .bss : { *(.bss) } > b
}
""", "both.t": """MEMORY { a : ORIGIN = 0x10000, LENGTH = 1M b : ORIGIN = 0x200000, LENGTH = 1M }
PHDRS { text PT_LOAD PHDRS FILEHDR; data PT_LOAD; dynamic PT_DYNAMIC FLAGS(4); tls PT_TLS; }
SECTIONS {
  .pad : { . += SIZEOF_HEADERS; } > a :text
  .text : { *(.text .text.*) } > a
  .dynamic : { *(.dynamic) } > a :text :dynamic
  .tdata : { *(.tdata) } > b AT> a :data :tls
  .tbss : { *(.tbss) } > b AT> a
  .data : { *(.data) } > b AT> a :data
  .bss : { *(.bss) } > b
}
""", **{f"bad{i + 1}.t": text for i, text in enumerate((
            "MEMORY { a : ORIGIN = 0x1000, LENGTH = 8 b : ORIGIN = 0x2000, LENGTH = 1M } SECTIONS { .text : { *(.text) } > a .data : { *(.data) } > b AT> a }",
            "SECTIONS { .text : { *(.text) } > nosuch }", "SECTIONS { .text : { *(.text) } AT> nosuch }",
            "MEMORY { a (x) : ORIGIN = 0, LENGTH = 1M } SECTIONS { .data : { *(.data) } }",
            "MEMORY { a (q) : ORIGIN = 0, LENGTH = 1M }", "MEMORY { a : ORIGIN = 0 LENGTH = 1M }", "MEMORY { a : START = 0, LENGTH = 1M }",
            "MEMORY { a : ORIGIN = 0, SIZE = 1M }", "MEMORY { a : ORIGIN = 0, LENGTH = 1 a : ORIGIN = 0, LENGTH = 1 }",
            "REGION_ALIAS(a, b)", "MEMORY { a : ORIGIN = 0, LENGTH = 1 } REGION_ALIAS(a, a)", "SECTIONS { a = ORIGIN(b); }",
            "MEMORY { a : ORIGIN = 0, LENGTH = 1M } SECTIONS { .text : AT(0) { *(.text) } > a AT> a }",
            "PHDRS { a PT_FOO; }", "PHDRS { a PT_LOAD FOO; }", "PHDRS { a PT_LOAD; } SECTIONS { .text : { *(.text) } :b }",
            "PHDRS { a PT_LOAD FILEHDR PHDRS; } SECTIONS { . = 0x10; .text : { *(.text) } }", "PHDRS { a PT_LOAD", "MEMORY { a",
            "PHDRS { a PT_LOAD; } SECTIONS { .tdata : { *(.tdata) } }", "SECTIONS { .text : { *(.text) } AT }", "SECTIONS { a = LENGTH(b); }",
            "PHDRS { a PT_LOAD } SECTIONS { }"))}}),
    "sections": ([START + """.cfi_startproc
call f
call g
mov d@gotpcrel(%rip), %rax
mov lib_v@gotpcrel(%rip), %rbx
mov lib_w(%rip), %rax
call lib_f@plt
mov t1@gottpoff(%rip), %rax
.cfi_endproc
.section .text.b,"ax",@progbits
.globl tb
tb: nop
.section .text.a,"ax",@progbits
.p2align 4
ta: int3
.data
.globl d
.p2align 3
d: .quad f, tb, __start_names
.weak __start_names
.section .data.x2,"aw"
.p2align 5
.quad 2
.section .data.x1,"aw"
.byte 1
.section names,"a"
.long 1
.section .init_array.7,"aw",@init_array
.quad ta
.section .init_array,"aw",@init_array
.quad tb
.section .ctors.7,"aw"
.quad ta
.section .rodata.str,"aMS",@progbits,1
.asciz "abc"
.asciz "bc"
.section .tdata,"awT"
t1: .quad 1
.section .tbss,"awT",@nobits
.zero 8
.section other,"a"
.byte 9
.section .note.x,"a",@note
.long 4, 0, 1, 0x58
.section nonalloc
.long 5
.bss
.zero 5
.comm c1,8,8
""", """.globl f
f: .cfi_startproc
ret
.cfi_endproc
.section .text.b,"ax",@progbits
.byte 0x91
.section .text.c,"ax",@progbits
.byte 0x92
.section .data.x1,"aw"
.byte 2
.section .data.x3,"aw"
.p2align 2
.byte 3
.section .init_array.7,"aw",@init_array
.quad f
.section .init_array.100,"aw",@init_array
.quad f
.section .ctors,"aw"
.quad f
.section .rodata.str,"aMS",@progbits,1
.asciz "bc"
.asciz "z"
.section names,"a"
.long 2
.section link,"ao",@progbits,.text.b
.byte 1
.section link,"ao",@progbits,.text
.byte 2
.section .data.rel.ro,"aw"
.quad f
.section nonalloc
.long 6
.comm c2,4,4
.bss
.zero 3
""", """.globl g
g: ret
.globl lib_f, lib_v, lib_w
.type lib_f,@function
lib_f: ret
.type lib_w,@object
.size lib_w,8
.section .rodata.w,"a"
.p2align 3
lib_v: lib_w: .quad 5
.section .text.a,"ax",@progbits
.byte 0x93
.data
.byte 7
.section .bss.y,"aw",@nobits
.zero 9
"""], [
        f"{o} -T {t}.t 1.o 2.o {files}" for t in (
            "empty", "patterns", "sort", "orphans", "address", "fill", "discard", "discard-syn", "overlay", "relro", "only-if",
            "headers", "no-headers", "used", "merge-all", "types")
        for o, files in (("-pie", "3.o"), ("-no-pie --threads=1 -Map=- --cref", "lib2.so"),
                         ("-shared -Bsymbolic --gc-sections --print-gc-sections -z notext -z separate-code", "root/lib/liba.a"))] + [
        f"-T {t}.t 1.o 2.o lib2.so {o}" for t in ("orphans", "relro") for o in (
            "--orphan-handling=warn", "--orphan-handling=error", "--sort-section=name", "--sort-section=alignment",
            "--section-start=.data=0x500000", "-Ttext=0x600000 -Tbss=0x100", "--image-base=0x10000", "-z noseparate-code -N",
            "-n", "-z norelro", "-z now -z relro", "-s", "--no-rosegment", "-z nosectionheader", "-z max-page-size=65536",
            "--build-id=md5 --package-metadata={}", "--compress-sections nonalloc=zlib", "--no-eh-frame-hdr",
            "--no-check-sections -Tdata=0", "-O0", "-e tb", "-z keep-text-section-prefix")] + [
        f"--threads=1 {o} -T {t}.t 1.o 2.o 3.o" for o in ("", "--noinhibit-exec")
        for t in ("overlap", "mismatch", "unaligned", "moving", "assert")] + [
        "--threads=1 -T backward.t 1.o 2.o 3.o"] + [
        f"--threads=1 -T bad{n}.t 1.o 2.o 3.o" for n in range(1, 25)],
        {"empty.t": "SECTIONS {}", "patterns.t": """SECTIONS {
  .text : { 2.o(.text .text.*) KEEP(*(EXCLUDE_FILE(3.o *2.o) .text.a .text.b)) *liba.a:(.text.a) :3.o(.text) *(.te?t* "names") }
  .d1 : { *(.data.x[12]) "1.o"(.data) } .d2 : { INPUT_SECTION_FLAGS(SHF_WRITE & !SHF_EXECINSTR) *(.data .data.* .ctors) }
  .b : { 2.o(COMMON) *(.bss) *(EXCLUDE_FILE(*1.o) COMMON .bss.*) }
  .r : { INPUT_SECTION_FLAGS(SHF_ALLOC & 0x30) *(*) }
}
""", "sort.t": """SECTIONS {
  .text : { *(SORT(.text.*)) *(.text) }
  .init_array : { KEEP(*(SORT_BY_INIT_PRIORITY(.init_array.*) SORT_BY_INIT_PRIORITY(.ctors.*))) *(.init_array .ctors) }
  .data : { *(SORT_BY_ALIGNMENT(SORT_BY_NAME(.data.*)) .data) }
  .bss : { *(SORT_NONE(.bss.* .bss) COMMON) }
  a : { *(REVERSE(names)) *(SORT_BY_NAME(SORT_BY_ALIGNMENT(.note.*))) }
}
""", "orphans.t": """SECTIONS {
  first = .;
  .text : { *(.text .text.*) }
  after_text = .;
  .data : { *(.data) }
  after_data = .;
  .bss : { *(.bss) }
  _end = .;
}
""", "address.t": """BASE = 0x200000;
SECTIONS {
  . = BASE + SIZEOF_HEADERS;
  .rodata : AT(0x900000) { ro = .; *(.rodata .rodata.*) }
  .text ALIGN(0x1000) : AT(ADDR(.text) + 0x10000) ALIGN(64) { *(.text) . = ALIGN(32); *(.text.*) . += 5; }
  lma = LOADADDR(.text);
  .data 0x400008 : { *(.data .data.*) d_end = .; }
  .sub : SUBALIGN(16) { *(names other) }
  .bss (0x500000 + 7) : { *(.bss COMMON) }
  size = SIZEOF(.sub) + ALIGNOF(.text);
  . = . + 0x1000;
  .late : AT(lma + 0x1000000) { *(.ctors) }
}
""", "fill.t": """SECTIONS {
  .text : { *(.text) . = ALIGN(16); BYTE(1) SHORT(SIZEOF(.text)) LONG(f) QUAD(d) *(.text.*) . += 3; } =0x90ab
  .data : { BYTE(0x11) FILL(0x01020304) *(.data) . += 7; CONSTRUCTORS LONG(late) *(.data.*) SORT(CONSTRUCTORS) }
  .bss : { *(.bss) QUAD(1) }
  .z : { . += 9; } =0xcc
  .n 0 : { *(nonalloc) BYTE(3) . = ALIGN(8); }
  late = 77;
}
""", "discard.t": """SECTIONS {
  /DISCARD/ : { *(.text.a .note.* .comment other) 2.o(.data.*) *(nonalloc) }
  .text : { *(.text .text.*) }
  /DISCARD/ : { *(.ctors .ctors.* .init_array .init_array.* link) }
  .data : { *(.data .data.*) }
}
""", "discard-syn.t": """SECTIONS {
  .text : { *(.text .text.*) }
  /DISCARD/ : { *(.eh_frame .eh_frame_hdr .gnu.hash .relr.dyn .interp) }
}
""", "overlay.t": """SECTIONS {
  .text : { *(.text .text.*) }
  OVERLAY 0x800000 : AT(0x4000) { .o1 { *(.data) } .o2 { *(.data.x1) BYTE(1) } .o3 { *(.none) } }
  after = .;
  OVERLAY : { .p1 { *(names) } .p2 { *(other) } }
  .data : { *(.data.*) }
}
""", "relro.t": """SECTIONS {
  . = SEGMENT_START("text-segment", 0x10000) + SIZEOF_HEADERS;
  .text : { *(.text .text.*) }
  . = DATA_SEGMENT_ALIGN(CONSTANT(MAXPAGESIZE), CONSTANT(COMMONPAGESIZE));
  .init_array : { *(.init_array .init_array.* .ctors .ctors.*) }
  .early : { *(.data.x1) }
  .data.rel.ro : { *(.data.rel.ro) }
  .dynamic : { *(.dynamic) } .got : { *(.got) }
  . = DATA_SEGMENT_RELRO_END(0, .);
  .got.plt : { *(.got.plt) }
  .data : { *(.data .data.*) }
  .bss : { *(.dynbss .bss .bss.* COMMON) }
  . = DATA_SEGMENT_END(.);
}
""", "only-if.t": """SECTIONS {
  .a : ONLY_IF_RO { s1 = .; *(.data.* names) } .a : ONLY_IF_RW { s2 = .; *(.data.* names) BYTE(1) }
  .b : ONLY_IF_RW { s3 = .; *(other) } .b : ONLY_IF_RO { s4 = .; *(other) PROVIDE(f = 1); }
  .a : { *(.data) } .a : { *(.bss) }
}
""", "headers.t": "SECTIONS { . = 0x10000 + SIZEOF_HEADERS; .text : { *(.text .text.*) } . = 0x20000; .data : { *(.data*) } }",
         "no-headers.t": "SECTIONS { . = 0x10000; .data : { *(.data*) } . = 0x10; .text : { *(.text .text.*) } }",
         "used.t": """SECTIONS {
  .e1 : { *(.none) } .e2 : { e2 = .; } .e3 : { . = .; } .e4 : { . = ALIGN(16); } .e5 : { BYTE(1) } .e6 : { PROVIDE(no = .); }
  .e7 : { *(.none2) } .e8 : { *(.none3) } a = SIZEOF(.e1) + ALIGNOF(.e1); b = ADDR(.e7); .e9 : ALIGN(64) {} .e10 ADDR(.e8) : {}
  names : { *(none4) } .init_array : {} .preinit_array : { PROVIDE_HIDDEN(p = .); *(.preinit_array) } .fini_array : { x = .; }
  .text : { *(.text .text.*) }
}
""", "merge-all.t": "SECTIONS { .tdata : { *(.tdata) } .tbss : { *(.tbss) } all : { *(.eh_frame_hdr) *(.got*) *(.data* .rodata* .eh_frame .ctors* names other nonalloc .bss* COMMON) } }", "types.t": """SECTIONS {
  .t1 (NOLOAD) : { *(.data) } .t2 (INFO) : { *(.data.x*) } .t3 (TYPE=SHT_NOTE) : { *(.note.x) } .t4 0x700000 (TYPE = 0x70000005) : { BYTE(1) }
  .t5 (COPY) : { BYTE(1) } .t6 (OVERLAY) : { *(.none) } .n (TYPE=SHT_PROGBITS) : { *(names) }
}
""", "backward.t": "SECTIONS { .text : { *(.text) . = 1; *(.text.*) } .data : { *(.data) . = . - 1; } }",
         "overlap.t": "SECTIONS { .text 0x10000 : { *(.text .text.*) } .data 0x10004 : AT(0x20000) { *(.data) } .x : AT(0x20004) { *(.data.*) } }",
         "mismatch.t": "SECTIONS { .x : { *(.tdata) *(.data) } .y (TYPE=SHT_NOTE) : { *(.data.x1) } .z : { *(.init_array) *(.note.x) } .bss (TYPE=SHT_PROGBITS) : { *(.bss COMMON) } }",
         "unaligned.t": "SECTIONS { .data 0x10001 : { *(.data) } .text 0x20003 : ALIGN(8) { *(.text .text.*) } }",
         "moving.t": "SECTIONS { .text ADDR(.data) + 0x10 : { *(.text) } .data : { *(.data) } }",
         "assert.t": """SECTIONS { ASSERT(1, "no") .text : { *(.text) ASSERT(. < ADDR(.text), "in"); } ASSERT(SIZEOF(.text) == 1, "out") }""",
         **{f"bad{i + 1}.t": text for i, text in enumerate((
             "SECTIONS { .text { } }", "SECTIONS { .text : { *(.text }", "SECTIONS { .text : { *(.text) } ", "SECTIONS .text",
             "SECTIONS { .text : { *(SORT(.text) } }", "SECTIONS { .text : { *(EXCLUDE_FILE(1.o)) } }",
             "SECTIONS { .text : { KEEP(*(.text) } }", "SECTIONS { .text (FOO) : { } }", "SECTIONS { .text (TYPE=SHT_FOO) : { } }",
             "SECTIONS { .text : { INPUT_SECTION_FLAGS(SHF_FOO) *(.text) } }", "SECTIONS { .text : { BYTE 1 } }",
             "SECTIONS { .text : { FILL 1 } }", "SECTIONS { .text : { *(.text) } =0x123456789 }", "SECTIONS { .text : { ( } }",
             "SECTIONS { .text : ALIGN(3) { } }", "SECTIONS { .text : SUBALIGN(5) { *(.text) } }", "SECTIONS { .text : { *([a) } }",
             "SECTIONS { OVERLAY : { .a { *(.data) } ", "SECTIONS { x = ADDR(.none); }", "SECTIONS { .text nosuch : { } }",
             "SECTIONS { /DISCARD/ : { *(.shstrtab) } }", "SECTIONS { .text : { *(.text) } =nosuch }",
             "SECTIONS { . = DATA_SEGMENT_END(1); }",
             "SECTIONS { .text : { *(.text) BYTE(.) } }"))}}),
    "script-commands": ([START + "call f\ncall g\n", ".globl f\nf: ret\n", ".globl g, main\ng: ret\nmain: ret\n"], [
        "input.t", "comma.t", "-T input.t", "1.o group.t", "1.o 2.o entry.t 3.o", "1.o 2.o 3.o entry.t -e g", "1.o 2.o 3.o extern.t",
        "--start-lib 2.o 3.o --end-lib 1.o -T extern.t", "1.o 2.o 3.o include.t", "1.o 2.o 3.o include-none.t",
        "1.o 2.o 3.o include-self.t", "1.o search.t -la", "-nostdlib 1.o 2.o search.t -la", "1.o as-needed.t",
        "1.o 2.o 3.o -T nosuch.t", "-L sub 1.o 2.o 3.o -T in-sub.t", "1.o 2.o 3.o --default-script entry.t",
        "1.o 2.o 3.o -dT entry.t -T extern.t", "1.o 2.o 3.o -T entry.t -T extern.t", "-T extern.t", "", "1.o 2.o 3.o format.t",
        "1.o 2.o 3.o format3.t", "1.o 2.o 3.o version.t -shared", "1.o 2.o 3.o unknown.t",
        "1.o 2.o 3.o unclosed.t", "1.o 2.o 3.o unquoted.t", "-shared 1.o 2.o 3.o entry-none.t",
        "1.o 2.o 3.o entry-none.t", "1.o missing.t", "-t input.t -M --threads=1", "1.o 2.o 3.o target.t"],
        {"input.t": "INPUT(1.o 2.o 3.o)", "comma.t": "INPUT(1.o, 2.o)", "group.t": 'GROUP("2.o" AS_NEEDED(lib.so) ./3.o)', "entry.t": "ENTRY(main) ; a = main;",
         "extern.t": "EXTERN(main nosuch) OUTPUT_ARCH(i386:x86-64)", "include.t": "x = 1; INCLUDE entry.t y = 2;",
         "include-none.t": "INCLUDE none.t", "include-self.t": "INCLUDE include-self.t",
         "search.t": "SEARCH_DIR(root/lib)", "as-needed.t": "INPUT(2.o 3.o AS_NEEDED(lib.so lib2.so))",
         "sub/in-sub.t": "b = 1; INCLUDE sub2.t", "sub/sub2.t": "c = b;", "format.t": "OUTPUT_FORMAT(elf64-x86-64)",
         "format3.t": 'OUTPUT_FORMAT("elf64-x86-64", "elf64-x86-64", "elf64-x86-64")',
         "version.t": "VERSION { V1 { global: f; local: *; }; V2 { g; } V1; }", "unknown.t": "a = 1;\nFOO(a)\n",
         "unclosed.t": "ENTRY(main", "unquoted.t": 'ENTRY("main)', "entry-none.t": "ENTRY(none)",
         "missing.t": "INPUT(none.o -lnone)", "target.t": "TARGET(elf64-x86-64)"}),
    "sysroot": ([START + "call a\n", ".globl a\na: ret\n"], [
        "1.o --sysroot=root -L=/lib -la", "1.o --sysroot root/ -L =lib -la", "1.o --sysroot=root -L/lib -la",
        "1.o -L=root/lib -la", "1.o --sysroot=root root/lib/s1", "1.o --sysroot=root root/lib/s2", "1.o root/lib/s2",
        "1.o --sysroot=root s1"]),
}

# More lines for the cases above: combinations of options that once differed, and --compress-sections for symbol tables
for name, *lines in [
        ("strip", "1.o 2.o --compress-sections=.symtab=zlib", "1.o 2.o --compress-sections=.*tab=zstd --emit-relocs -Map=-",
         "1.o 2.o --compress-sections=.*tab=zlib -r"),
        ("nonalloc-group", "--gc-sections 1.o -S", "--gc-sections 1.o -z nosectionheader"),
        ("aarch64-tls-debug", "1.o --gc-sections -S --emit-relocs"),
        ("aarch64-got", "-shared 1.o -z retpolineplt"),
        ("aarch64-thunk", "1.o 2.o lib2.so -z nosectionheader -T insert.t"),
        ("copy-version", "1.o lib2.so --emit-relocs --retain-symbols-file=/dev/null", "1.o lib2.so --trace-symbol=foo"),
        ("memtag", "-z memtag-mode=sync 1.o --dynamic-linker=/x"),
        ("aarch64-execute-only", "-r 2.o -z memtag-mode=async --android-memtag-note"),
        ("phdrs-memory", "phdrs.t 2.o -z stack-size=4096", "phdrs.t 2.o -N --gc-sections"),
        ("defsym", "-pie --version-script=v.ver --defsym f=abs --defsym a1=0x10 --defsym high=0 --defsym t2=t --defsym r1=var --defsym r2=r1 1.o 3.o -x",
         "-pie --version-script=v.ver --defsym f=abs --defsym a1=0 --defsym high=0 --defsym t2=t --defsym r1=1 --defsym r2=2 1.o 3.o --compress-sections=.*tab=zlib"),
        ("sections", "-T sort.t 3.o -z force-ibt"),
        ("demoted", "-pie 2.o --as-needed lib2.so -z nodynamic-undefined-weak"),
        ("link-order", "--gc-sections 1.o -r"),
        ("nonalloc-error", "2.o -r", "1.o -r"),
        ("ifunc", "5.o 2.o -z undefs", "5.o 2.o -z undefs --compress-sections=.*tab=zlib --apply-dynamic-relocs"),
        ("icf", "--icf=all 1.o -shared -z notext -T no-eh-frame.t")]:
    OPTIONS[name][1].extend(lines)


# Files next to the objects.
SCRIPTS = {"no-eh-frame.t": "SECTIONS { .text : { *(.text .text.*) } /DISCARD/ : { *(.eh_frame) } }",
           "insert.t": "SECTIONS { .mine : { m0 = .; *(.data.*) QUAD(m0) } } INSERT AFTER .data;",
           "extracted": "INPUT(1.o)", "archive-group": "GROUP(root/lib/liba.a 5.o)",
           "group": "INPUT(3.o) GROUP(2.o 1.o)",
           "root/lib/s1": "INPUT(/lib/liba.a)", "root/lib/s2": "INPUT(=/none)", "s1": "INPUT(=lib/liba.a)",
           "format": FORMAT, "endian": "OUTPUT_FORMAT(elf64-big, elf64-x86-64, elf64-x86-64-freebsd)", "exit1": "#!/bin/sh\necho $*\nexit 1\n", "exit0": "#!/bin/sh\necho $*\n",
           "crash": "#!/bin/sh\nkill -9 $$\n"}


# A crash of ld.lld would start llvm-symbolizer, which needs gigabytes.
ENV = {**os.environ, "LLVM_DISABLE_SYMBOLIZATION": "1"}


def without_string_order(output):
    """Sorts the strings of .debug_str, and replaces each word of .debug_info by the string at that offset."""
    shoff, n, shstrndx = struct.unpack_from("<Q", output, 0x28)[0], *struct.unpack_from("<HH", output, 0x3c)
    headers = [struct.unpack_from("<IIQQQQIIQQ", output, shoff + 64 * i) for i in range(n)]
    names = headers[shstrndx][4]
    places = {output[names + h[0]:output.index(0, names + h[0])]: (h[4], h[4] + h[5]) for h in headers}
    (begin, end), (info, infoEnd) = places[b".debug_str"], places[b".debug_info"]
    strings = output[begin:end]
    targets = [strings[off:strings.index(0, off)] for off, in struct.iter_unpack("<I", output[info:infoEnd])]
    rest = [output[i:j] for i, j in itertools.pairwise(sorted([0, begin, end, info, infoEnd, len(output)]))
            if i not in (begin, info)]
    return sorted(strings.split(b"\0")), targets, rest


def patch(path, edits):
    """Sets st_shndx of symbols: SYMBOL=ST_SHNDX[:ENTRY], where ENTRY is for a new SHT_SYMTAB_SHNDX section. entries=N sets
    the number of its entries, member=N the first member of the first section group, crel=HEX the contents of the
    first section with relocations, which becomes an SHT_CREL section, and eflags=N e_flags."""
    with open(path, "rb") as f:
        b = bytearray(f.read())
    shoff, n = struct.unpack_from("<Q", b, 0x28)[0], struct.unpack_from("<H", b, 0x3c)[0]
    headers = [struct.unpack_from("<IIQQQQIIQQ", b, shoff + 64 * i) for i in range(n)]
    symtab = next(i for i in range(n) if headers[i][1] == 2)
    syms, size, strtab = headers[symtab][4], headers[symtab][5], headers[headers[symtab][6]][4]
    index = {}
    for i in range(size // 24):
        name = strtab + struct.unpack_from("<I", b, syms + 24 * i)[0]
        index[b[name:b.index(0, name)].decode()] = i
    table = [0] * (size // 24)
    for name, value, entry in re.findall(r"(\w+)=(\w+)(?::(\d+))?", edits):
        if name == "eflags":
            struct.pack_into("<I", b, 0x30, int(value, 0))
            continue
        if name == "member":
            struct.pack_into("<I", b, next(h[4] for h in headers if h[1] == 17) + 4, int(value))
            continue
        if name == "crel":
            rela = next(i for i in range(n) if headers[i][1] in (4, 0x40000014))
            contents = bytes.fromhex(value)
            struct.pack_into("<I", b, shoff + 64 * rela + 4, 0x40000014)
            struct.pack_into("<QQ", b, shoff + 64 * rela + 24, len(b), len(contents))
            b += contents
            continue
        if name == "entries":
            table = (table + [0] * int(value))[:int(value)]
            continue
        struct.pack_into("<H", b, syms + 24 * index[name] + 6, int(value, 0))
        table[index[name]] = int(entry or 0)
    if ":" in edits:
        headers.append((0, 18, 0, 0, len(b), 4 * len(table), symtab, 0, 4, 4))
        b += struct.pack(f"<{len(table)}I", *table)
        struct.pack_into("<Q", b, 0x28, len(b))
        struct.pack_into("<H", b, 0x3c, n + 1)
        for h in headers:
            b += struct.pack("<IIQQQQIIQQ", *h)
    with open(path, "wb") as f:
        f.write(b)


def bsd_archive(members):
    """Returns an archive with the format of BSD, for (name, contents)."""
    r = b"!<arch>\n"
    for name, contents in [("__.SYMDEF", b"\0" * 8), *members]:
        if len(name) > 16 or " " in name or name == "__.SYMDEF":
            size = len(name) + 3
            contents = name.encode().ljust(size, b"\0") + contents
            name = f"#1/{size}"
        r += f"{name:16}{0:<12}{0:<6}{0:<6}{644:<8}{len(contents):<10}`\n".encode() + contents + b"\n" * (len(contents) % 2)
    return r


def check(a, name, files, lines, scripts={}):
    """Links the files as each line says with both linkers. Returns whether all results are the same, and a report.

    lib2.so has the last file, linked with the version script lib2.ver and the name `soname` if there are such scripts."""
    allSame, report = True, []
    with tempfile.TemporaryDirectory() as d:
        target = next((target for header, target in TARGETS.items() if files[0].startswith(header)), ["-m64"])
        for i, text in enumerate(["", *files]):
            crel = ["-Wa,--crel,--allow-experimental-crel"] if a.crel or CREL in text else []
            language = ["c", "-O1", "-g", "-gpubnames", "-gz"] if text.startswith(C) else ["assembler"]
            subprocess.run([a.cc, *(["-m32"] if text.startswith(M32) else target), *crel, "-c", "-x", *language, "-", "-o",
                            f"{d}/{i}.o"], input=text, text=True, check=True)
            if "# PATCH " in text:
                patch(f"{d}/{i}.o", text.split("# PATCH ")[1])
        for script, text in {**SCRIPTS, **scripts}.items():
            os.makedirs(os.path.dirname(f"{d}/{script}"), exist_ok=True)
            with open(f"{d}/{script}", "w") as f:
                f.write(text)
            os.chmod(f"{d}/{script}", 0o755)
        # A link with -no-pie and no shared library would be static.
        for so, obj in ("lib.so", "0.o"), ("lib2.so", f"{len(files)}.o"):
            if so == "lib.so" or name in OPTIONS:
                subprocess.run([a.reference, "-shared", "--no-dependent-libraries", "-soname=" + (scripts.get("soname") if so == "lib2.so" and "soname" in scripts else so), obj, "-o", so,
                                *(["--version-script=lib2.ver"] if so == "lib2.so" and "lib2.ver" in scripts else [])],
                               cwd=d, check=True)
        subprocess.run(["ar", "rc", "root/lib/liba.a", f"{len(files)}.o"], cwd=d, check=True)
        if name == "bsd-archive":
            objs = [open(f"{d}/{i}.o", "rb").read() for i in (2, 3, 4)]
            with open(f"{d}/bsd.a", "wb") as f:
                f.write(bsd_archive(zip(("a.o", "with space.o", "longer than 16 bytes.o"), objs)))
            with open(f"{d}/malformed.a", "wb") as f:
                f.write(bsd_archive([("a b", objs[0])]).replace(b"#1/6   ", b"#1/9999"))
        for line in lines:
            results = []
            for ld in a.reference, os.path.abspath(a.linker):
                cmd = [ld, *(a.extra if ld != a.reference else []), "--hash-style=gnu", "--eh-frame-hdr", "-z", "pack-relative-relocs", "-o", "out",
                       *shlex.split(line)]
                r = subprocess.run(cmd, cwd=d, capture_output=True, text=True, timeout=20, env=ENV)
                output = None
                if os.path.exists(d + "/out"):
                    with open(d + "/out", "rb") as f:
                        output = f.read()
                    os.unlink(d + "/out")
                    # Large .debug_str sections have an order of their own.
                    if name == "many-strings" and "-O2" not in line and "2.o" not in line:
                        output = without_string_order(output)
                messages = r.stderr.replace(os.path.basename(ld) + ": ", "").replace(
                    "LLVM ERROR: IO failure on output stream", "error: cannot write /dev/full")
                if "backward reference detected" in messages:  # ld.lld orders them by address
                    messages = sorted(messages.splitlines())
                elif "-T" in cmd or "--defsym" in cmd:  # ld.lld repeats those of each pass
                    messages = list(dict.fromkeys(messages.splitlines()))
                results.append((r.returncode, r.stdout, messages, output))
            same = results[0] == results[1]
            allSame &= same
            report.append(f"{name:17} {line:40} " + (
                f"same, exit status {results[0][0]}" if same else f"DIFFERENT: {[r[:3] for r in results]}"))
    return allSame, "\n".join(report)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--linker", default="build/yauld")
    p.add_argument("--reference", default=os.environ.get("YAULD_ORACLE", "/tmp/out/custom1/bin/ld.lld"))
    p.add_argument("--cc", default="/home/ray/Stable/bin/clang")
    p.add_argument("--extra", action="append", default=[], help="an option for LINKER only")
    p.add_argument("--crel", action="store_true", help="use SHT_CREL in all files")
    p.add_argument("-j", type=int, default=8)
    a = p.parse_args()
    with open(__file__) as f:
        names = re.findall(r'^    "([\w-]+)": [\[(]', f.read(), re.M)
    assert len(names) == len({*names}), "two cases have the same name"
    # No case needs large files: an address far away can make one.
    resource.setrlimit(resource.RLIMIT_FSIZE, (64 << 20, 64 << 20))
    cases = [(name, files, [f"{o} {' '.join(f'{i + 1}.o' for i in range(len(files)))} lib.so" for o in PIC])
             for name, files in CASES.items()]
    # In parts, for the cases with many lines
    cases = [(name, files, lines[i:i + 16], *rest)
             for name, files, lines, *rest in cases + [(name, *case) for name, case in OPTIONS.items()]
             for i in range(0, len(lines), 16)]
    failed = False
    with concurrent.futures.ThreadPoolExecutor(a.j) as pool:
        for same, report in pool.map(lambda case: check(a, *case), cases):
            failed |= not same
            print(report)
    raise SystemExit(failed)


main()
