// What the marking loop needs of a target, so that it is compiled for each: a call per relocation would cost 2%.
#pragma once
#include "../Arch.h"
#include <array>

struct X86_64Scan {
  static constexpr auto classes = [] {
    std::array<RelClass, 51> c;
    c.fill(CUnsupported);
    for (u32 type : {R_X86_64_COPY, R_X86_64_GLOB_DAT, R_X86_64_JUMP_SLOT, R_X86_64_RELATIVE, R_X86_64_DTPMOD64,
                     R_X86_64_TLSDESC, R_X86_64_IRELATIVE, R_X86_64_RELATIVE64, 39, 40, 46, 47, 48, 49})
      c[type] = CUnknown;
    c[R_X86_64_NONE] = CNone;
    c[R_X86_64_PC8] = c[R_X86_64_PC16] = c[R_X86_64_PC32] = c[R_X86_64_PC64] = CPc;
    c[R_X86_64_PLT32] = CPlt;
    c[R_X86_64_8] = c[R_X86_64_16] = c[R_X86_64_32] = c[R_X86_64_32S] = CAbs;
    c[R_X86_64_64] = CWord;
    c[R_X86_64_GOTPCRELX] = c[R_X86_64_REX_GOTPCRELX] = CGotRelaxed;
    c[R_X86_64_GOTPCREL] = CGot;
    c[R_X86_64_TPOFF32] = c[R_X86_64_TPOFF64] = CTlsLe;
    c[R_X86_64_DTPOFF32] = c[R_X86_64_DTPOFF64] = CTlsOff;
    c[R_X86_64_SIZE32] = c[R_X86_64_SIZE64] = CSize;
    c[R_X86_64_GOTTPOFF] = CTlsIe;
    c[R_X86_64_GOTPC32_TLSDESC] = CTlsDesc;
    c[R_X86_64_TLSDESC_CALL] = CTlsDescCall;
    c[R_X86_64_TLSGD] = CTlsGd;
    c[R_X86_64_TLSLD] = CTlsLd;
    return c;
  }();
  static bool relaxesGot(bool pic, const u8 *loc, const Rela &r) {
    if (r.addend != -4 || r.offset < (r.type == R_X86_64_GOTPCRELX ? 2 : 3))
      return false;
    u8 op = loc[-2], modRm = loc[-1];
    if (op == 0x8b || (op == 0xff && (modRm == 0x15 || modRm == 0x25)))
      return true;
    return !pic && r.type == R_X86_64_REX_GOTPCRELX;
  }
};

// Calls f with the Scan struct of the target.
template <class F> void withScan(const Arch &arch, F f) { f(X86_64Scan()); }
