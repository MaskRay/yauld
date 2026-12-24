//===- Scan.h - Relocation types for the marking loop -----------*- C++ -*-===//

// What the marking loop needs of a target, so that it is compiled for each: a call per relocation would cost 2%.
#pragma once
#include "../Arch.h"
#include <array>

namespace yauld {
#ifndef R_X86_64_CODE_4_GOTPCRELX // glibc before 2.41
enum { R_X86_64_CODE_4_GOTPCRELX = 43, R_X86_64_CODE_4_GOTTPOFF, R_X86_64_CODE_4_GOTPC32_TLSDESC };
constexpr int R_X86_64_CODE_6_GOTTPOFF = 50;
#endif

struct X86_64Scan {
  static constexpr auto classes = [] {
    std::array<RelClass, 51> c;
    c.fill(CUnknown);
    c[R_X86_64_NONE] = CNone;
    c[R_X86_64_PC8] = c[R_X86_64_PC16] = c[R_X86_64_PC32] = c[R_X86_64_PC64] = CPc;
    c[R_X86_64_PLT32] = CPlt;
    c[R_X86_64_8] = c[R_X86_64_16] = c[R_X86_64_32] = c[R_X86_64_32S] = CAbs;
    c[R_X86_64_64] = CWord;
    c[R_X86_64_GOTPCRELX] = c[R_X86_64_REX_GOTPCRELX] = c[R_X86_64_CODE_4_GOTPCRELX] = CGotRelaxed;
    c[R_X86_64_GOTPCREL] = CGot;
    c[R_X86_64_TPOFF32] = c[R_X86_64_TPOFF64] = CTlsLe;
    c[R_X86_64_DTPOFF32] = c[R_X86_64_DTPOFF64] = CTlsOff;
    c[R_X86_64_SIZE32] = c[R_X86_64_SIZE64] = CSize;
    c[R_X86_64_GOTTPOFF] = c[R_X86_64_CODE_4_GOTTPOFF] = c[R_X86_64_CODE_6_GOTTPOFF] = CTlsIe;
    c[R_X86_64_GOTPC32_TLSDESC] = c[R_X86_64_CODE_4_GOTPC32_TLSDESC] = CTlsDesc;
    c[R_X86_64_TLSDESC_CALL] = CTlsDescCall;
    c[R_X86_64_TLSGD] = CTlsGd;
    c[R_X86_64_TLSLD] = CTlsLd;
    c[R_X86_64_GOTPC32] = c[R_X86_64_GOTPC64] = CGotBasePc;
    c[R_X86_64_GOTOFF64] = CGotBaseRel;
    c[R_X86_64_GOT32] = c[R_X86_64_GOT64] = CGotBaseGot;
    c[R_X86_64_PLTOFF64] = CGotBasePlt;
    return c;
  }();

  // See Arch::relaxesGot. SlowRelocation::relaxGot() does it. (lld: X86_64::adjustGotPcExpr)
  static bool relaxesGot(bool pic, const u8 *loc, const Rela &rel) {
    const u32 numBytesBefore = rel.type == R_X86_64_GOTPCRELX ? 2 : 3;
    if (rel.addend != -4 || rel.offset < numBytesBefore)
      return false;
    const u8 op = loc[-2];
    const u8 modRm = loc[-1];
    const bool isMov = op == 0x8b;
    const bool isCallOrJump = op == 0xff && (modRm == 0x15 || modRm == 0x25);
    if (isMov || isCallOrJump)
      return true;
    // The others get an immediate operand, which needs a REX prefix here.
    return !pic && rel.type != R_X86_64_GOTPCRELX;
  }
};

#ifndef R_AARCH64_PLT32
enum { R_AARCH64_PLT32 = 314, R_AARCH64_GOTPCREL32, R_AARCH64_PATCHINST, R_AARCH64_FUNCINIT64 };
#endif
#ifndef R_AARCH64_TLS_DTPREL64
enum { R_AARCH64_TLS_DTPMOD64 = 1028, R_AARCH64_TLS_DTPREL64, R_AARCH64_TLS_TPREL64 };
#endif
#ifndef R_AARCH64_AUTH_ABS64
enum {
  R_AARCH64_AUTH_ABS64 = 580,
  R_AARCH64_AUTH_GOT_LD_PREL19 = 588,
  R_AARCH64_AUTH_ADR_GOT_PAGE = 590,
  R_AARCH64_AUTH_LD64_GOT_LO12_NC = 591,
  R_AARCH64_AUTH_GOT_ADD_LO12_NC = 593,
  R_AARCH64_AUTH_GOT_ADR_PREL_LO21,
  R_AARCH64_AUTH_TLSDESC_ADR_PAGE21,
  R_AARCH64_AUTH_TLSDESC_LD64_LO12,
  R_AARCH64_AUTH_TLSDESC_ADD_LO12,
  R_AARCH64_AUTH_TLSDESC_CALL
};
#endif

struct AArch64Scan {
  static constexpr auto classes = [] {
    std::array<RelClass, R_AARCH64_TLS_DTPREL64 + 1> c;
    c.fill(CUnknown);
#define RELOC(name, relClass) c[name] = relClass;
#include "AArch64.inc"
#undef RELOC
    return c;
  }();

  // The relaxation of a GOT load keeps the GOT entry, as in lld.
  static bool relaxesGot(bool pic, const u8 *loc, const Rela &rel) { return false; }
};

// Calls fn with the Scan struct of the target.
template <class F> void withScan(const Arch &arch, F fn) {
  if (arch.machine == EM_AARCH64)
    fn(AArch64Scan());
  else
    fn(X86_64Scan());
}
} // namespace yauld
