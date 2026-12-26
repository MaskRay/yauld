//===- Relocations.h - What relocations refer to and need -------*- C++ -*-===//

#pragma once
#include "Link.h"

namespace yauld {
// What a relocation refers to.
struct Target {
  u32 id;       // global symbol, or 0
  bool preempt; // is preemptible
  bool undef;
  bool tls;
  bool absolute; // has no section; includes undefined symbols
  bool ifunc;    // is reached through .got.plt
  bool inImage() const { return !preempt && !absolute && !tls; }
};
Target targetOf(Ctx &ctx, u32 id);
Target targetOf(Ctx &ctx, const ObjFile &file, u32 symIndex);
// Returns the section of the function that an FDE of the section ehFrame describes, or null if the FDE is dead.
const Sec *functionOf(Ctx &ctx, const ObjFile &file, const Sec &ehFrame, const EhPiece &fde);

// Orders messages about relocations as lld with one thread does: .eh_frame sections come first.
inline DiagKey scanKey(const ObjFile &file, const Sec *sec, u32 rel) {
  const u64 phase = sec->flags & SEh ? 0 : 1;
  return {phase << 32 | file.pos, u64(file.indexOf(sec)) << 32 | rel};
}
void scanExact(Ctx &ctx);
// Reports a relocation of an .eh_frame section if its type is not for data. Returns whether it is valid.
bool checkEhReloc(Ctx &ctx, const ObjFile &file, const Sec &sec, u32 index);
// Relocates the contents at `at` of a section without SHF_ALLOC.
void relocateNonAlloc(Ctx &ctx, const ObjFile &file, const Sec &sec, u8 *at);

// Reports a value that is not in [min, max]. loc: the place of the relocation in the output
[[gnu::cold]] void rangeError(Ctx &ctx, const ObjFile &file, const Sec &sec, const Rela &rel, const u8 *loc, i64 value,
                              i64 min, u64 max, u32 numErrors = 0);
// Reports a value that is not a multiple of align.
[[gnu::cold]] void alignmentError(Ctx &ctx, const ObjFile &file, const Sec &sec, const Rela &rel, const u8 *loc,
                                  u64 value, u32 align, u32 numErrors);
// Stores the difference of a CUlebSet and a CUlebSub relocation.
void storeUleb128(Ctx &ctx, const ObjFile &file, const Sec &sec, const Rela &rel, u8 *loc, u64 value);
void reportUnpaired(Ctx &ctx, const ObjFile &file, const Sec &sec, const Rela &rel, const u8 *loc);
} // namespace yauld
