//===- DynRelocs.h - Dynamic relocations and the GOT ------------*- C++ -*-===//

#pragma once
#include "Link.h"

namespace yauld {
inline bool mayHaveDynRel(Ctx &ctx, const Sec &sec) {
  return sec.flags & SWrite || !(ctx.arg.zText || sec.flags & SEh);
}
// Whether .relr.dyn, instead of .rela.dyn, has the relative relocation at the offset in a section
inline bool usesRelr(Ctx &ctx, const Sec &sec, u64 off) { return ctx.arg.relrPack && sec.p2align && !(off & 1); }
// Before Android 15, relocations in .relr.dyn are applied after packed ones, so that resolvers among the latter would
// run too early. (lld: getIRelativeSection)
inline Synthetic sectionOfIrelative(Ctx &ctx) { return ctx.arg.androidPack ? SynRelaPlt : SynRelaDyn; }
// Returns the size of a dynamic relocation.
inline u32 dynRelSize(Ctx &ctx) { return ctx.arg.isRela ? sizeof(Rela) : sizeof(Elf64_Rel); }
// Returns the type of the dynamic relocation of a GOT entry, or 0.
u32 gotRelType(Ctx &ctx, const GotEntry &entry);

// Finds all relative relocations.
void collectRelative(Ctx &ctx);
// Finds those of the GOT entries from an index on.
void addRelativeGot(Ctx &ctx, u32 first);
// Puts them in the order of the addresses.
void orderRelative(Ctx &ctx);
// Computes .relr.dyn. Returns whether its size has changed.
bool encodeRelr(Ctx &ctx);
// Returns the number of relocations in .rela.dyn.
u64 countDynRelocs(Ctx &ctx);

// Computes the R_*_RELATIVE relocations in .rela.dyn for the words of one section.
void computeRelative(Ctx &ctx, const RelativeWords &words, Rela *out);
// Returns the other relocations of .rela.dyn, but not those of ifuncs. They have no order.
Vec<Rela> computeOtherDynRelocs(Ctx &ctx);
// Writes the R_*_RELATIVE relocations of one section, and the other ones.
void writeRelative(Ctx &ctx, const RelativeWords &words);
void writeDynRelocs(Ctx &ctx);
void writeRelaPlt(Ctx &ctx);
void writeGot(Ctx &ctx);
} // namespace yauld
