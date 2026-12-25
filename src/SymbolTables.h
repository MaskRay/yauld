//===- SymbolTables.h - .symtab, and what symbols need ----------*- C++ -*-===//

#pragma once
#include "Diagnostics.h"
#include "MergeSections.h"

namespace yauld {
void readRetainedSymbols(Ctx &ctx);
void demoteSymbols(Ctx &ctx);
// What a pass over symVector finds. Each has one element for each chunk of symVector.
struct FoundSymbols {
  explicit FoundSymbols(u32 numChunks)
      : dynamic(numChunks), dynamicNames(numChunks), numHashed(numChunks), shared(numChunks), needy(numChunks) {}

  std::vector<Vec<u32>> dynamic; // ids of the symbols for .dynsym
  std::vector<u64> dynamicNames; // the size of their names in .dynstr
  std::vector<u32> numHashed;    // how many of them are in .gnu.hash
  std::vector<Vec<u32>> shared;  // ids of those that a shared library defines
  std::vector<Vec<u32>> needy;   // ids of the symbols with one of the flags Need*
};
// Whether a symbol for .dynsym is in .gnu.hash
inline bool isInGnuHash(Ctx &ctx, u32 id) { return ctx.arg.gnuHash && kindOf(ctx, id) == KDefined; }
// Gives symbols places in the symbol tables, the GOT and the PLT.
void layoutSymbolTables(Ctx &ctx);
// Orders the local symbols, and finds the final indices of all for relocations in the output. This is after the last
// symbols have been added, those of thunks.
void finishLocalSymbols(Ctx &ctx);

// Returns null if there is none.
LocalNeed *findLocalNeed(Ctx &ctx, LocalSym local);
// Whether the address of an ifunc is its PLT entry
bool isCanonical(Ctx &ctx, const ObjFile &file, u32 symIndex);
// Returns the size of a symbol, or 0 if its address is a PLT entry.
u64 sizeOf(Ctx &ctx, const ObjFile &file, u32 symIndex);
Slots &addSlots(Ctx &ctx, u32 id);
// Adds what a GOT entry is for, and returns its slot. All but two kinds take two entries.
u32 addGot(Ctx &ctx, u32 id, LocalSym local, GotUse use);

enum SymtabPart { NotInSymtab, Localized, Global };
// With -r, names have their versions.
inline string_view nameInSymtab(Ctx &ctx, u32 id) { return ctx.arg.relocatable ? fullName(ctx, id) : symName(ctx, id); }
// lld: retainKeepsInSymtab. Whether --retain-symbols-file leaves a global symbol in .symtab
bool isListedOrUsed(Ctx &ctx, u32 id);
inline bool isRetained(Ctx &ctx, u32 id) { return likely(!ctx.retainedSymbols) || isListedOrUsed(ctx, id); }
// Returns where a global symbol is in .symtab, unless --retain-symbols-file removes it.
[[gnu::always_inline]] inline SymtabPart unfilteredPart(Ctx &ctx, u32 id) {
  const u32 state = ctx.symState[id];
  if (!(state & UsedInObj))
    return NotInSymtab;
  if ((state & KindMask) == KDefined) {
    const Sec *sec = ctx.symSec[id];
    if (sec && sec->flags & SPieces) {
      const Merge &merge = ctx.objs[sec->file]->merges[sec->relOff];
      const u32 piece = pieceAt(merge, elfSym(ctx, id).value);
      const bool isLive = merge.hash[piece].load(relaxed) & 1;
      if (!isLive)
        return NotInSymtab;
    }
  } else if (ctx.arg.gcSections && !(ctx.symFlags[id].load(relaxed) & Marked)) {
    return NotInSymtab;
  }
  return isLocalized(state) && !ctx.arg.relocatable ? Localized : Global;
}
// Returns where a global symbol is in .symtab.
[[gnu::always_inline]] inline SymtabPart symtabPart(Ctx &ctx, u32 id) {
  const SymtabPart part = unfilteredPart(ctx, id);
  return part != NotInSymtab && isRetained(ctx, id) ? part : NotInSymtab;
}
// Returns the index of a symbol in .symtab. This needs copyRelocs.
inline u32 symtabIndex(Ctx &ctx, const ObjFile &file, u32 symIndex) {
  return symIndex < file.firstGlobal ? file.localIndex[symIndex]
                                     : ctx.symIndex[file.symId[symIndex - file.firstGlobal]];
}

// Writes the local symbols of a file, and the global ones in Ctx::symChunks[chunkIndex].
void writeLocals(Ctx &ctx, const ObjFile &file);
void writeGlobals(Ctx &ctx, u32 chunkIndex);
void writeResolverSymbols(Ctx &ctx);
void writeSpecialSymbols(Ctx &ctx);
void writeDynamicNames(Ctx &ctx, u32 index);
void writeDynamicSymbols(Ctx &ctx, u32 begin, u32 end);
void reorderLocals(Ctx &ctx);
} // namespace yauld
