#pragma once
#include "MarkLive.h"

inline OutSec *synOut(Ctx &ctx, Synthetic s) { return ctx.outOfSyn[s] < 0 ? nullptr : &ctx.outs[ctx.outOfSyn[s]]; }
inline u64 synAddr(Ctx &ctx, Synthetic s) { return ctx.outOfSyn[s] < 0 ? 0 : ctx.outs[ctx.outOfSyn[s]].addr; }
inline u8 *synAt(Ctx &ctx, Synthetic s) { return ctx.outOfSyn[s] < 0 ? nullptr : ctx.out.buf + synOut(ctx, s)->off; }
inline bool usesPltSec(Ctx &ctx) { return ctx.features & ctx.arch->pltSecFeature; }
inline u64 pltEntryVA(Ctx &ctx, u32 slot) {
  u64 off = ctx.arch->pltEntrySize * u64(slot - 1);
  return usesPltSec(ctx) ? synAddr(ctx, SynPltSec) + off : synAddr(ctx, SynPlt) + ctx.arch->pltHeaderSize + off;
}
inline u64 gotEntryVA(Ctx &ctx, u32 slot) { return synAddr(ctx, SynGot) + 8 * u64(slot - 1); }
inline u64 gotPltEntryVA(Ctx &ctx, u32 slot) { return synAddr(ctx, SynGotPlt) + 8 * (2 + u64(slot)); }
enum SymtabPart { NotInSymtab, Localized, Global };
SymtabPart symtabPart(Ctx &ctx, u32 id);
u64 mergedOffset(Ctx &ctx, const ObjFile &f, const Sec &s, u64 off); // in the output section
bool localInSymtab(const ObjFile &f, u32 i);
// The size of a pointer with a DW_EH_PE_* encoding, 0 if it is unknown.
inline u32 ehPointerSize(u8 enc) {
  u8 e = enc & 15;
  return e == 0 || e == 8 || e == 4 || e == 12 ? 8 : e == 3 || e == 11 ? 4 : e == 2 || e == 10 ? 2 : 0;
}

// Whether the section has a place of its own in its output section, and what it is.
inline const Merged &mergedOf(Ctx &ctx, const ObjFile &f, const Sec &s) {
  return *ctx.mergedSecs[f.merges[s.relOff].parent];
}
inline bool hasPlace(Ctx &ctx, const ObjFile &f, u32 i) {
  const Sec &s = f.secs[i];
  if (!(f.state[i].load(relaxed) & Live) || s.flags & SEh)
    return false;
  return !(s.flags & SPieces) || mergedOf(ctx, f, s).leader == &s;
}
inline u64 placedSize(Ctx &ctx, const ObjFile &f, const Sec &s) {
  return s.flags & SPieces ? mergedOf(ctx, f, s).size : s.size;
}
inline u64 offsetOf(Ctx &ctx, const Sec &s) { return ctx.objs[s.file]->secOff[ctx.objs[s.file]->indexOf(&s)]; }
inline u64 fileOffset(Ctx &ctx, const Merged &m) {
  return ctx.outs[ctx.outOfClass[m.leader->osec]].off + offsetOf(ctx, *m.leader);
}

// S + A for the value sva of its symbol in symVA or localVA.
inline u64 targetVA(Ctx &ctx, const ObjFile &f, const Rela &r, u64 sva) {
  if (sva & slowVA) {
    if (r.sym >= f.firstGlobal)
      return (ctx.arch->classOf(r.type) == CPlt ? sva & vaMask : 0) + r.addend;
    const Sec &s = f.secs[f.secIdx[f.syms[r.sym].shndx]];
    u64 off = f.syms[r.sym].value + r.addend;
    if (off < s.size)
      return ctx.outs[ctx.outOfClass[s.osec]].addr + mergedOffset(ctx, f, s, off);
    if (off > s.size)
      diag(ctx, scanKey(f, &s, 0),
           f.name() + ":(" + f.secName(&s) + "): offset " + hex(off) + " is outside the section");
    return r.addend; // as lld
  }
  return (sva & vaMask) + r.addend;
}
// The index of the GOT entry of a local symbol.
u32 localGot(Ctx &ctx, const ObjFile &f, u32 sym);
constexpr u64 nonAllocKey = 1ull << 63; // plus the file offset: orders messages about sections without SHF_ALLOC
// p: the address of the relocation, or the key
[[gnu::cold]] void rangeError(Ctx &ctx, const ObjFile &f, const Sec &s, const Rela &r, u64 p, i64 v, i64 min, u64 max);
