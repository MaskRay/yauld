#pragma once
#include "MarkLive.h"

inline OutSec *synOut(Ctx &ctx, Synthetic s) { return ctx.outOfSyn[s] < 0 ? nullptr : &ctx.outs[ctx.outOfSyn[s]]; }
inline u64 synAddr(Ctx &ctx, Synthetic s) { return ctx.outOfSyn[s] < 0 ? 0 : ctx.outs[ctx.outOfSyn[s]].addr; }
inline bool ibt(Ctx &ctx) { return ctx.features & GNU_PROPERTY_X86_FEATURE_1_IBT; }
inline u64 pltEntryVA(Ctx &ctx, u32 slot) {
  return ibt(ctx) ? synAddr(ctx, SynPltSec) + 16 * u64(slot - 1) : synAddr(ctx, SynPlt) + 16 * u64(slot);
}
inline u64 gotPltEntryVA(Ctx &ctx, u32 slot) { return synAddr(ctx, SynGotPlt) + 8 * (2 + u64(slot)); }
enum SymtabPart { NotInSymtab, Localized, Global };
SymtabPart symtabPart(Ctx &ctx, u32 id);
u64 mergedOffset(Ctx &ctx, const ObjFile &f, const Sec &s, u64 off); // in the output section
bool localInSymtab(const ObjFile &f, u32 i);
u8 fdeEncoding(Ctx &ctx, const u8 *p, const u8 *end);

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
