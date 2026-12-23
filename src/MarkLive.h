#pragma once
#include "Link.h"

// What a relocation refers to.
struct Target {
  u32 id; // global symbol, or 0
  bool preempt, undef, tls;
  bool absolute;  // has no section; includes undefined symbols
  bool discarded; // local symbol in a discarded section
  bool inImage() const { return !preempt && !absolute && !tls; }
};
Target targetOf(Ctx &ctx, const ObjFile &f, u32 sym);

// Whether the instruction at a GOTPCRELX relocation can do without the GOT slot of a symbol that is not preemptible.
template <bool Pic> bool relaxable(const u8 *loc, const Rela &r) {
  if (r.addend != -4 || r.offset < (r.type == R_X86_64_GOTPCRELX ? 2 : 3))
    return false;
  u8 op = loc[-2], modRm = loc[-1];
  if (op == 0x8b || (op == 0xff && (modRm == 0x15 || modRm == 0x25)))
    return true;
  return !Pic && r.type == R_X86_64_REX_GOTPCRELX;
}
inline bool relaxesGot(Ctx &ctx, const Target &t, const u8 *loc, const Rela &r) {
  return t.inImage() && (ctx.arg.pie ? relaxable<true>(loc, r) : relaxable<false>(loc, r));
}

inline void setGotRelaxed(Ctx &ctx) {
  if (!ctx.gotRelaxed.load(relaxed))
    ctx.gotRelaxed.store(true, relaxed);
}

u32 pieceAt(const Merge &m, u64 off);
void scanExact(Ctx &ctx);

// Diagnostics
inline DiagKey scanKey(const ObjFile &f, const Sec *s, u32 rel) { // as lld with one thread: .eh_frame first
  return {u64(s->flags & SEh ? 0 : 1) << 32 | f.pos, u64(f.indexOf(s)) << 32 | rel};
}
struct UndefRef {
  DiagKey key;
  u32 sym; // of the file
  const ObjFile *file;
  const Sec *sec;
  u64 off;
};
void reportUndefined(Ctx &ctx, Vec<UndefRef> &refs);
string duplicateSymbol(Ctx &ctx, u32 id, const ObjFile &f, u32 sym); // f has the second definition
string relocName(u32 type);
string fileOf(Ctx &ctx, u32 id); // that defines the symbol, or the first one that refers to it
string symbolName(Ctx &ctx, const ObjFile &f, u32 sym);
string placeOf(Ctx &ctx, const ObjFile &f, const Sec *s, u64 off);      // a.o:(symbol), or a.o:(.text+0x1)
string locationOf(Ctx &ctx, const ObjFile &f, const Sec *s, u64 off);   // a.o:(.text+0x1), or with its function
string referencedBy(Ctx &ctx, const ObjFile &f, const Sec *s, u64 off); // the lines of a message
