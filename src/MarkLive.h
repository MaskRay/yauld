#pragma once
#include "Arch.h"

// What a relocation refers to.
struct Target {
  u32 id; // global symbol, or 0
  bool preempt, undef, tls;
  bool absolute; // has no section; includes undefined symbols
  bool ifunc;    // is reached through .got.plt
  bool inImage() const { return !preempt && !absolute && !tls; }
};
Target targetOf(Ctx &ctx, u32 id);
Target targetOf(Ctx &ctx, const ObjFile &f, u32 sym);

inline void setFlag(atomic<bool> &flag) { // of all threads
  if (!flag.load(relaxed))
    flag.store(true, relaxed);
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
Unresolved policyFor(Ctx &ctx, u32 id); // for references to an undefined symbol; id 0: to a local one
void reportUndefined(Ctx &ctx, Vec<UndefRef> &refs);
string duplicateSymbol(Ctx &ctx, u32 id, const ObjFile &f, u32 sym); // f has the second definition
string_view rawName(Ctx &ctx, const ObjFile &f, u32 sym);            // as in the file
string symbolName(Ctx &ctx, const ObjFile &f, u32 sym);
string placeOf(Ctx &ctx, const ObjFile &f, const Sec *s, u64 off); // a.o:(symbol), or a.o:(.text+0x1)
// The source line of the offset or of the variable `name`, else the source file, or an empty string.
string sourceOf(Ctx &ctx, const ObjFile &f, const Sec *s, u64 off, string_view name);
string locationOf(Ctx &ctx, const ObjFile &f, const Sec *s, u64 off); // a.o:(.text+0x1), or with its function
string referencedBy(Ctx &ctx, const ObjFile &f, const Sec *s, u64 off, string_view name); // the lines of a message
