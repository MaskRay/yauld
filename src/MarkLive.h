//===- MarkLive.h - What relocations refer to -------------------*- C++ -*-===//

#pragma once
#include "Arch.h"
#include <span>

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

u32 pieceAt(const Merge &merge, u64 offset);
// Whether an FDE does not keep the section: it is code or something that code keeps.
inline bool isKeptByCode(const Sec &sec) { return sec.flags & (SExec | SLinkOrder) || sec.group; }
std::span<Dependent> dependentsOf(ObjFile &file, u32 secIndex);
// Returns the section of the function that an FDE of the section ehFrame describes, or null if the FDE is dead.
const Sec *functionOf(Ctx &ctx, const ObjFile &file, const Sec &ehFrame, const EhPiece &fde);
void scanExact(Ctx &ctx);

// Diagnostics. A symIndex is that of a symbol in the symbol table of the file, local or global.

// Orders messages about relocations as lld with one thread does: .eh_frame sections come first.
inline DiagKey scanKey(const ObjFile &file, const Sec *sec, u32 rel) {
  const u64 phase = sec->flags & SEh ? 0 : 1;
  return {phase << 32 | file.pos, u64(file.indexOf(sec)) << 32 | rel};
}

// A reference to an undefined symbol.
struct UndefRef {
  DiagKey key;
  u32 sym; // of the file
  const ObjFile *file;
  const Sec *sec;
  u64 off;
};
// Tells what to do about references to an undefined symbol. id 0: to a local one.
Unresolved policyFor(Ctx &ctx, u32 id);
void reportUndefined(Ctx &ctx, Vec<UndefRef> &refs);
// Returns the message about a second definition of a symbol, in this file.
string duplicateSymbol(Ctx &ctx, u32 id, const ObjFile &file, u32 symIndex);

// The name of a symbol: as in the file, or demangled and with its version.
string_view rawName(Ctx &ctx, const ObjFile &file, u32 symIndex);
string symbolName(Ctx &ctx, const ObjFile &file, u32 symIndex);

// Returns the index of the first symbol of this type whose range contains the offset, or 0. STT_NOTYPE: of any type.
u32 enclosingSymbol(Ctx &ctx, const ObjFile &file, const Sec *sec, u64 offset, int type);
// a.o:(symbol), or a.o:(.text+0x1) if no symbol contains the offset
string placeOf(Ctx &ctx, const ObjFile &file, const Sec *sec, u64 offset);
// a.o:(.text+0x1), or a.o:(function f: .text+0x1)
string locationOf(Ctx &ctx, const ObjFile &file, const Sec *sec, u64 offset);
// Returns the source line of the offset or of the variable `name`, else the source file, or an empty string.
string sourceOf(Ctx &ctx, const ObjFile &file, const Sec *sec, u64 offset, string_view name);
// Returns the lines of a message that say where a reference is. name: as in sourceOf().
string referencedBy(Ctx &ctx, const ObjFile &file, const Sec *sec, u64 offset, string_view name);
} // namespace yauld
