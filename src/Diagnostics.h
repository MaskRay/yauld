//===- Diagnostics.h - Names and places in messages -------------*- C++ -*-===//

#pragma once
#include "Link.h"

namespace yauld {
// file: as in SymDef
string fileName(Ctx &ctx, u32 file);
// Returns the name of the file that defines the symbol, or of the first one that refers to it.
string fileOf(Ctx &ctx, u32 id);
// These have the version.
string_view fullName(Ctx &ctx, u32 id);
string demangleId(Ctx &ctx, u32 id);
// For --trace-symbol. state: that of the symbol; file: as in SymDef
// Returns foo for __real_foo after redirectSymbols() has made the latter a copy, for messages. (lld: SymbolTable::wrap)
u32 wrappedOf(Ctx &ctx, u32 id);
[[gnu::cold]] void printTraced(Ctx &ctx, u32 id, u32 file, const char *what);
inline void traceSymbol(Ctx &ctx, u32 id, u32 state, u32 file, const char *what) {
  if (unlikely(state & Traced))
    printTraced(ctx, id, file, what);
}
// Reports an error, and runs --error-handling-script.
void errorWithScript(Ctx &ctx, const string &msg, const char *tag, const string &name);

// A symIndex is that of a symbol in the symbol table of the file, local or global.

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
