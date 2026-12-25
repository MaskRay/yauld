//===- Memtag.h - Memory tagging for AArch64 --------------------*- C++ -*-===//

#pragma once
#include "Link.h"

namespace yauld {
constexpr u32 memtagNoteSize = 24;
// Whether the program tags memory
bool hasMemtag(Ctx &ctx);
// Fills in Ctx::taggedSyms and taggedGlobals.
void findTaggedSymbols(Ctx &ctx);
// Whether all accesses to the symbol of a file expect that its memory has a tag
bool isTagged(Ctx &ctx, const ObjFile &file, u32 symIndex);
bool isTagged(Ctx &ctx, const GotEntry &entry);
// Finds the size of .memtag.globals.dynamic. Returns whether it has changed.
bool layoutTaggedGlobals(Ctx &ctx);
void writeTaggedGlobals(Ctx &ctx);
} // namespace yauld
