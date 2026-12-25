//===- Resolve.h - Symbol resolution ----------------------------*- C++ -*-===//

#pragma once
#include "Link.h"

namespace yauld {
// Interns the name and appends it to symVector.
u32 insertSymbol(Ctx &ctx, string_view name);
void resolveSymbols(Ctx &ctx);
// Applies --wrap and versions in names to the symbols of all files.
void redirectSymbols(Ctx &ctx);
// Adds a reference, as from -u, and extracts what defines the symbol.
u32 addUndefined(Ctx &ctx, string_view name, u8 info = 0);
// Adds a file of the linker.
ObjFile *addInternalObj(Ctx &ctx, u32 numSections);
// lld: replaceCommonSymbols. Gives the common symbols sections of a file that precedes all others.
void addCommonSections(Ctx &ctx);
void checkSharedReferences(Ctx &ctx);
} // namespace yauld
