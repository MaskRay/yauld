//===- DynamicSections.h - What the dynamic linker reads --------*- C++ -*-===//

#pragma once
#include "SymbolTables.h"

namespace yauld {
constexpr u32 verdefSize = sizeof(Elf64_Verdef) + sizeof(Elf64_Verdaux); // of an entry of .gnu.version_d
// Orders .dynsym, and creates the sections with versions and hash tables.
void layoutDynamicSymbols(Ctx &ctx, const FoundSymbols &found);
void computeDynamic(Ctx &ctx);
// Computes .dynamic and sets its size.
void layoutDynamic(Ctx &ctx);
void writeGnuHash(Ctx &ctx, u8 *at);
} // namespace yauld
