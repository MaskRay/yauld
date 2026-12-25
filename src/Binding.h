//===- Binding.h - Sections and symbols of the files that are linked -*- C++ -*-===//

#pragma once
#include "Link.h"

namespace yauld {
void bindSymbols(Ctx &ctx);
// Returns the index of the piece at an offset in the section.
u32 pieceAt(const Merge &merge, u64 offset);
} // namespace yauld
