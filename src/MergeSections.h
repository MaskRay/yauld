//===- MergeSections.h - Sections with SHF_MERGE ----------------*- C++ -*-===//

#pragma once
#include "Link.h"

namespace yauld {
void mergeSections(Ctx &ctx);
// off: that in a section with SPieces
u64 mergedOffset(Ctx &ctx, const ObjFile &file, const Sec &sec, u64 off);
} // namespace yauld
