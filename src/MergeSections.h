//===- MergeSections.h - Sections with SHF_MERGE ----------------*- C++ -*-===//

#pragma once
#include "Link.h"

namespace yauld {
// Splits a section into pieces. The vectors are buffers that all sections of a thread share. Returns false if the last
// string is not terminated.
bool splitMerge(Ctx &ctx, ObjFile &file, Merge &merge, Vec<u32> &offsets, Vec<u32> &hashes);
// Returns the index of the piece at an offset in the section.
u32 pieceAt(const Merge &merge, u64 offset);
void mergeSections(Ctx &ctx);
// off: that in a section with SPieces
u64 mergedOffset(Ctx &ctx, const ObjFile &file, const Sec &sec, u64 off);
} // namespace yauld
