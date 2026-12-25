//===- MergeSections.h - Sections with SHF_MERGE ----------------*- C++ -*-===//

#pragma once
#include "Link.h"

namespace yauld {
// Splits a section into pieces. The vectors are buffers that all sections of a thread share. Returns false if the last
// string is not terminated.
bool splitMerge(Ctx &ctx, ObjFile &file, Merge &merge, Vec<u32> &offsets, Vec<u32> &hashes);
// Returns the index of the piece at an offset in a section with Merge::buckets.
inline u32 pieceInBucket(const Merge &merge, u64 offset) {
  // Two steps, which are enough for most pieces, need no branch that the CPU could mispredict.
  const Merge::Piece *next = merge.pieces + merge.buckets[offset / Merge::bucketSize] + 1;
  next += next->off <= offset;
  next += next->off <= offset;
  while (next->off <= offset)
    ++next;
  return next - merge.pieces - 1;
}
// Returns the index of the piece at an offset in the section.
u32 pieceAt(const Merge &merge, u64 offset);
// Whether the piece at an offset in the section is live. Debug strings have no hashes, and all are.
inline bool isPieceLive(const Merge &merge, u64 offset) {
  return !merge.hash || merge.hash[pieceAt(merge, offset)].load(relaxed) & 1;
}
void mergeSections(Ctx &ctx);
// Merges sections of splitMerge() that have no pieces yet.
void mergeDebugStrings(Ctx &ctx, Merged &merged);
// Sets the offsets of the shards and returns the size of all.
u64 placeShards(Shard *shards, u64 align);
// off: that in a section with SPieces
u64 mergedOffset(Ctx &ctx, const ObjFile &file, const Sec &sec, u64 off);
} // namespace yauld
