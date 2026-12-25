//===- MergeSections.cpp - Contents of SHF_MERGE sections -----------------===//

// Splits sections into pieces, finds the equal ones, and gives the different ones offsets. Shards, which are chosen by
// the hash, are independent of each other.

#define XXH_INLINE_ALL
#include "MergeSections.h"
#include "Compress.h"
#include "Layout.h"
#include "LinkerScript.h"
#include "ScriptSections.h"
#include <algorithm>
#include <array>
#include <span>
#include <unordered_map>
#include <utility>
#include <xxhash.h>

using namespace yauld;

constexpr u32 numShards = std::extent_v<decltype(Merged::shards)>;

static u32 shardOf(u32 hash) { return hash >> (32 - std::countr_zero(numShards)); }

u64 yauld::placeShards(Shard *shards, u64 align) {
  u64 off = 0;
  for (Shard &shard : std::span(shards, numShards)) {
    if (shard.size)
      off = alignTo(off, align);
    shard.off = off;
    off += shard.size;
  }
  return off;
}

// Splitting

// Creates Merge::buckets.
static void createBuckets(Merge &merge) {
  merge.buckets = alloc<u32>(divCeil(merge.sec->size, Merge::bucketSize));
  u32 bucket = 0;
  for (u32 piece = 0; piece < merge.numPieces; ++piece)
    for (; u64(bucket) * Merge::bucketSize < merge.pieces[piece + 1].off; ++bucket)
      merge.buckets[bucket] = piece;
}

// Whether mergeDebugStrings() can do it.
static bool isDebugString(Ctx &ctx, const Merge &merge) {
  const bool isString = (merge.sec->flags & (SAlloc | SStrings)) == SStrings;
  return isString && merge.entsize == 1 && !merge.sec->p2align && ctx.arg.optimize != 2 && !ctx.arg.relocatable;
}

// Returns false if the last string is not terminated.
static bool splitPieces(Ctx &ctx, Merge &merge, Vec<u32> &offsets, Vec<u32> &hashes) {
  const Sec &sec = *merge.sec;
  const u32 entsize = merge.entsize;
  const u8 *data = merge.data;
  // Without --gc-sections, and in sections that are not allocated, all pieces are live from the start.
  const u32 isLive = !(sec.flags & SAlloc) || !ctx.arg.gcSections;
  offsets.size = 0;
  hashes.size = 0;
  auto addPiece = [&](u32 offset, u32 size) __attribute__((always_inline)) {
    offsets.push(offset);
    hashes.push((u32(XXH3_64bits(data + offset, size)) & ~1u) | isLive);
  };

  bool isTerminated = true;
  if (!(sec.flags & SStrings)) {
    for (u32 offset = 0; offset < sec.size; offset += entsize)
      addPiece(offset, entsize);
  } else {
    auto isNull = [&](u32 offset) {
      return std::all_of(data + offset, data + offset + entsize, [](u8 byte) { return !byte; });
    };
    isTerminated = isNull(sec.size - entsize);
    if (!isTerminated) {
      // As in lld, there is one piece, which nothing keeps.
      offsets.push(entsize);
      hashes.push(0);
    }

    u32 offset = 0;
    while (isTerminated && offset < sec.size) {
      u32 end = offset;
      if (entsize == 1)
        end += strlen((const char *)data + offset);
      else
        while (!isNull(end))
          end += entsize;
      addPiece(offset, end - offset);
      offset = end + entsize;
    }
  }

  merge.numPieces = offsets.size;
  // One more offset saves pieceAt() callers a special case for the last piece.
  merge.pieces = alloc<Merge::Piece>(offsets.size + 1);
  for (u32 i = 0; i < offsets.size; ++i)
    merge.pieces[i].off = offsets[i];
  merge.pieces[offsets.size].off = sec.size;
  merge.hash = alloc<atomic<u32>>(offsets.size);
  memcpy((void *)merge.hash, hashes.data, offsets.size * sizeof(u32));
  // Debug sections refer to their strings in no order, and often.
  constexpr u32 minPieces = 64;
  if (!(sec.flags & SAlloc) && sec.flags & SStrings && merge.numPieces >= minPieces)
    createBuckets(merge);
  return isTerminated;
}

bool yauld::splitMerge(Ctx &ctx, ObjFile &file, Merge &merge, Vec<u32> &offsets, Vec<u32> &hashes) {
  Sec &sec = *merge.sec;
  const u32 entsize = entsizeOf(ctx, sec.entsizeCode);
  merge.entsize = entsize;
  const DiagKey key{file.pos, file.indexOf(&sec)};
  auto where = [&] { return file.place(&sec) + ": "; };
  if (sec.size % entsize) {
    diag(ctx, key,
         where() + "SHF_MERGE section size (" + std::to_string(sec.size) + ") must be a multiple of sh_entsize (" +
             std::to_string(entsize) + ")",
         /*isWarning=*/false, /*always=*/true);
    return true;
  }
  if (sec.flags & SWrite)
    diag(ctx, key, where() + "writable SHF_MERGE section is not supported");
  if (sec.flags & SCompressed) {
    u8 *data = alloc<u8>(sec.size);
    if (const char *problem = decompress(file, file.headerOf(&sec), data))
      diag(ctx, key, where() + "decompress failed: " + problem);
    merge.data = data;
  }

  merge.p2align = sec.p2align;
  merge.key = mergeKey(sec);
  // The table for all debug strings finds the pieces of these.
  if (isDebugString(ctx, merge) && sec.size && !merge.data[sec.size - 1])
    return true;
  return splitPieces(ctx, merge, offsets, hashes);
}

u32 yauld::pieceAt(const Merge &merge, u64 offset) {
  if (!(merge.sec->flags & SStrings))
    return std::min<u64>(offset / merge.entsize, merge.numPieces - 1);
  if (merge.buckets && offset < merge.sec->size)
    return pieceInBucket(merge, offset);

  // A binary search without branches that the CPU could mispredict
  const Merge::Piece *first = merge.pieces;
  for (u32 n = merge.numPieces; n > 1; n -= n / 2)
    first = first[n / 2].off <= offset ? first + n / 2 : first;
  return first - merge.pieces;
}

// Tail merging

// Compares the reversed strings that end at aEnd and bEnd, by 8 bytes at a time while both have that many.
static bool tailGreater(const u8 *aEnd, u32 aLen, const u8 *bEnd, u32 bLen) {
  const u32 common = std::min(aLen, bLen);
  u32 i = 0;
  for (; i + 8 <= common; i += 8) {
    const u64 a = read<u64>(aEnd - i - 8);
    const u64 b = read<u64>(bEnd - i - 8);
    if (a != b)
      return a > b;
  }
  for (; i < common; ++i) {
    const u8 a = *(aEnd - i - 1);
    const u8 b = *(bEnd - i - 1);
    if (a != b)
      return a > b;
  }
  return aLen > bLen;
}

namespace {
// lld: MergeTailSection. For -O2: a string that is the end of another one needs no space.
class TailMerger {
public:
  TailMerger(Ctx &ctx, Merged &merged) : ctx(ctx), merged(merged) {}
  // Returns the new shards, and sets the offsets of all pieces of the old ones, which have the different strings.
  Shard *run();

private:
  // A string without its byte of 0
  struct Tail {
    u64 key; // the last 8 bytes
    const u8 *end;
    u32 len;
    Shard::Piece *piece;
    bool operator<(const Tail &other) const {
      return key != other.key ? key > other.key : tailGreater(end, len, other.end, other.len);
    }
    bool endsWith(const Tail &other) const {
      return len >= other.len && !memcmp(end - other.len, other.end - other.len, other.len);
    }
  };

  void collectTails();
  void sortTails();
  void findBounds();
  void placeTails(Shard &shard, u32 first, u32 last);

  Ctx &ctx;
  Merged &merged;
  Tail *tails = nullptr;
  u32 numTails = 0;
  // Of the old shards in `tails`
  u32 firstTail[numShards + 1] = {};
  // Of the new shards in the sorted `tails`
  u32 bounds[numShards + 1] = {};
};
} // namespace

// Makes an array of all pieces. The key of a string has its last 8 bytes, so that most comparisons are of integers.
void TailMerger::collectTails() {
  for (u32 i = 0; i < numShards; ++i)
    firstTail[i + 1] = firstTail[i] + merged.shards[i].pieces.size;
  numTails = firstTail[numShards];
  tails = alloc<Tail>(numTails);
  parallelFor(ctx, numShards, [&](size_t i) {
    Tail *tail = tails + firstTail[i];
    for (Shard::Piece &piece : merged.shards[i].pieces) {
      const u32 len = piece.len - 1;
      const u32 keyLen = std::min(len, 8u);
      u64 key = 0;
      memcpy((u8 *)&key + 8 - keyLen, piece.data + len - keyLen, keyLen);
      *tail++ = {key, piece.data + len, len, &piece};
    }
  });
}

// Sample sort
void TailMerger::sortTails() {
  if (numTails < 8192) {
    std::sort(tails, tails + numTails);
    return;
  }

  constexpr u32 numBuckets = 256;
  constexpr u32 samplesPerBucket = 16;
  constexpr u32 numSamples = numBuckets * samplesPerBucket;
  std::vector<Tail> splitters;
  for (u32 i = 0; i < numSamples; ++i)
    splitters.push_back(tails[u64(numTails) * i / numSamples]);
  std::sort(splitters.begin(), splitters.end());
  for (u32 i = 1; i < numBuckets; ++i)
    splitters[i - 1] = splitters[i * samplesPerBucket];
  splitters.resize(numBuckets - 1);

  // By shard and bucket: first the number of strings, then the position of the next one
  std::vector<std::array<u32, numBuckets>> positions(numShards);
  u8 *bucketOf = alloc<u8>(numTails);
  parallelFor(ctx, numShards, [&](size_t shard) {
    for (u32 i = firstTail[shard]; i < firstTail[shard + 1]; ++i) {
      bucketOf[i] = std::upper_bound(splitters.begin(), splitters.end(), tails[i]) - splitters.begin();
      ++positions[shard][bucketOf[i]];
    }
  });
  u32 firstOfBucket[numBuckets + 1];
  u32 pos = 0;
  for (u32 bucket = 0; bucket < numBuckets; ++bucket) {
    firstOfBucket[bucket] = pos;
    for (u32 shard = 0; shard < numShards; ++shard)
      pos += std::exchange(positions[shard][bucket], pos);
  }
  firstOfBucket[numBuckets] = numTails;

  Tail *sorted = alloc<Tail>(numTails);
  parallelFor(ctx, numShards, [&](size_t shard) {
    for (u32 i = firstTail[shard]; i < firstTail[shard + 1]; ++i)
      sorted[positions[shard][bucketOf[i]]++] = tails[i];
  });
  parallelFor(ctx, numBuckets,
              [&](size_t bucket) { std::sort(sorted + firstOfBucket[bucket], sorted + firstOfBucket[bucket + 1]); });
  tails = sorted;
}

// Strings with a common end are neighbors, the longest first. So one that does not end its predecessor ends none, and
// may be the first one of a new shard.
void TailMerger::findBounds() {
  for (u32 i = 1; i <= numShards; ++i) {
    u32 &bound = bounds[i];
    bound = std::max(bounds[i - 1], u32(u64(numTails) * i / numShards));
    while (bound < numTails && bound && tails[bound - 1].endsWith(tails[bound]))
      ++bound;
  }
}

// Places the sorted strings first to last in a shard. One that ends the previous string has no space of its own.
void TailMerger::placeTails(Shard &shard, u32 first, u32 last) {
  const u64 align = 1ull << merged.p2align;
  shard.pieces.reserve(last - first);
  const Tail *previous = nullptr; // that needs space
  for (u32 i = first; i < last; ++i) {
    const Tail &tail = tails[i];
    const u64 offInPrevious = shard.size - tail.piece->len;
    if (previous && previous->endsWith(tail) && !(offInPrevious & (align - 1))) {
      tail.piece->off = offInPrevious;
      continue;
    }
    previous = &tail;
    tail.piece->off = alignTo(shard.size, align);
    shard.size = tail.piece->off + tail.piece->len;
    shard.pieces.push(*tail.piece);
  }
}

Shard *TailMerger::run() {
  collectTails();
  sortTails();
  findBounds();
  Shard *shards = alloc<Shard>(numShards);
  parallelFor(ctx, numShards, [&](size_t i) { placeTails(shards[i], bounds[i], bounds[i + 1]); });
  merged.size = placeShards(shards, 1ull << merged.p2align);
  parallelFor(ctx, numShards, [&](size_t shard) {
    for (u32 i = bounds[shard]; i < bounds[shard + 1]; ++i)
      tails[i].piece->off += shards[shard].off;
  });
  return shards;
}

// Merging of equal pieces

namespace {
class Merger {
public:
  Merger(Ctx &ctx) : ctx(ctx) {}
  void run();

private:
  // A live piece of an input section
  struct Ref {
    const u8 *data;
    u32 *out; // Merge::Piece::out
    // Once the piece has been looked up, this is its offset in the shard, or with -O2 the index in Shard::pieces.
    u32 len;
    u32 hash;
  };
  // Consecutive members of a merged section. Their pieces are sorted into shards by one thread, so that all pieces of a
  // shard are in input order.
  struct Chunk {
    Merged *merged;
    u32 firstMember;
    u32 lastMember;
    Vec<Ref> refs[numShards];
  };
  struct ShardTask {
    Merged *merged;
    u32 shard;
    u32 firstChunk;
    u32 lastChunk;
  };

  void addMember(Merge &member);
  void addMembers();
  bool mergeAsDebugStrings(Merged &merged);
  void createChunks(Merged &merged);
  void collectRefs(Chunk &chunk);
  void mergeShard(const ShardTask &task);
  void setOffsets(Chunk &chunk);
  bool mergesTails(const Merged &merged) const { return ctx.arg.optimize == 2 && merged.leader->flags & SStrings; }

  Ctx &ctx;
  std::unordered_map<u64, u32> mergedOf; // by Merge::key: index into mergedSecs
  std::vector<Chunk> chunks;
  std::vector<ShardTask> tasks;
};
} // namespace

void Merger::addMember(Merge &member) {
  const auto [it, isNew] = mergedOf.try_emplace(member.key, ctx.mergedSecs.size);
  if (isNew) {
    Merged *merged = new (alloc<Merged>()) Merged{};
    merged->leader = member.sec;
    ctx.mergedSecs.push(merged);
  }
  member.parent = it->second;
  Merged &merged = *ctx.mergedSecs[member.parent];
  merged.p2align = std::max(merged.p2align, member.p2align);
  merged.members.push(&member);
}

void Merger::addMembers() {
  if (ctx.script->hasDescriptions) {
    for (Merge *member : mergesInOrder(ctx))
      addMember(*member);
    return;
  }
  for (ObjFile *file : ctx.liveObjs)
    for (Merge &member : file->merges)
      if (file->stateOf(member.sec) & Live)
        addMember(member);
}

// Returns false after splitting the members if they have few strings. These get the order that lld gives them.
bool Merger::mergeAsDebugStrings(Merged &merged) {
  // Merge::key has all that this depends on.
  if (!isDebugString(ctx, *merged.members[0]))
    return false;
  constexpr u64 minSize = 1 << 20;
  u64 size = 0;
  bool isTerminated = true; // splitMerge() has split a member that is not.
  for (const Merge *member : merged.members) {
    size += member->sec->size;
    isTerminated &= !member->hash;
  }
  if (size >= minSize && isTerminated) {
    mergeDebugStrings(ctx, merged);
    return true;
  }
  Vec<u32> offsets;
  Vec<u32> hashes;
  for (Merge *member : merged.members)
    if (!member->hash)
      splitPieces(ctx, *member, offsets, hashes);
  return false;
}

// Divides the members of a merged section into chunks of similar numbers of pieces, for the threads.
void Merger::createChunks(Merged &merged) {
  constexpr u32 minPieces = 4096;
  const u32 firstChunk = chunks.size();
  u32 firstMember = 0;
  u32 numPieces = 0;
  for (u32 i = 0; i < merged.members.size; ++i) {
    numPieces += merged.members[i]->numPieces;
    if (numPieces < minPieces && i + 1 != merged.members.size)
      continue;
    chunks.push_back({&merged, firstMember, i + 1, {}});
    firstMember = i + 1;
    numPieces = 0;
  }
  for (u32 shard = 0; shard < numShards; ++shard)
    tasks.push_back({&merged, shard, firstChunk, u32(chunks.size())});
}

// Sorts the live pieces of a chunk into shards.
void Merger::collectRefs(Chunk &chunk) {
  const auto members = std::span(chunk.merged->members.data + chunk.firstMember, chunk.lastMember - chunk.firstMember);
  u32 numLive[numShards] = {};
  for (const Merge *member : members)
    for (const atomic<u32> &pieceHash : std::span(member->hash, member->numPieces)) {
      const u32 hash = pieceHash.load(relaxed);
      if (hash & 1)
        ++numLive[shardOf(hash)];
    }
  for (u32 shard = 0; shard < numShards; ++shard)
    chunk.refs[shard].reserve(numLive[shard]);

  for (const Merge *member : members) {
    const u8 *data = member->data;
    Merge::Piece *pieces = member->pieces;
    for (u32 i = 0; i < member->numPieces; ++i) {
      const u32 hash = member->hash[i].load(relaxed);
      if (hash & 1)
        chunk.refs[shardOf(hash)].push({data + pieces[i].off, &pieces[i].out, pieces[i + 1].off - pieces[i].off, hash});
    }
  }
}

namespace {
// The different pieces of a shard by hash, with linear probing
class PieceTable {
public:
  struct Slot {
    u32 hash;
    u32 piece; // index + 1, or 0
  };

  PieceTable(u32 numSlots) : slots(alloc<Slot>(numSlots)), mask(numSlots - 1) {}
  Slot &firstOf(u32 hash) const { return slots[hash >> 1 & mask]; }
  Slot &after(const Slot &slot) const { return slots[(&slot - slots + 1) & mask]; }
  bool isFull(u32 numPieces) const { return u64(numPieces) * 4 > u64(mask) * 3; }
  PieceTable enlarged() const;

private:
  Slot *slots;
  u32 mask;
};
} // namespace

PieceTable PieceTable::enlarged() const {
  PieceTable larger((mask + 1) * 4);
  for (const Slot &slot : std::span(slots, mask + 1)) {
    if (!slot.piece)
      continue;
    Slot *place = &larger.firstOf(slot.hash);
    while (place->piece)
      place = &larger.after(*place);
    *place = slot;
  }
  return larger;
}

// Puts the different pieces of a shard into it.
void Merger::mergeShard(const ShardTask &task) {
  Shard &shard = task.merged->shards[task.shard];
  const u64 align = u64(1) << task.merged->p2align;
  const bool keepsIndex = mergesTails(*task.merged);
  u32 numRefs = 0;
  for (u32 i = task.firstChunk; i < task.lastChunk; ++i)
    numRefs += chunks[i].refs[task.shard].size;
  if (!numRefs)
    return;

  // Most debug strings are equal to another one. A small table stays in the cache.
  constexpr u32 minSlots = 1 << 12;
  PieceTable table(std::bit_ceil(std::max(numRefs / 4, std::min(numRefs * 2, minSlots))));
  shard.pieces.reserve(numRefs);
  for (u32 i = task.firstChunk; i < task.lastChunk; ++i) {
    Vec<Ref> &refs = chunks[i].refs[task.shard];
    for (u32 k = 0; k < refs.size; ++k) {
      if (k + 8 < refs.size)
        prefetch(&table.firstOf(refs[k + 8].hash));
      Ref &ref = refs[k];
      if (unlikely(table.isFull(shard.pieces.size)))
        table = table.enlarged();
      for (PieceTable::Slot *place = &table.firstOf(ref.hash);; place = &table.after(*place)) {
        PieceTable::Slot &slot = *place;
        if (!slot.piece) {
          shard.size = alignTo(shard.size, align);
          shard.pieces.push({ref.data, ref.len, u32(shard.size)});
          slot = {ref.hash, shard.pieces.size};
          shard.size += ref.len;
          if (shard.size > UINT32_MAX)
            unsupported(ctx, "a merged section of 4 GiB or more");
        } else {
          const Shard::Piece &piece = shard.pieces[slot.piece - 1];
          if (slot.hash != ref.hash || piece.len != ref.len || memcmp(piece.data, ref.data, ref.len))
            continue;
        }
        ref.len = keepsIndex ? slot.piece - 1 : shard.pieces[slot.piece - 1].off;
        break;
      }
    }
  }
}

// Sets the offsets of the pieces of the input sections.
void Merger::setOffsets(Chunk &chunk) {
  const bool hasIndex = mergesTails(*chunk.merged);
  for (u32 i = 0; i < numShards; ++i) {
    const Shard &shard = chunk.merged->shards[i];
    for (const Ref &ref : chunk.refs[i])
      *ref.out = hasIndex ? shard.pieces[ref.len].off : ref.len + shard.off;
  }
}

void Merger::run() {
  addMembers();
  for (Merged *merged : ctx.mergedSecs)
    if (!mergeAsDebugStrings(*merged))
      createChunks(*merged);
  parallelFor(ctx, chunks.size(), [&](size_t i) { collectRefs(chunks[i]); });
  parallelFor(ctx, tasks.size(), [&](size_t i) { mergeShard(tasks[i]); });
  for (Merged *merged : ctx.mergedSecs) {
    merged->size = placeShards(merged->shards, u64(1) << merged->p2align);
    if (merged->size > UINT32_MAX)
      unsupported(ctx, "a merged section of 4 GiB or more");
  }

  // The offsets come from the old shards, but the new ones are written.
  std::vector<Shard *> newShards(ctx.mergedSecs.size);
  for (u32 i = 0; i < newShards.size(); ++i)
    if (mergesTails(*ctx.mergedSecs[i]))
      newShards[i] = TailMerger(ctx, *ctx.mergedSecs[i]).run();
  parallelFor(ctx, chunks.size(), [&](size_t i) { setOffsets(chunks[i]); });
  for (u32 i = 0; i < newShards.size(); ++i)
    if (newShards[i])
      std::copy_n(newShards[i], numShards, ctx.mergedSecs[i]->shards);
}

void yauld::mergeSections(Ctx &ctx) { Merger(ctx).run(); }

u64 yauld::mergedOffset(Ctx &ctx, const ObjFile &file, const Sec &sec, u64 off) {
  const Merge &merge = file.merges[sec.relOff];
  const u32 piece = pieceAt(merge, off);
  return offsetOf(ctx, *ctx.mergedSecs[merge.parent]->leader) + merge.pieces[piece].out +
         (off - merge.pieces[piece].off);
}
