//===- DebugStrings.cpp - Merging of debug strings ------------------------===//

// Debug strings are many, and most are equal to another one. One pass over the sections finds the strings and looks
// them up in a table that all threads share. The output has them in the order of the table, that is, of their hashes.
// lld has them in another order. Strings with the same hash count as equal, and are not compared: for a billion
// different strings, the probability that two have the same 80 bits is below one in a million.

#define XXH_INLINE_ALL
#include "MergeSections.h"
#include <algorithm>
#include <emmintrin.h>
#include <optional>
#include <span>
#include <utility>
#include <xxhash.h>

using namespace yauld;

namespace {
// The different strings by hash, with linear probing. The order in which threads insert them does not affect which
// slots are in use.
class DebugStringTable {
public:
  struct Slot {
    atomic<u64> hash; // the lower half; 0: the slot is not in use
    const u8 *string; // set by the thread that has set the hash
  };

  DebugStringTable(u64 numSlots)
      : slots(alloc<Slot>(numSlots + numExtraSlots)), sizes(alloc<u32>(numSlots + numExtraSlots)), numSlots(numSlots),
        shift(64 - std::countr_zero(numSlots)) {}
  u64 hashAt(u32 slot) const { return slots[slot].hash.load(relaxed); }
  const u8 *stringAt(u32 slot) const { return slots[slot].string; }
  void prefetchSlot(XXH128_hash_t hash) const { prefetch(&slots[homeOf(hash)]); }
  // Returns the slot of the string.
  u32 insert(XXH128_hash_t hash, const u8 *string, u32 size);
  // Returns the sizes of the strings by slot. The caller may replace them once all strings are inserted.
  u32 *sizesOfSlots() const { return sizes; }
  // Whether the strings need a larger table. Once all are inserted, this does not depend on the order either.
  bool isFull() const { return numStrings.load(relaxed) > numSlots / 4 * 3; }
  // Adds the strings that this thread has inserted to numStrings.
  void count() { numStrings.fetch_add(std::exchange(*numUncounted, 0), relaxed); }
  void countAll() {
    numUncounted.each([&](u32 &n) { numStrings.fetch_add(std::exchange(n, 0), relaxed); });
  }
  // Returns the first slot of a part of the table such that no run of used slots is in two parts.
  u32 partBegin(u32 part, u32 numParts) const;

  static constexpr u32 minSlots = 1 << 16;

private:
  u32 homeOf(XXH128_hash_t hash) const { return hash.high64 >> shift; }

  // For strings that find no slot before the end
  static constexpr u32 numExtraSlots = 4096;

  Slot *slots;
  u32 *sizes; // with the byte of 0
  u64 numSlots;
  u32 shift;
  atomic<u64> numStrings{0};
  PerThread<u32> numUncounted;
};

class DebugStringMerger {
public:
  DebugStringMerger(Ctx &ctx, Merged &merged) : ctx(ctx), merged(merged) {}
  void run();

private:
  void insertSection(DebugStringTable &table, Merge &member);
  void placeStrings(const DebugStringTable &table, u32 begin, u32 end, Shard &shard);

  Ctx &ctx;
  Merged &merged;
  PerThread<Vec<Merge::Piece>> buffers; // of insertSection()
  u32 *outOfSlot = nullptr;
};
} // namespace

u32 DebugStringTable::insert(XXH128_hash_t hash, const u8 *string, u32 size) {
  const u64 wanted = std::max<u64>(hash.low64, 1);
  for (u32 slot = homeOf(hash); slot < numSlots + numExtraSlots; ++slot) {
    u64 found = hashAt(slot);
    if (!found && slots[slot].hash.compare_exchange_strong(found, wanted, relaxed)) {
      slots[slot].string = string;
      sizes[slot] = size;
      // Even if every thread has that many, there are unused slots.
      constexpr u32 maxUncounted = minSlots / 4 / maxThreads;
      if (++*numUncounted == maxUncounted)
        count();
      return slot;
    }
    if (found == wanted)
      return slot;
  }
  numStrings.store(numSlots, relaxed);
  return 0;
}

u32 DebugStringTable::partBegin(u32 part, u32 numParts) const {
  if (part == numParts)
    return numSlots + numExtraSlots;
  u32 slot = numSlots * part / numParts;
  if (slot && hashAt(slot - 1))
    while (hashAt(slot))
      ++slot;
  return slot;
}

// Returns a bit for each byte that is 0.
static u64 nullsIn(const u8 *data, u32 size) {
  u64 nulls = 0;
  if (likely(size >= 64)) {
    const __m128i zero = _mm_setzero_si128();
    for (u32 i = 0; i < 64; i += 16)
      nulls |= u64(_mm_movemask_epi8(_mm_cmpeq_epi8(_mm_loadu_si128((const __m128i *)(data + i)), zero))) << i;
    return nulls;
  }
  for (u32 i = 0; i < size; ++i)
    nulls |= u64(!data[i]) << i;
  return nulls;
}

// Splits a section into strings and inserts them. Merge::Piece::out has their slots until run() replaces them.
void DebugStringMerger::insertSection(DebugStringTable &table, Merge &member) {
  // A string waits for its slot to arrive in the cache.
  struct Waiting {
    XXH128_hash_t hash;
    u32 offset;
    u32 size;
  };
  constexpr u32 distance = 8;
  Waiting waiting[distance];

  const u8 *data = member.data;
  const u32 size = member.sec->size;
  Vec<Merge::Piece> &pieces = *buffers;
  pieces.size = 0;
  u32 numInserted = 0;
  auto insertWaiting = [&]() __attribute__((always_inline)) {
    const Waiting &string = waiting[numInserted % distance];
    pieces[numInserted++].out = table.insert(string.hash, data + string.offset, string.size);
  };

  constexpr u32 blockSize = Merge::bucketSize;
  member.buckets = alloc<u32>(divCeil(size, blockSize));
  u32 start = 0;
  for (u32 block = 0; block < size && !table.isFull(); block += blockSize) {
    member.buckets[block / blockSize] = pieces.size;
    for (u64 nulls = nullsIn(data + block, size - block); nulls; nulls &= nulls - 1) {
      const u32 end = block + std::countr_zero(nulls) + 1;
      const XXH128_hash_t hash = XXH3_128bits(data + start, end - start - 1);
      const u32 piece = pieces.size;
      if (piece >= distance)
        insertWaiting();
      table.prefetchSlot(hash);
      waiting[piece % distance] = {hash, start, end - start};
      pieces.push({start, 0});
      start = end;
    }
  }
  while (numInserted < pieces.size)
    insertWaiting();

  member.numPieces = pieces.size;
  member.pieces = alloc<Merge::Piece>(pieces.size + 1);
  memcpy(member.pieces, pieces.data, pieces.size * sizeof(Merge::Piece));
  member.pieces[pieces.size].off = size;
}

// Gives the strings in the slots [begin, end) offsets in the shard.
void DebugStringMerger::placeStrings(const DebugStringTable &table, u32 begin, u32 end, Shard &shard) {
  Vec<u32> run;
  for (u32 slot = begin; slot < end; ++slot) {
    run.size = 0;
    for (; slot < end && table.hashAt(slot); ++slot)
      run.push(slot);
    // Which string of a run is in which slot depends on the threads.
    if (run.size > 1)
      std::sort(run.begin(), run.end(), [&](u32 a, u32 b) { return table.hashAt(a) < table.hashAt(b); });
    for (u32 used : run) {
      const u32 size = std::exchange(outOfSlot[used], shard.size);
      shard.pieces.push({table.stringAt(used), size, u32(shard.size)});
      shard.size += size;
    }
  }
}

void DebugStringMerger::run() {
  u64 numBytes = 0;
  for (const Merge *member : merged.members)
    numBytes += member->sec->size;
  constexpr u32 bytesPerSlot = 256;
  u64 numSlots = std::bit_ceil(std::max<u64>(numBytes / bytesPerSlot, DebugStringTable::minSlots));
  std::optional<DebugStringTable> table;
  for (;; numSlots *= 4) {
    table.emplace(numSlots);
    parallelFor(ctx, merged.members.size, [&](size_t i) { insertSection(*table, *merged.members[i]); });
    table->countAll();
    if (!table->isFull())
      break;
  }

  const u32 numShards = std::size(merged.shards);
  outOfSlot = table->sizesOfSlots();
  parallelFor(ctx, numShards, [&](size_t i) {
    placeStrings(*table, table->partBegin(i, numShards), table->partBegin(i + 1, numShards), merged.shards[i]);
  });
  merged.size = placeShards(merged.shards, /*align=*/1);
  if (merged.size > UINT32_MAX)
    unsupported(ctx, "a merged section of 4 GiB or more");
  parallelFor(ctx, numShards, [&](size_t i) {
    const u32 end = table->partBegin(i + 1, numShards);
    for (u32 slot = table->partBegin(i, numShards); slot < end; ++slot)
      outOfSlot[slot] += merged.shards[i].off;
  });
  parallelFor(ctx, merged.members.size, [&](size_t i) {
    const Merge &member = *merged.members[i];
    for (Merge::Piece &piece : std::span(member.pieces, member.numPieces))
      piece.out = outOfSlot[piece.out];
  });
}

void yauld::mergeDebugStrings(Ctx &ctx, Merged &merged) { DebugStringMerger(ctx, merged).run(); }
