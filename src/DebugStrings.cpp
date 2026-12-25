//===- DebugStrings.cpp - Merging of debug strings ------------------------===//

// Debug strings are many, and most are equal to another one. One pass over the sections finds the strings and looks
// them up in a table that all threads share. The output has them in the order of the table, that is, of their hashes.
// lld has them in another order.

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
  DebugStringTable(u64 numSlots)
      : slots(alloc<atomic<u64>>(numSlots + numExtraSlots)), sizes(alloc<u32>(numSlots + numExtraSlots)),
        numSlots(numSlots), shift(64 - std::countr_zero(numSlots)) {}
  u32 homeOf(u64 hash) const { return hash >> shift; }
  // Returns the address of a string and 16 bits of its hash above it, or 0.
  u64 valueAt(u32 slot) const { return slots[slot].load(relaxed); }
  static const char *stringOf(u64 value) { return (const char *)(value & addressMask); }
  void prefetchSlot(u64 hash) const { prefetch(&slots[homeOf(hash)]); }
  void prefetchString(u64 hash) const { prefetch(stringOf(valueAt(homeOf(hash)))); }
  // Returns the slot of the string.
  u32 insert(u64 hash, const u8 *string, u32 size);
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
  static constexpr u64 addressMask = (1ull << 48) - 1;
  // For strings that find no slot before the end
  static constexpr u32 numExtraSlots = 4096;

  atomic<u64> *slots; // see valueAt()
  u32 *sizes;         // with the byte of 0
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

// Whether a string is equal to one with a known size. memcmp(), which is faster, may read past the end of a shorter
// string, so the bytes must be in the page where that starts.
static bool isEqual(const char *a, const u8 *b, u32 size) {
  constexpr u32 pageSize = 4096;
  if (likely((uintptr_t)a % pageSize + size <= pageSize))
    return !memcmp(a, b, size);
  return !strcmp(a, (const char *)b);
}

u32 DebugStringTable::insert(u64 hash, const u8 *string, u32 size) {
  const u64 tag = hash << 48;
  for (u32 slot = homeOf(hash); slot < numSlots + numExtraSlots; ++slot) {
    u64 value = valueAt(slot);
    if (!value && slots[slot].compare_exchange_strong(value, tag | (u64)string, relaxed)) {
      sizes[slot] = size;
      // Even if every thread has that many, there are unused slots.
      constexpr u32 maxUncounted = minSlots / 4 / maxThreads;
      if (++*numUncounted == maxUncounted)
        count();
      return slot;
    }
    if (!((value ^ tag) >> 48) && isEqual(stringOf(value), string, size))
      return slot;
  }
  numStrings.store(numSlots, relaxed);
  return 0;
}

u32 DebugStringTable::partBegin(u32 part, u32 numParts) const {
  if (part == numParts)
    return numSlots + numExtraSlots;
  u32 slot = numSlots * part / numParts;
  if (slot && valueAt(slot - 1))
    while (valueAt(slot))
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
  // A string waits for its slot, and then for the string there, to arrive in the cache.
  struct Waiting {
    u64 hash;
    u32 offset;
    u32 size;
  };
  constexpr u32 distance = 8;
  Waiting waiting[2 * distance];

  const u8 *data = member.data;
  const u32 size = member.sec->size;
  Vec<Merge::Piece> &pieces = *buffers;
  pieces.size = 0;
  u32 numInserted = 0;
  auto insertWaiting = [&]() __attribute__((always_inline)) {
    const Waiting &string = waiting[numInserted % (2 * distance)];
    pieces[numInserted++].out = table.insert(string.hash, data + string.offset, string.size);
  };

  constexpr u32 blockSize = Merge::bucketSize;
  member.buckets = alloc<u32>(divCeil(size, blockSize));
  u32 start = 0;
  for (u32 block = 0; block < size && !table.isFull(); block += blockSize) {
    member.buckets[block / blockSize] = pieces.size;
    for (u64 nulls = nullsIn(data + block, size - block); nulls; nulls &= nulls - 1) {
      const u32 end = block + std::countr_zero(nulls) + 1;
      const u64 hash = XXH3_64bits(data + start, end - start - 1);
      const u32 piece = pieces.size;
      if (piece >= distance)
        table.prefetchString(waiting[(piece - distance) % (2 * distance)].hash);
      if (piece >= 2 * distance)
        insertWaiting();
      table.prefetchSlot(hash);
      waiting[piece % (2 * distance)] = {hash, start, end - start};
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
  struct String {
    u64 value;
    u32 slot;
    u32 size;
  };
  Vec<String> run;
  for (u32 slot = begin; slot < end; ++slot) {
    run.size = 0;
    for (; slot < end && table.valueAt(slot); ++slot)
      run.push({table.valueAt(slot), slot, outOfSlot[slot]});
    // Which string of a run is in which slot depends on the threads.
    if (run.size > 1)
      std::sort(run.begin(), run.end(), [](const String &a, const String &b) {
        const u64 tagA = a.value >> 48;
        const u64 tagB = b.value >> 48;
        if (tagA != tagB)
          return tagA < tagB;
        return strcmp(DebugStringTable::stringOf(a.value), DebugStringTable::stringOf(b.value)) < 0;
      });
    for (const String &string : run) {
      outOfSlot[string.slot] = shard.size;
      shard.pieces.push({(const u8 *)DebugStringTable::stringOf(string.value), string.size, u32(shard.size)});
      shard.size += string.size;
    }
  }
}

void DebugStringMerger::run() {
  u64 numBytes = 0;
  for (const Merge *member : merged.members)
    numBytes += member->sec->size;
  constexpr u32 bytesPerSlot = 128;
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
