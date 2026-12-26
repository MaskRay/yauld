//===- Names.h - Lookup of symbol names in batches --------------*- C++ -*-===//

#pragma once
#include "Link.h"
#include <emmintrin.h>

namespace yauld {
// Interns names of a file. A lookup is several cache misses, so that this does a few of them at the same time.
class NameBatch {
public:
  NameBatch(Ctx &ctx) : ctx(ctx) {}
  // Sets *out to the id of the symbol, not later than flush() does.
  void add(const char *name, u32 len, u32 *out) {
    items[numItems++] = {name, len, 0, out};
    if (numItems == maxItems)
      flush();
  }
  void flush();

private:
  struct Item {
    const char *name;
    u32 len;
    u64 hash;
    u32 *out;
  };
  static constexpr u32 maxItems = 32;

  Ctx &ctx;
  Item items[maxItems];
  u32 numItems = 0;
};

// Returns the length of a name, and sets hasAt to whether it contains '@'. This reads whole aligned blocks, which may
// start before the name.
[[gnu::no_sanitize("address")]] inline u32 scanName(const char *name, bool &hasAt) {
  const __m128i zeros = _mm_setzero_si128();
  const __m128i ats = _mm_set1_epi8('@');
  const u32 misalignment = u64(name) & 15;
  const char *block = name - misalignment;
  u32 valid = 0xffffu << misalignment;
  u32 atsSeen = 0;
  for (;; block += 16, valid = 0xffff) {
    const __m128i bytes = _mm_load_si128((const __m128i *)block);
    const u32 endMask = _mm_movemask_epi8(_mm_cmpeq_epi8(bytes, zeros)) & valid;
    const u32 atMask = _mm_movemask_epi8(_mm_cmpeq_epi8(bytes, ats)) & valid;
    if (endMask) {
      // Only those before the end count.
      atsSeen |= atMask & (endMask ^ (endMask - 1));
      hasAt = atsSeen;
      return block + __builtin_ctz(endMask) - name;
    }
    atsSeen |= atMask;
  }
}

// Threads take this many symbol ids at a time.
constexpr u32 symIdBatch = 256;
void addKnownClasses(Ctx &ctx);
u32 numClasses(Ctx &ctx);
string_view className(Ctx &ctx, u32 cls);
u32 internClass(Ctx &ctx, string_view name);
// Returns another class with the name.
u32 newClass(Ctx &ctx, string_view name);
// Returns the id of a name.
u32 intern(Ctx &ctx, string_view name);
// Returns 0 if there is none.
u32 findSymbol(Ctx &ctx, string_view name);
// The same, but ignores --wrap: the symbol itself has the name.
u32 findUnwrapped(Ctx &ctx, string_view name);

string demangle(string_view name);
// Returns the name as it is with --no-demangle.
string demangle(Ctx &ctx, string_view name);
} // namespace yauld
