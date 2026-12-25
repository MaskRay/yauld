//===- Base.cpp - Strings and hash tables ---------------------------------===//

#include "Base.h"
#include <algorithm>
#include <cerrno>

using namespace yauld;

std::vector<string_view> yauld::splitLines(string_view s) {
  std::vector<string_view> lines;
  size_t begin = 0;
  while (begin <= s.size()) {
    const size_t end = std::min(s.find('\n', begin), s.size());
    lines.push_back(s.substr(begin, end - begin));
    begin = end + 1;
  }
  return lines;
}

bool yauld::isCIdentifier(string_view s) {
  auto isIdentifierChar = [](unsigned char c) { return isalnum(c) || c == '_'; };
  return !s.empty() && !isdigit((unsigned char)s[0]) && std::all_of(s.begin(), s.end(), isIdentifierChar);
}

string yauld::hex(u64 value) {
  char buf[20];
  snprintf(buf, sizeof buf, "0x%lx", value);
  return buf;
}

bool yauld::toInteger(const string &s, u64 &value, int base) {
  char *end;
  errno = 0;
  value = strtoull(s.c_str(), &end, base);
  // strtoull() would skip spaces and take a sign.
  const bool startsWithDigit = !s.empty() && isdigit((unsigned char)s[0]);
  return startsWithDigit && !*end && !errno;
}

// Inserts the keys into a hash table with linear probing, as llvm::DenseMap does.
std::vector<u32> yauld::denseMapOrder(const std::vector<u32> &hashes) {
  constexpr size_t minBuckets = 64;
  constexpr u32 empty = -1;
  std::vector<u32> buckets; // indices into hashes
  auto insert = [&](u32 key) {
    const u32 mask = buckets.size() - 1;
    u32 bucket = hashes[key] & mask;
    while (buckets[bucket] != empty)
      bucket = (bucket + 1) & mask;
    buckets[bucket] = key;
  };

  for (u32 key = 0; key < hashes.size(); ++key) {
    // The table grows once it is three quarters full. The keys move in the order of the old buckets.
    const size_t numKeys = key + 1;
    if (numKeys * 4 >= buckets.size() * 3) {
      std::vector<u32> old(std::max(minBuckets, buckets.size() * 2), empty);
      old.swap(buckets);
      for (u32 oldKey : old)
        if (oldKey != empty)
          insert(oldKey);
    }
    insert(key);
  }
  std::erase(buckets, empty);
  return buckets;
}
