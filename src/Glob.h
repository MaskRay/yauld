#pragma once
#include "Base.h"
#include <bitset>

namespace yauld {
// A pattern with ?, *, [chars], [^chars] and \ escapes.
class GlobPattern {
public:
  string parse(string_view s); // returns an error message, or an empty string; s must outlive the pattern
  bool match(string_view s) const;

private:
  struct Bracket {
    size_t nextOffset;
    std::bitset<256> bytes;
  };
  string_view pattern, sub; // sub: between the literal prefix and suffix
  size_t prefixSize = 0, suffixSize = 0;
  std::vector<Bracket> brackets;
  bool matchSub(string_view s) const;
};
} // namespace yauld
