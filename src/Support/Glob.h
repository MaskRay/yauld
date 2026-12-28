//===- Glob.h ---------------------------------------------------*- C++ -*-===//

#pragma once

#include "Base.h"
#include <bitset>

namespace yauld {
// A pattern with ?, *, [chars], [^chars] and \ escapes.
class GlobPattern {
public:
  // Returns an error message, or an empty string. The text must outlive the pattern.
  string parse(string_view text);
  bool match(string_view s) const;
  // Returns a text that each string that matches contains, or an empty one: what follows a '*' after the prefix.
  string_view requiredText() const;

private:
  // A character class
  struct Bracket {
    size_t nextOffset; // in `middle`, after the ]
    std::bitset<256> bytes;
  };

  bool matchMiddle(string_view text) const;

  string_view pattern;
  // The pattern without the prefix and the suffix that have no metacharacters
  string_view middle;
  size_t prefixSize = 0;
  size_t suffixSize = 0;
  std::vector<Bracket> brackets; // in the order in which they are in `middle`
};
} // namespace yauld
