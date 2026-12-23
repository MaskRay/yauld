// Adapted from LLVM's GlobPattern.
#include "Glob.h"

static constexpr char prefixMetacharacters[] = "?*[{\\";
static constexpr char suffixMetacharacters[] = "?*[]{}\\";

// Expands character ranges and returns a bitmap.
// For example, "a-cf-hz" is expanded to "abcfghz".
static bool expand(string_view s, std::bitset<256> &bv) {
  // Expand X-Y.
  for (;;) {
    if (s.size() < 3)
      break;
    u8 start = s[0];
    u8 end = s[2];
    // If it doesn't start with something like X-Y,
    // consume the first character and proceed.
    if (s[1] != '-') {
      bv[start] = true;
      s = s.substr(1);
      continue;
    }
    // It must be in the form of X-Y.
    // Validate it and then interpret the range.
    if (start > end)
      return false;
    for (int c = start; c <= end; ++c)
      bv[(u8)c] = true;
    s = s.substr(3);
  }
  for (char c : s)
    bv[(u8)c] = true;
  return true;
}

string GlobPattern::parse(string_view s) {
  pattern = s;

  // Store the prefix that does not contain any metacharacter.
  prefixSize = s.find_first_of(prefixMetacharacters);
  if (prefixSize == string_view::npos) {
    prefixSize = s.size();
    return "";
  }
  s = s.substr(prefixSize);

  // Just in case we stop on unmatched opening brackets.
  size_t suffixStart = s.find_last_of(suffixMetacharacters);
  if (s[suffixStart] == '\\')
    ++suffixStart;
  if (suffixStart < s.size())
    ++suffixStart;
  suffixSize = s.size() - suffixStart;
  s = s.substr(0, suffixStart);

  hasSubGlob = true;
  sub = s;
  for (size_t i = 0, e = s.size(); i != e; ++i) {
    if (s[i] == '[') {
      // ']' is allowed as the first character of a character class. '[]' is
      // invalid. So, just skip the first character.
      ++i;
      size_t j = s.find(']', i + 1);
      if (j == string_view::npos)
        return "invalid glob pattern, unmatched '['";
      string_view chars = s.substr(i, j - i);
      bool invert = s[i] == '^' || s[i] == '!';
      if (invert)
        chars.remove_prefix(1);
      std::bitset<256> bv;
      if (!expand(chars, bv))
        return "invalid glob pattern: " + str(s);
      if (invert)
        bv.flip();
      brackets.push_back(Bracket{j + 1, bv});
      i = j;
    } else if (s[i] == '\\') {
      if (++i == e)
        return "invalid glob pattern, stray '\\'";
    }
  }
  return "";
}

bool GlobPattern::match(string_view s) const {
  if (!hasSubGlob)
    return s == pattern;
  if (s.size() < prefixSize + suffixSize || !s.starts_with(pattern.substr(0, prefixSize)) ||
      !s.ends_with(pattern.substr(pattern.size() - suffixSize)))
    return false;
  return matchSub(s.substr(prefixSize, s.size() - prefixSize - suffixSize));
}

// Splits the pattern at '*' and matches each segment at its first occurrence
// past the previous match.
bool GlobPattern::matchSub(string_view text) const {
  const char *p = sub.data(), *segmentBegin = nullptr, *s = text.data(), *savedS = s;
  const char *const pEnd = p + sub.size(), *const end = s + text.size();
  size_t b = 0, savedB = 0;
  while (s != end) {
    if (p == pEnd)
      ;
    else if (*p == '*') {
      // The non-* substring on the left of '*' matches the tail of S. Save the
      // positions to be used by backtracking if we see a mismatch later.
      segmentBegin = ++p;
      savedS = s;
      savedB = b;
      continue;
    } else if (*p == '[') {
      if (brackets[b].bytes[u8(*s)]) {
        p = sub.data() + brackets[b++].nextOffset;
        ++s;
        continue;
      }
    } else if (*p == '\\') {
      if (*++p == *s) {
        ++p;
        ++s;
        continue;
      }
    } else if (*p == *s || *p == '?') {
      ++p;
      ++s;
      continue;
    }
    if (!segmentBegin)
      return false;
    // We have seen a '*'. Backtrack to the saved positions. Shift the S
    // position to probe the next starting position in the segment.
    p = segmentBegin;
    s = ++savedS;
    b = savedB;
  }
  // All bytes in Str have been matched. Return true if the rest part of Pat is
  // empty or contains only '*'.
  return sub.find_first_not_of('*', p - sub.data()) == string_view::npos;
}
