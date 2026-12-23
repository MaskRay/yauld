// Adapted from LLVM's GlobPattern.
#include "Glob.h"

using namespace yauld;

static constexpr char prefixMetacharacters[] = "?*[{\\";
static constexpr char suffixMetacharacters[] = "?*[]{}\\";

// Sets the bits of a character class: abcfghz for "a-cf-hz".
static bool expand(string_view s, std::bitset<256> &bv) {
  while (s.size() >= 3) {
    u8 start = s[0];
    u8 end = s[2];
    if (s[1] != '-') {
      bv[start] = true;
      s = s.substr(1);
      continue;
    }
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
  if (sub.empty())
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
      // What is left of '*' matches. A mismatch later goes back to these positions.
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
    // Try the segment after the last '*' one character later.
    p = segmentBegin;
    s = ++savedS;
    b = savedB;
  }
  // The rest of the pattern must match an empty string.
  return sub.find_first_not_of('*', p - sub.data()) == string_view::npos;
}
