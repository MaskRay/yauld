//===- Glob.cpp - Glob patterns -------------------------------------------===//

// Adapted from LLVM's GlobPattern.

#include "Glob.h"

using namespace yauld;

static constexpr char prefixMetacharacters[] = "?*[{\\";
static constexpr char suffixMetacharacters[] = "?*[]{}\\";

// Sets the bits of a character class: abcfgh for "a-cf-h". Returns false if a range is not valid.
static bool expand(string_view chars, std::bitset<256> &bytes) {
  while (chars.size() >= 3) {
    const u8 start = chars[0];
    const u8 end = chars[2];
    if (chars[1] != '-') {
      bytes[start] = true;
      chars.remove_prefix(1);
      continue;
    }
    if (start > end)
      return false;
    for (int c = start; c <= end; ++c)
      bytes[u8(c)] = true;
    chars.remove_prefix(3);
  }
  for (char c : chars)
    bytes[u8(c)] = true;
  return true;
}

string GlobPattern::parse(string_view text) {
  pattern = text;

  // Store the prefix that does not contain any metacharacter.
  prefixSize = text.find_first_of(prefixMetacharacters);
  if (prefixSize == string_view::npos) {
    prefixSize = text.size();
    return "";
  }
  text.remove_prefix(prefixSize);

  // Just in case we stop on unmatched opening brackets.
  size_t suffixStart = text.find_last_of(suffixMetacharacters);
  if (text[suffixStart] == '\\')
    ++suffixStart;
  if (suffixStart < text.size())
    ++suffixStart;
  suffixSize = text.size() - suffixStart;
  middle = text.substr(0, suffixStart);

  for (size_t i = 0; i < middle.size(); ++i) {
    if (middle[i] == '\\') {
      ++i;
      if (i == middle.size())
        return "invalid glob pattern, stray '\\'";
      continue;
    }
    if (middle[i] != '[')
      continue;
    // ']' is allowed as the first character of a character class. '[]' is invalid. So, just skip the first character.
    ++i;
    const size_t end = middle.find(']', i + 1);
    if (end == string_view::npos)
      return "invalid glob pattern, unmatched '['";
    string_view chars = middle.substr(i, end - i);
    const bool isInverted = chars[0] == '^' || chars[0] == '!';
    if (isInverted)
      chars.remove_prefix(1);
    std::bitset<256> bytes;
    if (!expand(chars, bytes))
      return "invalid glob pattern: " + str(middle);
    if (isInverted)
      bytes.flip();
    brackets.push_back({end + 1, bytes});
    i = end;
  }
  return "";
}

bool GlobPattern::match(string_view s) const {
  if (middle.empty())
    return s == pattern;
  if (s.size() < prefixSize + suffixSize)
    return false;
  const string_view prefix = pattern.substr(0, prefixSize);
  const string_view suffix = pattern.substr(pattern.size() - suffixSize);
  if (!s.starts_with(prefix) || !s.ends_with(suffix))
    return false;
  return middle == "*" || matchMiddle(s.substr(prefixSize, s.size() - prefixSize - suffixSize));
}

string_view GlobPattern::requiredText() const {
  return middle.starts_with('*') ? middle.substr(1, middle.find_first_of("*?[\\", 1) - 1) : "";
}

// Splits the pattern at '*' and matches each segment at its first occurrence past the previous match.
bool GlobPattern::matchMiddle(string_view text) const {
  const char *pat = middle.data();
  const char *const patEnd = pat + middle.size();
  const char *s = text.data();
  const char *const textEnd = s + text.size();
  size_t bracket = 0;

  // Where the segment after the last '*' starts, and the state in which it has been tried last
  const char *segmentBegin = nullptr;
  const char *savedS = s;
  size_t savedBracket = 0;
  while (s != textEnd) {
    if (pat == patEnd) {
      // Text is left: a mismatch
    } else if (*pat == '*') {
      // What is left of '*' matches. A mismatch later goes back to these positions.
      segmentBegin = ++pat;
      savedS = s;
      savedBracket = bracket;
      continue;
    } else if (*pat == '[') {
      if (brackets[bracket].bytes[u8(*s)]) {
        pat = middle.data() + brackets[bracket].nextOffset;
        ++bracket;
        ++s;
        continue;
      }
    } else if (*pat == '\\') {
      ++pat;
      if (*pat == *s) {
        ++pat;
        ++s;
        continue;
      }
    } else if (*pat == *s || *pat == '?') {
      ++pat;
      ++s;
      continue;
    }
    if (!segmentBegin)
      return false;
    // Try the segment after the last '*' at the next place that has its first character.
    ++savedS;
    if (segmentBegin != patEnd && !strchr("?[\\", *segmentBegin)) {
      savedS = (const char *)memchr(savedS, *segmentBegin, textEnd - savedS);
      if (!savedS)
        return false;
    }
    pat = segmentBegin;
    s = savedS;
    bracket = savedBracket;
  }
  // The rest of the pattern must match an empty string.
  return middle.find_first_not_of('*', pat - middle.data()) == string_view::npos;
}
