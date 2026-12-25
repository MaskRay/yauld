//===- Base.cpp - Strings -------------------------------------------------===//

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
