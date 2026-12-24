//===- ScriptLexer.cpp - Tokens of linker and version scripts -------------===//

#include "ScriptLexer.h"
#include <algorithm>

using namespace yauld;

void ScriptLexer::setError(const string &msg) {
  if (ctx.e.count)
    return;
  string text = location() + ": " + msg;
  if (!cur.prevTok.empty()) {
    // Show the line, with a mark below the token.
    const size_t tokOff = cur.prevTok.data() - cur.all.data();
    const size_t begin = tokOff ? cur.all.rfind('\n', tokOff - 1) + 1 : 0;
    const size_t end = cur.all.find_first_of("\r\n", begin);
    text += "\n>>> " + str(cur.all.substr(begin, end - begin));
    text += "\n>>> " + string(tokOff - begin, ' ') + "^";
  }
  error(ctx, text);
}

// Skips whitespace and comments.
void ScriptLexer::skipSpace() {
  string_view &s = cur.rest;
  for (;;) {
    size_t size;
    if (s.starts_with("/*")) {
      const size_t end = s.find("*/", 2);
      if (end == string_view::npos)
        setError("unclosed comment in a linker script");
      size = std::min(end, s.size() - 2) + 2;
    } else if (s.starts_with("#")) {
      size = std::min(s.find('\n'), s.size() - 1) + 1;
    } else {
      size = std::min(s.find_first_not_of(" \t\n\v\f\r"), s.size());
      if (size == 0)
        return;
    }
    cur.line += std::count(s.data(), s.data() + size, '\n');
    s.remove_prefix(size);
  }
}

static bool isOneOf(char c, const char *chars) { return c && strchr(chars, c); }

// Returns the size of the token without quotes that cur.rest starts with.
size_t ScriptLexer::tokenSize() const {
  const string_view s = cur.rest;
  // Assignment operators
  if (state != Version) {
    if (s.starts_with("<<=") || s.starts_with(">>="))
      return 3;
    if (s.size() > 1 && s[1] == '=' && isOneOf(s[0], "+-*/!&^|"))
      return 2;
  }

  // Characters of a name, a number or a pattern
  const char *punctuation = "_.$";
  if (state == Script)
    punctuation = "_.$/\\~=+[]*?-!^:";
  else if (state == Version)
    punctuation = "_.$/\\~=+[]*?-!^";
  size_t size = 0;
  while (size < s.size()) {
    // In a version script a colon ends a token, unlike the :: of a C++ name.
    if (state == Version && s.substr(size).starts_with("::"))
      size += 2;
    else if (isalnum((unsigned char)s[size]) || isOneOf(s[size], punctuation))
      ++size;
    else
      break;
  }
  if (size)
    return size;

  // Operators
  if (state == Expression && s.size() > 1) {
    const bool isDoubled = s[0] == s[1] && isOneOf(s[0], "<>&|=");
    const bool isComparison = s[1] == '=' && isOneOf(s[0], "<>");
    if (isDoubled || isComparison)
      return 2;
  }
  return 1;
}

string_view ScriptLexer::peek() {
  string_view &s = cur.rest;
  if (!tok.empty()) {
    if (tokState == state)
      return tok;
    // Read it again in the new state.
    s = {tok.data(), s.size() + size_t(s.data() - tok.data())};
    tok = {};
  }
  tokState = state;
  skipSpace();
  eof = s.empty();
  if (eof)
    return tok;

  size_t size;
  if (s[0] == '"') {
    const size_t end = s.find('"', 1);
    if (end == string_view::npos) {
      error(ctx, str(cur.path) + ":" + std::to_string(cur.line) + ": unclosed quote");
      return {};
    }
    size = end + 1;
  } else {
    size = tokenSize();
  }
  tok = s.substr(0, size);
  s.remove_prefix(size);
  return tok;
}

string_view ScriptLexer::next() {
  cur.prevTok = peek();
  if (!cur.prevTok.empty())
    cur.prevLine = cur.line;
  tok = {};
  return cur.prevTok;
}

bool ScriptLexer::consume(string_view want) {
  if (peek() != want)
    return false;
  next();
  return true;
}

void ScriptLexer::expect(string_view want) {
  if (ctx.e.count)
    return;
  const string_view got = next();
  if (got == want)
    return;
  if (atEnd())
    setError("unexpected EOF");
  else
    setError(str(want) + " expected, but got " + str(got));
}

bool ScriptLexer::until(string_view end, string_view &tok) {
  tok = next();
  if (tok == end)
    return false;
  if (atEnd()) {
    // Without the last token, the message shows no line.
    cur.prevTok = {};
    setError("unexpected EOF");
  }
  return !ctx.e.count;
}
