#include "ScriptLexer.h"
#include <algorithm>

using namespace yauld;

void ScriptLexer::setError(const string &msg) {
  if (ctx.e.count)
    return;
  string s = location() + ": " + msg;
  if (!cur.prevTok.empty()) {
    size_t at = cur.prevTok.data() - cur.all.data(), begin = at ? cur.all.rfind('\n', at - 1) + 1 : 0;
    s += "\n>>> " + str(cur.all.substr(begin, cur.all.find_first_of("\r\n", begin) - begin)) + "\n>>> " +
         string(at - begin, ' ') + "^";
  }
  error(ctx, s);
}

void ScriptLexer::skipSpace() {
  string_view &s = cur.rest;
  for (size_t n;; s.remove_prefix(n)) {
    if (s.starts_with("/*")) {
      n = s.find("*/", 2);
      if (n == string_view::npos)
        setError("unclosed comment in a linker script");
      n = std::min(n, s.size() - 2) + 2;
    } else if (s.starts_with("#"))
      n = std::min(s.find('\n'), s.size() - 1) + 1;
    else if (n = std::min(s.find_first_not_of(" \t\n\v\f\r"), s.size()); !n)
      return;
    cur.line += std::count(s.data(), s.data() + n, '\n');
  }
}

static bool isOneOf(char c, const char *chars) { return c && strchr(chars, c); }

string_view ScriptLexer::peek() {
  string_view &s = cur.rest;
  if (!tok.empty() && tokState == state)
    return tok;
  if (!tok.empty())
    s = {tok.data(), s.size() + size_t(s.data() - tok.data())};
  tok = {};
  tokState = state;
  skipSpace();
  eof = s.empty();
  if (eof)
    return tok;
  size_t n = 0;
  if (s[0] == '"') {
    n = s.find('"', 1) + 1;
    if (!n) {
      error(ctx, str(cur.path) + ":" + std::to_string(cur.line) + ": unclosed quote");
      return {};
    }
  } else if (state != Version && (s.starts_with("<<=") || s.starts_with(">>=")))
    n = 3;
  else if (state != Version && s.size() > 1 && s[1] == '=' && isOneOf(s[0], "+-*/!&^|"))
    n = 2;
  else {
    // In a version script a colon ends a token, unlike the :: of a C++ name.
    for (; n < s.size(); ++n)
      if (state == Version && s.substr(n).starts_with("::"))
        ++n;
      else if (!isalnum((unsigned char)s[n]) && !isOneOf(s[n], state == Expression ? "_.$"
                                                               : state == Script   ? "_.$/\\~=+[]*?-!^:"
                                                                                   : "_.$/\\~=+[]*?-!^"))
        break;
    if (state == Expression && !n && s.size() > 1 &&
        ((s[0] == s[1] && isOneOf(s[0], "<>&|=")) || (s[1] == '=' && isOneOf(s[0], "<>"))))
      n = 2;
    n = std::max<size_t>(n, 1);
  }
  tok = s.substr(0, n);
  s.remove_prefix(n);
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
  if (string_view got = next(); got != want)
    setError(atEnd() ? "unexpected EOF" : str(want) + " expected, but got " + str(got));
}

bool ScriptLexer::until(string_view end, string_view &tok) {
  tok = next();
  if (tok == end)
    return false;
  if (atEnd()) {
    cur.prevTok = {};
    setError("unexpected EOF");
  }
  return !ctx.e.count;
}
