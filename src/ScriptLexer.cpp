#include "ScriptLexer.h"
#include <algorithm>

using namespace yauld;

size_t ScriptLexer::lineOf(const char *p) const { return 1 + std::count(all.data(), p, '\n'); }

void ScriptLexer::setError(const string &msg, bool showLine) {
  if (ctx.e.count)
    return;
  string s = str(path) + ":" + std::to_string(lineOf(last.empty() ? all.data() : last.data())) + ": " + msg;
  if (showLine && !last.empty()) {
    size_t at = last.data() - all.data(), begin = at ? all.rfind('\n', at - 1) + 1 : 0;
    s += "\n>>> " + str(all.substr(begin, all.find_first_of("\r\n", begin) - begin)) + "\n>>> " +
         string(at - begin, ' ') + "^";
  }
  error(ctx, s);
}

void ScriptLexer::skipSpace() {
  for (;;) {
    size_t n = std::min(rest.find_first_not_of(" \t\n\v\f\r"), rest.size());
    rest.remove_prefix(n);
    if (rest.starts_with("/*")) {
      size_t e = rest.find("*/", 2);
      if (e == string_view::npos)
        setError("unclosed comment in a linker script");
      rest.remove_prefix(e == string_view::npos ? rest.size() : e + 2);
    } else if (rest.starts_with("#"))
      rest.remove_prefix(std::min(rest.find('\n'), rest.size() - 1) + 1);
    else
      return;
  }
}

string_view ScriptLexer::peek() {
  if (!tok.empty())
    return tok;
  skipSpace();
  eof = rest.empty();
  if (eof)
    return tok;
  size_t n = 0;
  if (rest[0] == '"') {
    n = rest.find('"', 1) + 1;
    if (!n) {
      error(ctx, str(path) + ":" + std::to_string(lineOf(rest.data())) + ": unclosed quote");
      return {};
    }
  } else {
    // A colon ends a token, unlike the :: of a C++ name.
    for (; n < rest.size(); ++n)
      if (rest.substr(n).starts_with("::"))
        ++n;
      else if (!isalnum((unsigned char)rest[n]) && !strchr("_.$/\\~=+[]*?-!^", rest[n]))
        break;
    n = std::max<size_t>(n, 1);
  }
  tok = rest.substr(0, n);
  rest.remove_prefix(n);
  return tok;
}

string_view ScriptLexer::next() {
  string_view r = peek();
  if (!r.empty())
    last = r;
  tok = {};
  return r;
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
  if (atEnd())
    setError("unexpected EOF", false);
  return !ctx.e.count;
}
