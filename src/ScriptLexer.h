#pragma once
#include "Link.h"

namespace yauld {
// Splits a version script or a dynamic list into tokens. After an error, all of them are empty.
class ScriptLexer {
public:
  ScriptLexer(Ctx &ctx, string_view path, string_view data) : ctx(ctx), path(path), all(data), rest(data) {}

protected:
  Ctx &ctx;
  void setError(const string &msg, bool showLine = true); // reports the first one only
  bool atEnd() const { return eof || ctx.e.count; }
  string_view peek();
  string_view next();
  bool consume(string_view tok);
  void expect(string_view want);
  bool until(string_view end, string_view &tok); // false if the next token is `end`

private:
  string_view path, all, rest, tok /* that peek() has read */, last /* that next() has returned */;
  bool eof = false;
  size_t lineOf(const char *p) const;
  void skipSpace();
};
inline string_view unquote(string_view s) {
  return s.size() > 1 && s[0] == '"' && s.back() == '"' ? s.substr(1, s.size() - 2) : s;
}
} // namespace yauld
