#pragma once
#include "Link.h"

namespace yauld {
// Splits a linker script, a version script or a dynamic list into tokens. After an error, all of them are empty.
class ScriptLexer {
public:
  ScriptLexer(Ctx &ctx, string_view path, string_view data) : ctx(ctx), cur{path, data, data} {}

protected:
  // The characters of a token depend on what is being read.
  enum State : u8 { Script, Expression, Version };
  struct Buffer {
    string_view path, all, rest;
    u32 line = 1;             // of rest
    string_view prevTok = {}; // that next() has returned
    u32 prevLine = 1;
  };
  Ctx &ctx;
  Buffer cur;      // INCLUDE replaces it for a while
  string_view tok; // that peek() has read
  State state = Script;
  bool eof = false;

  void setError(const string &msg); // reports the first one only
  string location() const { return str(cur.path) + ":" + std::to_string(cur.prevLine); }
  bool atEnd() const { return eof || ctx.e.count; }
  string_view peek();
  string_view next();
  bool consume(string_view want);
  void expect(string_view want);
  bool until(string_view end, string_view &tok); // false if the next token is `end`

private:
  State tokState = Script; // when tok was read
  void skipSpace();
};
inline string_view unquote(string_view s) {
  return s.size() > 1 && s[0] == '"' && s.back() == '"' ? s.substr(1, s.size() - 2) : s;
}
} // namespace yauld
