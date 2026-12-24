//===- ScriptLexer.h ---------------------------------------------*- C++ -*-===//

#pragma once

#include "Link.h"

namespace yauld {
// Splits a linker script, a version script or a dynamic list into tokens. After an error, all of them are empty.
class ScriptLexer {
public:
  ScriptLexer(Ctx &ctx, string_view path, string_view data) : ctx(ctx), cur{path, data, data} {}

protected:
  // What is being read, which decides about the characters of a token
  enum State : u8 { Script, Expression, Version };

  struct Buffer {
    string_view path;
    string_view all;
    string_view rest;
    u32 line = 1; // where rest starts
    // The last token that next() has returned, and its line
    string_view prevTok = {};
    u32 prevLine = 1;
  };

  // Reports an error at the last token, unless there has been one before.
  void setError(const string &msg);
  string location() const { return str(cur.path) + ":" + std::to_string(cur.prevLine); }
  bool atEnd() const { return eof || ctx.e.count; }

  string_view peek();
  string_view next();
  // Skips the next token if it is the wanted one.
  bool consume(string_view want);
  // Skips the next token, and reports an error if it is not the wanted one.
  void expect(string_view want);
  // For loops up to the token `end`: reads the next token, and returns false if this is the end.
  bool until(string_view end, string_view &tok);

  Ctx &ctx;
  Buffer cur; // INCLUDE replaces it for a while
  State state = Script;
  bool eof = false;

private:
  void skipSpace();
  size_t tokenSize() const;

  // The token that peek() has read, and the state in which it was read
  string_view tok;
  State tokState = Script;
};

inline string_view unquote(string_view s) {
  const bool isQuoted = s.size() > 1 && s.front() == '"' && s.back() == '"';
  return isQuoted ? s.substr(1, s.size() - 2) : s;
}
} // namespace yauld
