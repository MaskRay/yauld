// Linker scripts and --defsym: what ScriptParser.cpp reads and LinkerScript.cpp evaluates.
#pragma once
#include "InputFiles.h"
#include <functional>

namespace yauld {
// The value of an expression. A forward reference to a symbol or a section is resolved when it is evaluated.
struct ExprValue {
  int base = absoluteBase; // see Base
  u64 offset = 0;          // from base
  string_view loc = {};    // "file:line" of the token that it comes from
  bool forceAbsolute = false;
  u8 type = STT_NOTYPE; // of a symbol. The result of an operation has none
  u64 align = 1;        // that valueOf() applies
  ExprValue(u64 v) : offset(v) {}
  ExprValue(int base, u64 offset, string_view loc, bool forceAbsolute = false)
      : base(base), offset(offset), loc(loc), forceAbsolute(forceAbsolute) {}
  bool isAbsolute() const { return forceAbsolute || base == absoluteBase; }
};
using Expr = std::function<ExprValue()>;

// `symbol = expr` or `. = expr`. ASSERT(...) is an assignment of `.` to itself.
struct Assignment {
  string_view name;
  Expr expr;
  u32 order;             // among all assignments and DEFINED(), for the latter
  string_view loc, text; // text: for the map file
  bool provide = false, hidden = false;
  u32 id = 0;             // of the symbol, or 0: `.`, or a PROVIDE without a use
  u64 addr = 0, size = 0; // of `.` before the assignment, and by how much it moves
};

struct LinkerScript {
  std::vector<Assignment *> commands;
  std::vector<string_view> referencedSymbols;
  std::vector<std::pair<string_view, string_view>> provides; // a symbol of a PROVIDE, one that its value refers to
  std::unordered_set<u32> unusedProvides;                    // the inputs define the symbol
  std::unordered_map<u32, u32> definedAt;                    // Assignment::order by symbol id
  u32 numOrdered = 1;

  // While addresses are being assigned
  int dotBase = absoluteBase; // the output section that `.` is in, or absoluteBase: there is no `.`
  u64 dot = 0;
  bool hasAddresses = false;          // false: only whether a value is absolute matters yet
  std::vector<string> recordedErrors; // of the last pass. An earlier one may see values that are not final
};

void readLinkerScript(Ctx &ctx, const Arg &a);
void readDefsym(Ctx &ctx, string_view text);

u64 valueOf(Ctx &ctx, const ExprValue &v);
u64 offsetIn(Ctx &ctx, const ExprValue &v); // in its section
ExprValue symbolValue(Ctx &ctx, string_view name, string_view loc);

void addReferencedSymbols(Ctx &ctx);
void declareSymbols(Ctx &ctx);
void defineSymbols(Ctx &ctx);         // decides which of them are absolute
u32 assignSymbols(Ctx &ctx, u64 dot); // returns a symbol that has got another value than before, or 0
void checkScriptConditions(Ctx &ctx); // reports recordedErrors
} // namespace yauld
