// A recursive-descent parser for linker scripts, version scripts and dynamic lists.
#include "Layout.h"
#include "LinkerScript.h"
#include "ScriptLexer.h"
#include <algorithm>
#include <bit>
#include <charconv>
#include <utility>

using namespace yauld;

namespace {
template <class T> struct SaveAndRestore {
  T &x, old;
  SaveAndRestore(T &x, T value) : x(x), old(std::exchange(x, std::move(value))) {}
  ~SaveAndRestore() { x = std::move(old); }
};

class ScriptParser : ScriptLexer {
public:
  ScriptParser(Ctx &ctx, string_view path, const Mapped &m)
      : ScriptLexer(ctx, path, {(const char *)m.data, m.size}), script(*ctx.script), commands(&script.commands) {}
  ScriptParser(Ctx &ctx, string_view text)
      : ScriptLexer(ctx, "--defsym", text), script(*ctx.script), commands(&script.commands) {}
  void readLinkerScript(const Arg &a);
  void readDefsym();
  void readDynamicList();
  void readVersionScript();

private:
  LinkerScript &script;
  Arg input;                                // what INPUT adds has the state of the script
  std::vector<string_view> activeFiles;     // INCLUDE
  std::optional<string_view> activeProvide; // the symbol whose value is being read

  using Statement = void (ScriptParser::*)(string_view tok);
  void readStatements(Statement read);
  void readStatement(string_view tok);
  void readInclude(Statement read);
  void readInput();
  void addFile(string_view name);
  void readOutputFormat();
  void readTarget();

  string_view readName() { return unquote(next()); }
  string_view readParenName();
  Assignment *readAssignment(string_view tok);

  // SECTIONS
  std::vector<Command> *commands;
  OutputDesc *output = nullptr; // whose braces are being read
  void readSections();
  void readInsertion(const std::vector<Command> &read);
  void readOverwrites();
  void readNoCrossRefs(bool toFirst);
  void readSectionsStatement(string_view tok);
  void readOverlay();
  OutputDesc *addOutput(string_view name);
  void readOutput(string_view name);
  void readOutputStatement(string_view tok);
  void readAddressAndType();
  bool readType();
  std::array<u8, 4> readFiller();
  InputDesc *readInputDesc(string_view tok);
  void readInputFlags(InputDesc &in);
  void readPatterns(InputDesc &in);
  NamePattern pattern(string_view tok, bool isName);
  SortBy peekSort();
  SortBy readSort();
  DataCommand *readData(string_view tok);
  void readPhdrNames();
  void readPhdrs();
  u32 readPhdrType();
  void readMemory();
  void readRegion(string_view name);
  void readAttributes(MemoryRegion &r);
  void readRegionAlias();
  Assignment *readProvide(bool provide, bool hidden);
  Assignment *readSymbolAssignment(string_view name);
  Expr readExpr();
  Expr readBinary(Expr l, int minPrecedence);
  Expr readPrimary();
  Expr readParenExpr();
  Expr readAssert();
  Expr combine(string_view op, Expr l, Expr r);
  string_view savedLocation() const { return save(location()); }

  VersionDef readSymbols();
  void readExtern(std::vector<SymbolPattern> &to);
  void readVersions();
};
} // namespace

// Version scripts and dynamic lists

// extern "C++" { ns::*; "f(int, double)"; }
void ScriptParser::readExtern(std::vector<SymbolPattern> &to) {
  string_view tok = next();
  bool isCpp = tok == "\"C++\"";
  if (!isCpp && tok != "\"C\"")
    setError("Unknown language");
  expect("{");
  while (until("}", tok)) {
    to.emplace_back(unquote(tok), isCpp, tok[0] != '"');
    if (consume("}")) // the last semicolon is optional
      return;
    expect(";");
  }
}

// { global: foo; bar; local: *; }, after the first brace
VersionDef ScriptParser::readSymbols() {
  VersionDef def;
  std::vector<SymbolPattern> *to = &def.globals;
  for (string_view tok; until("}", tok); expect(";")) {
    while ((tok == "local" || tok == "global") && consume(":")) {
      to = tok == "local" ? &def.locals : &def.globals;
      if (!until("}", tok))
        return def;
    }
    if (tok == "extern")
      readExtern(*to);
    else
      to->emplace_back(unquote(tok), false, true);
  }
  return def;
}

void ScriptParser::readDynamicList() {
  state = Version;
  expect("{");
  VersionDef def = readSymbols();
  expect(";");
  if (string_view tok = peek(); !tok.empty())
    return setError("EOF expected, but got " + str(tok));
  if (!def.locals.empty())
    return setError("\"local:\" scope not supported in --dynamic-list");
  ctx.arg.dynamicList.insert(ctx.arg.dynamicList.end(), def.globals.begin(), def.globals.end());
}

void ScriptParser::readVersions() {
  SaveAndRestore saved(state, Version);
  std::vector<VersionDef> &defs = ctx.arg.versions;
  if (consume("{")) {
    VersionDef def = readSymbols();
    auto append = [](std::vector<SymbolPattern> &to, auto &from) { to.insert(to.end(), from.begin(), from.end()); };
    append(defs[VER_NDX_LOCAL].locals, def.locals);
    append(defs[VER_NDX_GLOBAL].globals, def.globals);
    return expect(";");
  }
  if (atEnd())
    setError("unexpected EOF");
  while (peek() != "}" && !atEnd()) {
    string_view name = next();
    if (name == "{")
      return setError("anonymous version definition is used in combination with other version definitions");
    expect("{");
    defs.push_back(readSymbols());
    defs.back().name = name;
    if (next() != ";") // The name of a parent has no effect.
      expect(";");
  }
}

void ScriptParser::readVersionScript() {
  readVersions();
  if (string_view tok = peek(); !tok.empty())
    setError("EOF expected, but got " + str(tok));
}

// Commands

void ScriptParser::readStatements(Statement read) {
  while (!atEnd())
    if (string_view tok = next(); !atEnd())
      (this->*read)(tok);
}

void ScriptParser::readLinkerScript(const Arg &a) {
  input = {.name = "", .state = a.state, .inLib = a.inLib, .group = a.group};
  activeFiles.push_back(cur.path);
  readStatements(&ScriptParser::readStatement);
  if (input.state.isBinary != a.state.isBinary)
    unsupported(ctx, str(cur.path) + ": TARGET for files that the script does not name");
}

void ScriptParser::readStatement(string_view tok) {
  if (tok == ";")
    return;
  if (tok == "ENTRY" || tok == "OUTPUT") { // -e and -o precede them
    expect("(");
    string &to = tok == "ENTRY" ? ctx.arg.entry : ctx.arg.output;
    if (string_view name = readName(); to.empty())
      to = name;
    expect(")");
  } else if (tok == "EXTERN") {
    expect("(");
    while (until(")", tok))
      ctx.arg.undefined.push_back(str(unquote(tok)));
  } else if (tok == "GROUP") {
    SaveAndRestore saved(input.group, input.group ? input.group : ++ctx.arg.numGroups);
    readInput();
  } else if (tok == "INCLUDE")
    readInclude(&ScriptParser::readStatement);
  else if (tok == "INPUT")
    readInput();
  else if (tok == "OUTPUT_ARCH") { // has no effect
    expect("(");
    while (until(")", tok))
      ;
  } else if (tok == "OUTPUT_FORMAT")
    readOutputFormat();
  else if (tok == "SEARCH_DIR") {
    expect("(");
    if (string_view dir = readName(); !ctx.arg.nostdlib)
      ctx.arg.searchPaths.push_back(str(dir));
    expect(")");
  } else if (tok == "TARGET")
    readTarget();
  else if (tok == "VERSION") {
    expect("{");
    readVersions();
    expect("}");
  } else if (tok == "SECTIONS")
    readSections();
  else if (tok == "MEMORY")
    readMemory();
  else if (tok == "PHDRS")
    readPhdrs();
  else if (tok == "REGION_ALIAS")
    readRegionAlias();
  else if (tok == "OVERWRITE_SECTIONS")
    readOverwrites();
  else if (tok == "NOCROSSREFS" || tok == "NOCROSSREFS_TO")
    readNoCrossRefs(tok == "NOCROSSREFS_TO");
  else if (Assignment *a = readAssignment(tok))
    commands->push_back(a);
  else
    setError("unknown directive: " + str(tok));
}

void ScriptParser::readInclude(Statement read) {
  string_view name = readName();
  if (std::count(activeFiles.begin(), activeFiles.end(), name))
    return setError("there is a cycle in linker script INCLUDEs");
  string path = findScript(ctx, str(name));
  if (path.empty())
    return setError("cannot find linker script " + str(name));
  Mapped m{path};
  if (!mapInput(ctx, m))
    return;
  activeFiles.push_back(name);
  string_view data{(const char *)m.data, m.size};
  SaveAndRestore savedBuffer(cur, Buffer{save(path), data, data});
  SaveAndRestore savedTok(prevTok, string_view());
  SaveAndRestore savedLine(prevLine, 1u);
  readStatements(read);
  eof = false;
  activeFiles.pop_back();
}

void ScriptParser::readInput() {
  expect("(");
  for (string_view tok; until(")", tok);)
    if (tok == "AS_NEEDED") {
      SaveAndRestore saved(input.state.asNeeded, true);
      expect("(");
      while (until(")", tok))
        addFile(unquote(tok));
    } else
      addFile(unquote(tok));
}

void ScriptParser::addFile(string_view name) {
  Arg a = input;
  a.name = name;
  const string path = str(cur.path);
  if (name.starts_with('='))
    a.name = (ctx.arg.sysroot.empty() ? "" : ctx.arg.sysroot + "/") + str(name.substr(1));
  else if (name.starts_with('/') && isUnder(path, ctx.arg.sysroot)) {
    a.name = ctx.arg.sysroot + a.name;
    if (!fileExists(a.name))
      return setError("cannot find " + str(name) + " inside " + ctx.arg.sysroot);
  } else if (name.starts_with("-l")) {
    a.name = name.substr(2);
    a.kind = Arg::Library;
  } else if (!name.starts_with('/')) {
    size_t slash = path.rfind('/');
    if (string near = slash == string::npos ? "" : path.substr(0, slash + 1) + a.name; fileExists(near))
      a.name = near;
    else if (!fileExists(a.name)) {
      a.kind = Arg::Library;
      a.name = ":" + a.name;
      if (findLibrary(ctx, a).empty())
        return setError("unable to find " + str(name));
    }
  }
  addInput(ctx, a);
}

// OUTPUT_FORMAT(default) or OUTPUT_FORMAT(default, big endian, little endian)
void ScriptParser::readOutputFormat() {
  expect("(");
  string_view name = readName();
  if (!consume(")")) {
    expect(",");
    string_view big = readName();
    expect(",");
    string_view little = readName();
    name = ctx.arg.bigEndian ? big : ctx.arg.littleEndian ? little : name;
    consume(")");
  }
  if (!ctx.arg.bfdName.empty())
    return;
  ctx.arg.bfdName = name;
  if (name.ends_with("-freebsd")) {
    name.remove_suffix(strlen("-freebsd"));
    ctx.osabi = ELFOSABI_FREEBSD;
  }
  if (!(ctx.arch = findArchOfFormat(name)))
    unsupported(ctx, "OUTPUT_FORMAT(" + ctx.arg.bfdName + ")");
}

// The same as --format
void ScriptParser::readTarget() {
  expect("(");
  string_view name = readName();
  expect(")");
  input.state.isBinary = name == "binary";
  if (name != "binary" && !name.starts_with("elf"))
    setError("unknown target: " + str(name));
}

// Assignments and expressions

void ScriptParser::readDefsym() {
  if (ctx.e.count)
    return;
  state = Expression;
  string_view name = readName();
  expect("=");
  Expr e = readExpr();
  if (!atEnd())
    setError("EOF expected, but got " + str(next()));
  commands->push_back(new Assignment{name, e, 0, cur.path, {}});
}

// Replaces each sequence of white space with one space, for the map file.
static string_view squeezeSpaces(string_view s) {
  string r;
  for (char c : s)
    if (!isspace((unsigned char)c))
      r += c;
    else if (r.empty() || r.back() != ' ')
      r += ' ';
  return save(r);
}

static bool isAssignment(string_view op) {
  return op == "=" || op == "<<=" || op == ">>=" || (op.size() == 2 && op[1] == '=' && strchr("+-*/&^|", op[0]));
}

// Returns null if it is something else.
Assignment *ScriptParser::readAssignment(string_view tok) {
  if (tok == "ASSERT")
    return new Assignment{".", readAssert(), 0, savedLocation(), {}};
  const char *begin = prevTok.data();
  const bool seenRelroEnd = script.seenRelroEnd;
  Assignment *a = nullptr;
  if (string_view op = peek(); op.starts_with("=") || isAssignment(op)) {
    SaveAndRestore saved(state, Expression); // no space needs to follow the operator
    a = readSymbolAssignment(unquote(tok));
  } else if (tok == "PROVIDE" || tok == "HIDDEN" || tok == "PROVIDE_HIDDEN") {
    SaveAndRestore saved(state, Expression);
    a = readProvide(tok != "HIDDEN", tok != "PROVIDE");
  }
  if (a) {
    a->isRelroEnd = script.seenRelroEnd && !seenRelroEnd;
    a->text = squeezeSpaces({begin, size_t((peek().empty() ? cur.rest : peek()).data() - begin)});
    expect(";");
  }
  return a;
}

Assignment *ScriptParser::readProvide(bool provide, bool hidden) {
  expect("(");
  string_view name = readName();
  if (peek() != "=") {
    setError("= expected, but got " + str(next()));
    return nullptr;
  }
  SaveAndRestore saved(activeProvide, provide ? std::optional(name) : activeProvide);
  Assignment *a = readSymbolAssignment(name);
  a->provide = provide;
  a->hidden = hidden;
  expect(")");
  return a;
}

Assignment *ScriptParser::readSymbolAssignment(string_view name) {
  string_view op = next();
  if (!isAssignment(op))
    setError("= expected, but got " + str(op));
  Expr e = readExpr();
  if (op != "=") {
    Expr old = [name, loc = savedLocation(), &ctx = ctx] { return symbolValue(ctx, name, loc); };
    if (strchr("&^|", op[0])) { // Unlike those of a & b, the operands may both be relative.
      old = [old, &ctx = ctx] { return valueOf(ctx, old()); };
      e = [e, &ctx = ctx] { return valueOf(ctx, e()); };
    }
    e = combine(op.substr(0, op.size() - 1), old, e);
  }
  return new Assignment{name, e, script.numOrdered++, savedLocation(), {}};
}

Expr ScriptParser::readExpr() {
  if (atEnd())
    return [] { return 0; };
  SaveAndRestore saved(state, Expression);
  return readBinary(readPrimary(), 0);
}

static int precedenceOf(string_view op) {
  static constexpr std::pair<string_view, int> table[] = {
      {"*", 11}, {"/", 11}, {"%", 11}, {"+", 10}, {"-", 10}, {"<<", 9}, {">>", 9}, {"<", 8},  {"<=", 8}, {">", 8},
      {">=", 8}, {"==", 7}, {"!=", 7}, {"&", 6},  {"^", 5},  {"|", 4},  {"&&", 3}, {"||", 2}, {"?", 1}};
  for (auto [name, precedence] : table)
    if (name == op)
      return precedence;
  return -1;
}

// The rest of an expression that starts with l
Expr ScriptParser::readBinary(Expr l, int minPrecedence) {
  while (!atEnd()) {
    string_view op = peek();
    const int precedence = precedenceOf(op);
    if (precedence < minPrecedence)
      break;
    next();
    if (op == "?") {
      Expr yes = readExpr();
      expect(":");
      Expr no = readExpr();
      return [=, &ctx = ctx] { return valueOf(ctx, l()) ? yes() : no(); };
    }
    Expr r = readPrimary();
    while (!atEnd() && precedenceOf(peek()) > precedence)
      r = readBinary(r, precedenceOf(peek()));
    l = combine(op, l, r);
  }
  return l;
}

// Operators with special rules for a relative operand, which is moved to the left.
static void moveAbsoluteRight(Ctx &ctx, ExprValue &a, ExprValue &b) {
  if (a.base == absoluteBase || (a.forceAbsolute && !b.isAbsolute()))
    std::swap(a, b);
  if (!b.isAbsolute())
    ctx.script->recordedErrors.push_back(str(a.loc) + ": at least one side of the expression must be absolute");
}

static ExprValue add(Ctx &ctx, ExprValue a, ExprValue b) {
  moveAbsoluteRight(ctx, a, b);
  return {a.base, offsetIn(ctx, a) + valueOf(ctx, b), a.loc, a.forceAbsolute};
}

static ExprValue subtract(Ctx &ctx, const ExprValue &a, const ExprValue &b) {
  if (!a.isAbsolute() && !b.isAbsolute())
    return valueOf(ctx, a) - valueOf(ctx, b);
  return {a.base, offsetIn(ctx, a) - valueOf(ctx, b), a.loc};
}

static ExprValue combineBits(Ctx &ctx, char op, ExprValue a, ExprValue b) {
  moveAbsoluteRight(ctx, a, b);
  const u64 x = valueOf(ctx, a), y = valueOf(ctx, b), v = op == '&' ? x & y : op == '^' ? x ^ y : x | y;
  return {a.base, v - (x - offsetIn(ctx, a)), a.loc, a.forceAbsolute};
}

Expr ScriptParser::combine(string_view op, Expr l, Expr r) {
  Ctx &ctx = this->ctx;
  if (op == "+")
    return [=, &ctx] { return add(ctx, l(), r()); };
  if (op == "-")
    return [=, &ctx] { return subtract(ctx, l(), r()); };
  if (op == "&" || op == "^" || op == "|")
    return [=, &ctx, op = op[0]] { return combineBits(ctx, op, l(), r()); };
  if (op == "/" || op == "%")
    return [=, &ctx, isDivision = op == "/", loc = savedLocation()]() -> ExprValue {
      const u64 y = valueOf(ctx, r()), x = y ? valueOf(ctx, l()) : 0;
      if (!y)
        error(ctx, str(loc) + (isDivision ? ": division by zero" : ": modulo by zero"));
      return !y ? 0 : isDivision ? x / y : x % y;
    };
  if (op == "||")
    return [=, &ctx] { return valueOf(ctx, l()) || valueOf(ctx, r()); };
  if (op == "&&")
    return [=, &ctx] { return valueOf(ctx, l()) && valueOf(ctx, r()); };
  using Function = u64 (*)(u64, u64);
  static constexpr std::pair<string_view, Function> functions[] = {
      {"*", [](u64 a, u64 b) { return a * b; }},           {"<<", [](u64 a, u64 b) { return a << b % 64; }},
      {">>", [](u64 a, u64 b) { return a >> b % 64; }},    {"<", [](u64 a, u64 b) { return u64(a < b); }},
      {">", [](u64 a, u64 b) { return u64(a > b); }},      {"<=", [](u64 a, u64 b) { return u64(a <= b); }},
      {">=", [](u64 a, u64 b) { return u64(a >= b); }},    {"==", [](u64 a, u64 b) { return u64(a == b); }},
      {"!=", [](u64 a, u64 b) { return u64(a != b); }},    {"MAX", [](u64 a, u64 b) { return std::max(a, b); }},
      {"MIN", [](u64 a, u64 b) { return std::min(a, b); }}};
  auto it = std::find_if(std::begin(functions), std::end(functions), [&](auto &f) { return f.first == op; });
  return [=, &ctx, f = it->second] { return f(valueOf(ctx, l()), valueOf(ctx, r())); };
}

Expr ScriptParser::readParenExpr() {
  expect("(");
  Expr e = readExpr();
  expect(")");
  return e;
}

string_view ScriptParser::readParenName() {
  expect("(");
  string_view name;
  {
    SaveAndRestore saved(state, Script);
    name = readName();
  }
  expect(")");
  return name;
}

Expr ScriptParser::readAssert() {
  expect("(");
  Expr e = readExpr();
  expect(",");
  string_view message = readName();
  expect(")");
  return [=, &ctx = ctx] {
    if (!valueOf(ctx, e()))
      ctx.script->recordedErrors.push_back(str(message));
    return ctx.script->dot;
  };
}

// 0x10, 10H, 16, 1K or 1M
static std::optional<u64> parseInt(string_view s) {
  const char last = s.empty() ? 0 : toupper(s.back());
  const bool prefix = s.starts_with("0x") || s.starts_with("0X"), isHex = prefix || last == 'H';
  if (prefix)
    s.remove_prefix(2);
  else if (last == 'H' || last == 'K' || last == 'M')
    s.remove_suffix(1);
  u64 v;
  if (auto [end, e] = std::from_chars(s.data(), s.data() + s.size(), v, isHex ? 16 : 10);
      e != std::errc() || end != s.data() + s.size())
    return {};
  return isHex ? v : last == 'K' ? v << 10 : last == 'M' ? v << 20 : v;
}

static bool isSymbolName(string_view s) {
  return !s.empty() && !isdigit((unsigned char)s[0]) && std::all_of(s.begin(), s.end(), [](unsigned char c) {
    return isalnum(c) || c == '$' || c == '.' || c == '_';
  });
}

static void checkSection(Ctx &ctx, u32 cls, string_view loc) {
  // As in lld, one of the linker that is not needed does.
  bool exists = outOf(ctx, cls) || ctx.script->describedClasses.contains(cls);
  for (int s = 0; s < numSynthetics; ++s)
    exists |= synSec(ctx, Synthetic(s)).osec == cls && synSec(ctx, Synthetic(s)).type;
  if (ctx.script->hasAddresses && !exists)
    ctx.script->recordedErrors.push_back(str(loc) + ": undefined section " + str(className(ctx, cls)));
}

u64 yauld::alignmentOf(Ctx &ctx, const Expr &e, string_view loc) {
  const u64 v = std::max<u64>(valueOf(ctx, e()), 1);
  if (std::has_single_bit(v))
    return v;
  error(ctx, str(loc) + ": alignment must be power of 2");
  return 1;
}

Expr ScriptParser::readPrimary() {
  Ctx &ctx = this->ctx;
  if (peek() == "(")
    return readParenExpr();
  for (char op : {'~', '!', '-'})
    if (consume({&op, 1})) {
      Expr e = readPrimary();
      return [=, &ctx]() -> u64 {
        const u64 v = valueOf(ctx, e());
        return op == '~' ? ~v : op == '!' ? !v : -v;
      };
    }
  if (consume("+"))
    return readPrimary();

  string_view tok = next(), loc = savedLocation();
  if (tok == "ABSOLUTE") {
    Expr e = readParenExpr();
    return [=] {
      ExprValue v = e();
      v.forceAbsolute = true;
      return v;
    };
  }
  if (tok == "ALIGN") {
    expect("(");
    Expr e = readExpr();
    if (consume(")"))
      return [=, &ctx] { return alignTo(ctx.script->dot, alignmentOf(ctx, e, loc)); };
    expect(",");
    Expr align = readExpr();
    expect(")");
    return [=, &ctx] {
      ExprValue v = e();
      v.align = alignmentOf(ctx, align, loc);
      return v;
    };
  }
  if (tok == "ASSERT")
    return readAssert();
  if (tok == "CONSTANT") {
    string_view name = readParenName();
    if (name != "COMMONPAGESIZE" && name != "MAXPAGESIZE")
      setError("unknown constant: " + str(name));
    return [=, &ctx, &size = name == "MAXPAGESIZE" ? ctx.maxPageSize : ctx.commonPageSize] {
      if (!size)
        error(ctx, str(loc) + ": unable to calculate page size");
      return size;
    };
  }
  if (tok == "ADDR" || tok == "LOADADDR" || tok == "ALIGNOF" || tok == "SIZEOF") {
    const u32 cls = internClass(ctx, readParenName());
    if (tok == "ADDR" || tok == "LOADADDR")
      script.usedClasses.insert(cls);
    if (tok == "ADDR")
      return [=, &ctx] {
        checkSection(ctx, cls, loc);
        return ExprValue(cls, 0, loc);
      };
    return [=, &ctx]() -> u64 {
      if (tok != "SIZEOF")
        checkSection(ctx, cls, loc);
      const OutSec *o = outOf(ctx, cls);
      return tok == "ALIGNOF" ? (o ? o->align : 1) : !o ? 0 : tok == "SIZEOF" ? o->size : loadAddress(ctx, *o);
    };
  }
  if (tok == "DATA_SEGMENT_ALIGN") {
    expect("(");
    Expr e = readExpr();
    expect(",");
    readExpr();
    expect(")");
    script.seenDataAlign = true;
    return [=, &ctx] {
      const u64 align = std::max<u64>(valueOf(ctx, e()), 1);
      return (ctx.script->dot + align - 1) & -align;
    };
  }
  if (tok == "DATA_SEGMENT_RELRO_END") { // the next page, whatever the operands are
    expect("(");
    readExpr();
    expect(",");
    readExpr();
    expect(")");
    script.seenRelroEnd = true;
    return [&ctx] { return alignTo(ctx.script->dot, ctx.maxPageSize); };
  }
  if (tok == "DATA_SEGMENT_END") {
    expect("(");
    expect(".");
    expect(")");
    return [&ctx] { return ctx.script->dot; };
  }
  if (tok == "DEFINED") {
    // The definition of a script counts if it precedes this.
    return [&ctx, name = readParenName(), order = script.numOrdered++] {
      const u32 id = findSymbol(ctx, name);
      if (!id || kindOf(ctx, id) != KDefined)
        return 0;
      auto it = ctx.script->definedAt.find(id);
      return int(it == ctx.script->definedAt.end() || it->second < order);
    };
  }
  if (tok == "LOG2CEIL") {
    Expr e = readParenExpr();
    return [=, &ctx] { return 64 - std::countl_zero(std::max<u64>(valueOf(ctx, e()), 1) - 1); };
  }
  if (tok == "MAX" || tok == "MIN") {
    expect("(");
    Expr a = readExpr();
    expect(",");
    Expr b = readExpr();
    expect(")");
    return combine(tok, a, b);
  }
  if (tok == "ORIGIN" || tok == "LENGTH") {
    string_view name = readParenName();
    if (const MemoryRegion *r = findRegion(ctx, name))
      return tok == "ORIGIN" ? r->origin : r->length;
    setError("memory region not defined: " + str(name));
    return [] { return 0; };
  }
  if (tok == "SEGMENT_START") { // the default, whatever the options say
    expect("(");
    next();
    expect(",");
    Expr e = readExpr();
    expect(")");
    return e;
  }
  if (tok == "SIZEOF_HEADERS")
    return [&ctx] { return ctx.headerSize; };

  if (tok != ".") {
    if (std::optional<u64> v = parseInt(tok))
      return [v = *v] { return v; };
    if (tok.starts_with('"'))
      tok = unquote(tok);
    else if (!isSymbolName(tok))
      setError("malformed number: " + str(tok));
    if (activeProvide)
      script.provides.push_back({*activeProvide, tok});
    else
      script.referencedSymbols.push_back(tok);
  }
  return [=, &ctx] { return symbolValue(ctx, tok, loc); };
}

// SECTIONS

void ScriptParser::readSections() {
  expect("{");
  std::vector<Command> read;
  {
    SaveAndRestore saved(commands, &read);
    for (string_view tok; until("}", tok);)
      readSectionsStatement(tok);
  }
  for (Command c : read)
    if (auto *o = getAs<OutputDesc>(c); o && !script.seenRelroEnd)
      o->mayBeRelro = false;
  script.commands.insert(script.commands.end(), read.begin(), read.end());
  if (atEnd() || !consume("INSERT"))
    script.hasSections = true;
  else
    readInsertion(read);
}

// AFTER .text
void ScriptParser::readInsertion(const std::vector<Command> &read) {
  Insertion in;
  in.isAfter = consume("AFTER");
  if (!in.isAfter && !consume("BEFORE"))
    setError("expected AFTER/BEFORE, but got '" + str(next()) + "'");
  in.where = readName();
  for (Command c : read)
    if (auto *o = getAs<OutputDesc>(c))
      in.names.push_back(o->name);
  if (!in.names.empty())
    script.insertions.push_back(in);
}

void ScriptParser::readOverwrites() {
  expect("{");
  std::vector<Command> read;
  SaveAndRestore saved(commands, &read);
  for (string_view tok; until("}", tok);) {
    readOutput(tok);
    script.overwrites.push_back(std::get<OutputDesc *>(read.back()));
  }
}

void ScriptParser::readNoCrossRefs(bool toFirst) {
  expect("(");
  NoCrossRefs no{{}, toFirst};
  for (string_view tok; until(")", tok);)
    no.names.push_back(unquote(tok));
  if (no.names.size() < 2)
    warn(ctx, location() + ": ignored with fewer than 2 output sections");
  else
    script.noCrossRefs.push_back(no);
}

void ScriptParser::readSectionsStatement(string_view tok) {
  if (tok == "OVERLAY")
    readOverlay();
  else if (tok == "CLASS")
    unsupported(ctx, str(cur.path) + ": linker script command CLASS");
  else if (tok == "INCLUDE")
    readInclude(&ScriptParser::readSectionsStatement);
  else if (Assignment *a = readAssignment(tok))
    commands->push_back(a);
  else
    readOutput(tok);
}

OutputDesc *ScriptParser::addOutput(string_view name) {
  int cls = internClass(ctx, name);
  if (!script.describedClasses.insert(cls).second)
    cls = newClass(ctx, name);
  script.describedClasses.insert(cls);
  auto *o = new OutputDesc{name, savedLocation(), cls, {}, {}, {}, {}, {}, {}, {}};
  o->isOrphan = false;
  commands->push_back(o);
  return o;
}

// OVERLAY 0x1000 : AT(0x4000) { .a { *(.a) } .b { *(.b) } }. All sections have the same address. In load addresses,
// they follow each other.
void ScriptParser::readOverlay() {
  Ctx &ctx = this->ctx;
  Expr addr;
  if (!consume(":")) {
    addr = readExpr();
    expect(":");
  }
  const bool noCrossRefs = consume("NOCROSSREFS");
  Expr lma = consume("AT") ? readParenExpr() : Expr();
  expect("{");
  std::vector<OutputDesc *> outputs;
  while (!ctx.e.count && !consume("}")) {
    OutputDesc *o = addOutput(readName());
    o->inOverlay = true;
    expect("{");
    SaveAndRestore saved(output, o);
    for (string_view tok; until("}", tok);)
      readOutputStatement(tok);
    readPhdrNames();
    o->addr = addr;
    o->lma = lma;
    lma = [&ctx, cls = o->cls] {
      const OutSec *o = outOf(ctx, cls);
      return o ? loadAddress(ctx, *o) + o->size : 0;
    };
    if (outputs.empty()) { // The others take its address, even if it is empty.
      o->startsOverlay = true;
      script.usedClasses.insert(o->cls);
      addr = [cls = o->cls] { return ExprValue(cls, 0, ""); };
    }
    outputs.push_back(o);
  }
  if (consume(">"))
    for (string_view name = readName(); OutputDesc *o : outputs)
      o->regionName = name;
  if (noCrossRefs) {
    NoCrossRefs &no = script.noCrossRefs.emplace_back();
    for (OutputDesc *o : outputs)
      no.names.push_back(o->name);
  }
  Expr end = [=, &ctx] {
    u64 max = 0;
    for (const OutputDesc *desc : outputs)
      if (const OutSec *o = outOf(ctx, desc->cls))
        max = std::max(max, o->size);
    return addr ? valueOf(ctx, addr()) + max : ctx.script->dot;
  };
  commands->push_back(new Assignment{".", end, 0, savedLocation(), {}});
}

// (NOLOAD), (COPY), (INFO), (OVERLAY) or (TYPE=SHT_NOTE), after the parenthesis; false if it is something else
bool ScriptParser::readType() {
  static constexpr std::pair<string_view, u32> types[] = {
      {"SHT_PROGBITS", SHT_PROGBITS},     {"SHT_NOTE", SHT_NOTE},
      {"SHT_NOBITS", SHT_NOBITS},         {"SHT_INIT_ARRAY", SHT_INIT_ARRAY},
      {"SHT_FINI_ARRAY", SHT_FINI_ARRAY}, {"SHT_PREINIT_ARRAY", SHT_PREINIT_ARRAY}};
  if (consume("NOLOAD"))
    output->type = SHT_NOBITS;
  else if (consume("COPY") || consume("INFO") || consume("OVERLAY"))
    output->nonAlloc = true;
  else if (consume("TYPE")) {
    expect("=");
    string_view name = peek();
    for (auto [s, type] : types)
      if (name == s)
        output->type = type;
    if (output->type)
      next();
    else if (name.starts_with("SHT_"))
      setError("unknown section type " + str(name));
    else
      output->type = valueOf(ctx, readExpr()());
  } else
    return false;
  expect(")");
  return true;
}

// .foo ADDR (TYPE) :, after the name. A parenthesis starts either of them.
void ScriptParser::readAddressAndType() {
  SaveAndRestore saved(state, state);
  if (consume("(")) {
    state = Expression; // for TYPE=<value> without spaces
    if (readType())
      return;
    output->addr = readExpr();
    expect(")");
    state = saved.old;
  } else
    output->addr = readExpr();
  if (consume("(")) {
    state = Expression;
    if (string_view tok = peek(); !readType())
      setError("unknown section directive: " + str(tok));
  }
}

void ScriptParser::readOutput(string_view name) {
  Ctx &ctx = this->ctx;
  OutputDesc *o = addOutput(unquote(name));
  SaveAndRestore saved(output, o);
  o->mayBeRelro = script.seenDataAlign && !script.seenRelroEnd;
  const size_t numReferenced = script.referencedSymbols.size();
  if (peek() != ":")
    readAddressAndType();
  expect(":");
  string_view loc = savedLocation();
  auto readAlignment = [&]() -> Expr { return [&ctx, e = readParenExpr(), loc] { return alignmentOf(ctx, e, loc); }; };
  if (consume("AT"))
    o->lma = readParenExpr();
  if (consume("ALIGN"))
    o->align = readAlignment();
  if (consume("SUBALIGN"))
    o->subalign = readAlignment();
  if (consume("ONLY_IF_RO"))
    o->when = OutputDesc::IfReadOnly;
  if (consume("ONLY_IF_RW"))
    o->when = OutputDesc::IfWritable;
  expect("{");
  for (string_view tok; until("}", tok);)
    readOutputStatement(tok);
  if (consume(">"))
    o->regionName = readName();
  if (consume("AT")) {
    expect(">");
    o->lmaRegionName = readName();
    if (o->lma)
      error(ctx, "section can't have both LMA and a load region");
  }
  readPhdrNames();
  if (peek().starts_with("=")) {
    state = Expression;
    consume("=");
    o->filler = readFiller();
    state = Script;
  }
  consume(",");
  o->usesSymbols = script.referencedSymbols.size() > numReferenced;
}

void ScriptParser::readPhdrNames() {
  while (!ctx.e.count && peek().starts_with(":")) {
    string_view tok = next();
    output->phdrs.push_back(tok.size() == 1 ? readName() : tok.substr(1));
  }
}

// PHDRS

void ScriptParser::readPhdrs() {
  expect("{");
  for (string_view tok; until("}", tok);) {
    PhdrDesc p{tok, readPhdrType()};
    while (!ctx.e.count && !consume(";")) {
      if (consume("FILEHDR"))
        p.hasFileHeader = true;
      else if (consume("PHDRS"))
        p.hasPhdrs = true;
      else if (consume("AT"))
        p.lma = readParenExpr();
      else if (consume("FLAGS"))
        p.flags = valueOf(ctx, readParenExpr()());
      else
        setError("unexpected header attribute: " + str(next()));
    }
    script.phdrs.push_back(p);
  }
}

u32 ScriptParser::readPhdrType() {
  static constexpr std::pair<string_view, u32> types[] = {{"PT_NULL", PT_NULL},
                                                          {"PT_LOAD", PT_LOAD},
                                                          {"PT_DYNAMIC", PT_DYNAMIC},
                                                          {"PT_INTERP", PT_INTERP},
                                                          {"PT_NOTE", PT_NOTE},
                                                          {"PT_SHLIB", PT_SHLIB},
                                                          {"PT_PHDR", PT_PHDR},
                                                          {"PT_TLS", PT_TLS},
                                                          {"PT_GNU_EH_FRAME", PT_GNU_EH_FRAME},
                                                          {"PT_GNU_STACK", PT_GNU_STACK},
                                                          {"PT_GNU_RELRO", PT_GNU_RELRO},
                                                          {"PT_OPENBSD_MUTABLE", 0x65a3dbe5},
                                                          {"PT_OPENBSD_RANDOMIZE", 0x65a3dbe6},
                                                          {"PT_OPENBSD_WXNEEDED", 0x65a3dbe7},
                                                          {"PT_OPENBSD_SYSCALLS", 0x65a3dbe9},
                                                          {"PT_OPENBSD_BOOTDATA", 0x65a41be6}};
  string_view tok = next();
  if (std::optional<u64> v = parseInt(tok))
    return *v;
  for (auto [name, type] : types)
    if (tok == name)
      return type;
  setError("invalid program header type: " + str(tok));
  return PT_NULL;
}

// MEMORY

void ScriptParser::readMemory() {
  expect("{");
  for (string_view tok; until("}", tok);)
    readRegion(tok);
}

void ScriptParser::readRegion(string_view name) {
  if (name == "INCLUDE")
    return readInclude(&ScriptParser::readRegion);
  auto *r = new MemoryRegion{.name = name};
  if (consume("(")) {
    readAttributes(*r);
    expect(")");
  }
  auto readValue = [&](const char *a, const char *b, const char *c) -> Expr {
    if (!consume(a) && !consume(b) && !consume(c)) {
      setError("expected one of: " + str(a) + ", " + b + ", or " + c);
      return [] { return 0; };
    }
    expect("=");
    return readExpr();
  };
  expect(":");
  r->origin = readValue("ORIGIN", "org", "o");
  expect(",");
  r->length = readValue("LENGTH", "len", "l");
  if (findRegion(ctx, name))
    setError("region '" + str(name) + "' already defined");
  script.regions.push_back({name, r});
}

// (rwx!a): the flags of the sections that may be in the region without its name
void ScriptParser::readAttributes(MemoryRegion &r) {
  auto *to = &r.allowed;
  for (char c : next())
    switch (tolower(c)) {
    case '!':
      to = to == &r.allowed ? &r.forbidden : &r.allowed;
      break;
    case 'w':
      to->set |= SHF_WRITE;
      break;
    case 'x':
      to->set |= SHF_EXECINSTR;
      break;
    case 'a':
      to->set |= SHF_ALLOC;
      break;
    case 'r':
      to->clear |= SHF_WRITE;
      break;
    default:
      setError("invalid memory region attribute");
    }
}

void ScriptParser::readRegionAlias() {
  expect("(");
  string_view alias = readName();
  expect(",");
  string_view name = readName();
  expect(")");
  if (findRegion(ctx, alias))
    setError("redefinition of memory region '" + str(alias) + "'");
  MemoryRegion *r = findRegion(ctx, name);
  if (!r)
    setError("memory region '" + str(name) + "' is not defined");
  script.regions.push_back({alias, r});
}

void ScriptParser::readOutputStatement(string_view tok) {
  auto &to = output->commands;
  if (tok == ";" || tok == "CONSTRUCTORS")
    return;
  if (Assignment *a = readAssignment(tok))
    to.push_back(a);
  else if (DataCommand *d = readData(tok))
    to.push_back(d);
  else if (tok == "FILL") { // as in lld, the same as =fillexp
    if (peek() != "(")
      setError("( expected, but got " + str(peek()));
    output->filler = readFiller();
  } else if (tok == "SORT") {
    expect("(");
    expect("CONSTRUCTORS");
    expect(")");
  } else if (tok == "INCLUDE")
    readInclude(&ScriptParser::readOutputStatement);
  else if (tok == "(" || tok == ")")
    setError("expected filename pattern");
  else if (peek() == "(")
    to.push_back(readInputDesc(tok));
  else { // all sections of a file
    auto *in = new InputDesc{.file = pattern(tok, false)};
    in->patterns.push_back({{}, {pattern("*", true)}});
    to.push_back(in);
  }
}

// The number is big-endian. One with an operator needs parentheses.
std::array<u8, 4> ScriptParser::readFiller() {
  const u64 v = valueOf(ctx, readPrimary()());
  if (v > UINT32_MAX)
    setError("filler expression result does not fit 32-bit: " + hex(v));
  return {u8(v >> 24), u8(v >> 16), u8(v >> 8), u8(v)};
}

DataCommand *ScriptParser::readData(string_view tok) {
  const u32 size = tok == "BYTE" ? 1 : tok == "SHORT" ? 2 : tok == "LONG" ? 4 : tok == "QUAD" ? 8 : 0;
  if (!size)
    return nullptr;
  const char *begin = prevTok.data();
  Expr e = readParenExpr();
  return new DataCommand{e, size, squeezeSpaces({begin, size_t(cur.rest.data() - begin)})};
}

NamePattern ScriptParser::pattern(string_view tok, bool isName) {
  NamePattern p{tok, false, {}};
  if (!isName && tok.size() > 1 && tok[0] == '"' && tok.back() == '"')
    return {unquote(tok), true, {}};
  if (string problem = p.glob.parse(p.text); !problem.empty())
    error(ctx, problem + ": " + str(tok));
  return p;
}

SortBy ScriptParser::peekSort() {
  static constexpr std::pair<string_view, SortBy> table[] = {{"REVERSE", SortBy::Reverse},
                                                             {"SORT", SortBy::Name},
                                                             {"SORT_BY_NAME", SortBy::Name},
                                                             {"SORT_BY_ALIGNMENT", SortBy::Alignment},
                                                             {"SORT_BY_INIT_PRIORITY", SortBy::Priority},
                                                             {"SORT_NONE", SortBy::None}};
  for (auto [name, by] : table)
    if (peek() == name)
      return by;
  return SortBy::Default;
}
SortBy ScriptParser::readSort() {
  const SortBy by = peekSort();
  if (by != SortBy::Default)
    next();
  return by;
}

// SHF_ALLOC & !SHF_WRITE
void ScriptParser::readInputFlags(InputDesc &in) {
  static constexpr std::pair<string_view, u64> flags[] = {
      {"SHF_WRITE", SHF_WRITE},           {"SHF_ALLOC", SHF_ALLOC},
      {"SHF_EXECINSTR", SHF_EXECINSTR},   {"SHF_MERGE", SHF_MERGE},
      {"SHF_STRINGS", SHF_STRINGS},       {"SHF_INFO_LINK", SHF_INFO_LINK},
      {"SHF_LINK_ORDER", SHF_LINK_ORDER}, {"SHF_OS_NONCONFORMING", SHF_OS_NONCONFORMING},
      {"SHF_GROUP", SHF_GROUP},           {"SHF_TLS", SHF_TLS},
      {"SHF_COMPRESSED", SHF_COMPRESSED}, {"SHF_EXCLUDE", SHF_EXCLUDE},
      {"SHF_ARM_PURECODE", 0x20000000},   {"SHF_AARCH64_PURECODE", 0x20000000}};
  expect("(");
  while (!ctx.e.count) {
    string_view tok = readName();
    const bool without = tok.starts_with("!");
    tok.remove_prefix(without);
    std::optional<u64> v = parseInt(tok);
    for (auto [name, flag] : flags)
      if (tok == name)
        v = flag;
    if (!v)
      setError("unrecognised flag: " + str(tok));
    else
      (without ? in.withoutFlags : in.withFlags) |= *v;
    if (consume(")"))
      break;
    if (!consume("&")) {
      next();
      setError("expected & or )");
    }
  }
}

// EXCLUDE_FILE(a.o) .foo .bar EXCLUDE_FILE(b.o) .baz, up to a parenthesis or SORT*
void ScriptParser::readPatterns(InputDesc &in) {
  while (!ctx.e.count && peek() != ")") {
    SectionPattern p;
    if (consume("EXCLUDE_FILE")) {
      expect("(");
      for (string_view tok; until(")", tok);)
        p.excludedFiles.push_back(pattern(tok, false));
    }
    while (!ctx.e.count && peekSort() == SortBy::Default) {
      string_view tok = peek();
      if (tok == ")" || tok == "EXCLUDE_FILE")
        break;
      if (!tok.empty() && strchr("(){}", tok[0])) {
        next();
        return setError("section pattern is expected");
      }
      p.names.push_back(pattern(readName(), true));
    }
    if (!p.names.empty())
      in.patterns.push_back(std::move(p));
    else if (p.excludedFiles.empty())
      return;
    else
      setError("section pattern is expected");
  }
}

// KEEP(INPUT_SECTION_FLAGS(SHF_ALLOC) a.o(.foo SORT(SORT_BY_ALIGNMENT(.bar))))
InputDesc *ScriptParser::readInputDesc(string_view tok) {
  auto *in = new InputDesc;
  in->keep = tok == "KEEP";
  if (in->keep) {
    expect("(");
    tok = next();
  }
  if (tok == "INPUT_SECTION_FLAGS") {
    readInputFlags(*in);
    tok = next();
  }
  if (tok == "CLASS")
    unsupported(ctx, str(cur.path) + ": linker script command CLASS");
  if (tok.ends_with(":")) {
    in->fileKind = InputDesc::Archive;
    tok.remove_suffix(1);
  } else if (tok.starts_with(":")) {
    in->fileKind = InputDesc::NoArchive;
    tok.remove_prefix(1);
  }
  in->file = pattern(tok, false);
  expect("(");
  while (peek() != ")" && !atEnd()) {
    const SortBy outer = readSort();
    SortBy inner = SortBy::Default;
    const size_t first = in->patterns.size();
    if (outer != SortBy::Default) {
      expect("(");
      inner = readSort();
      if (inner != SortBy::Default)
        expect("(");
    }
    readPatterns(*in);
    for (SortBy by : {outer, inner})
      if (by != SortBy::Default)
        expect(")");
    for (size_t i = first; i < in->patterns.size(); ++i) {
      in->patterns[i].outer = outer;
      in->patterns[i].inner = inner;
    }
  }
  expect(")");
  if (in->keep)
    expect(")");
  return in;
}

void yauld::readLinkerScript(Ctx &ctx, const Arg &a) {
  ScriptParser(ctx, save(a.file.path), a.file).readLinkerScript(a);
}
void yauld::readDefsym(Ctx &ctx, string_view text) { ScriptParser(ctx, text).readDefsym(); }

void yauld::readVersionScripts(Ctx &ctx) {
  auto read = [&](const string &path, void (ScriptParser::*parse)()) {
    if (Mapped m{path}; mapInput(ctx, m))
      (ScriptParser(ctx, save(path), m).*parse)();
  };
  for (const string &path : ctx.arg.dynamicLists)
    read(path, &ScriptParser::readDynamicList);
  for (const string &path : ctx.arg.versionScripts)
    if (string found = findScript(ctx, path); !found.empty())
      read(found, &ScriptParser::readVersionScript);
    else
      error(ctx, "cannot find version script " + path);
}
