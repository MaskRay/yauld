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
      : ScriptLexer(ctx, path, {(const char *)m.data, m.size}), script(*ctx.script) {}
  ScriptParser(Ctx &ctx, string_view text) : ScriptLexer(ctx, "--defsym", text), script(*ctx.script) {}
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
  } else if (tok == "SECTIONS" || tok == "MEMORY" || tok == "PHDRS" || tok == "REGION_ALIAS" ||
             tok == "OVERWRITE_SECTIONS" || tok == "NOCROSSREFS" || tok == "NOCROSSREFS_TO")
    unsupported(ctx, str(cur.path) + ": linker script command " + str(tok));
  else if (Assignment *a = readAssignment(tok))
    script.commands.push_back(a);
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
  script.commands.push_back(new Assignment{name, e, 0, cur.path, {}});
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
  Assignment *a = nullptr;
  if (string_view op = peek(); op.starts_with("=") || isAssignment(op)) {
    SaveAndRestore saved(state, Expression); // no space needs to follow the operator
    a = readSymbolAssignment(unquote(tok));
  } else if (tok == "PROVIDE" || tok == "HIDDEN" || tok == "PROVIDE_HIDDEN") {
    SaveAndRestore saved(state, Expression);
    a = readProvide(tok != "HIDDEN", tok != "PROVIDE");
  }
  if (a) {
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
  bool exists = ctx.outOfClass[cls] >= 0; // As in lld, one of the linker that is not needed does.
  for (int s = 0; s < numSynthetics; ++s)
    exists |= synSec(ctx, Synthetic(s)).osec == cls && synSec(ctx, Synthetic(s)).type;
  if (ctx.script->hasAddresses && !exists)
    ctx.script->recordedErrors.push_back(str(loc) + ": undefined section " + str(className(ctx, cls)));
}

static u64 alignmentOf(Ctx &ctx, const Expr &e, string_view loc) {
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
    if (tok == "ADDR")
      return [=, &ctx] {
        checkSection(ctx, cls, loc);
        return ExprValue(cls, 0, loc);
      };
    return [=, &ctx]() -> u64 {
      if (tok != "SIZEOF")
        checkSection(ctx, cls, loc);
      const int i = ctx.outOfClass[cls];
      const OutSec *o = i < 0 ? nullptr : &ctx.outs[i];
      return tok == "ALIGNOF" ? (o ? o->align : 1) : !o ? 0 : tok == "SIZEOF" ? o->size : o->addr;
    };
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
