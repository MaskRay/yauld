//===- ScriptParser.cpp - Linker scripts, version scripts, dynamic lists --===//

// A recursive-descent parser. It turns SECTIONS and assignments into the commands of LinkerScript; expressions become
// closures that are evaluated when addresses are assigned. Commands such as INPUT and ENTRY take effect at once.

#include "ScriptParser.h"
#include "Arch.h"
#include "InputFiles.h"
#include "Layout.h"
#include "LinkerScript.h"
#include "Names.h"
#include "ScriptLexer.h"
#include <algorithm>
#include <bit>
#include <charconv>
#include <span>
#include <utility>

using namespace yauld;

namespace {
// Gives a variable another value until the end of the scope.
template <class T> struct SaveAndRestore {
  T &var;
  T old;
  SaveAndRestore(T &var, T value) : var(var), old(std::exchange(var, std::move(value))) {}
  ~SaveAndRestore() { var = std::move(old); }
};

class ScriptParser : ScriptLexer {
public:
  ScriptParser(Ctx &ctx, string_view path, const Mapped &file)
      : ScriptLexer(ctx, path, {(const char *)file.data, file.size}), script(*ctx.script) {}
  ScriptParser(Ctx &ctx, string_view text) : ScriptLexer(ctx, "--defsym", text), script(*ctx.script) {}
  void readLinkerScript(const Arg &arg);
  void readDefsym();
  void readDynamicList();
  void readVersionScript();

private:
  // Version scripts
  VersionDef readSymbols();
  void readExtern(std::vector<SymbolPattern> &patterns);
  void readVersions();

  // Commands. A Statement reads one whose first token has been read.
  using Statement = void (ScriptParser::*)(string_view tok);
  void readStatements(Statement read);
  void readStatement(string_view tok);
  void readInclude(Statement read);
  void readInput();
  void addFile(string_view name);
  void readOutputFormat();
  void readTarget();

  // Assignments and expressions
  Assignment *readAssignment(string_view tok);
  Assignment *readProvide(bool provide, bool hidden);
  Assignment *readSymbolAssignment(string_view name);
  Expr readExpr();
  Expr readBinary(Expr left, int minPrecedence);
  Expr readPrimary();
  Expr readParenExpr();
  Expr readAssert();
  Expr combine(string_view op, Expr left, Expr right);

  // SECTIONS and what is like it
  void readSections();
  void readInsertion(std::span<Command> commands);
  void readOverwrites();
  void readNoCrossRefs(bool toFirst);
  void readSectionsStatement(string_view tok);
  void readOverlay();

  // Output sections
  OutputDesc *addOutput(string_view name);
  OutputDesc *readOutput(string_view name);
  void readOutputStatement(string_view tok);
  void readAddressAndType();
  bool readType();
  void readPhdrNames();
  std::array<u8, 4> readFiller();
  DataCommand *readData(string_view tok);

  // Descriptions of input sections
  InputDesc *readInputDesc(string_view tok);
  void readInputFlags(InputDesc &in);
  void readPatterns(InputDesc &in);
  NamePattern parsePattern(string_view tok, bool isSectionName);
  SortBy peekSort();
  SortBy readSort();

  // PHDRS and MEMORY
  void readPhdrs();
  u32 readPhdrType();
  void readMemory();
  void readRegion(string_view name);
  void readAttributes(MemoryRegion &region);
  void readRegionAlias();

  string_view readName() { return unquote(next()); }
  string_view readParenName();
  string_view savedLocation() const { return save(location()); }

  LinkerScript &script;
  // What INPUT adds has the state of the script.
  Arg input;
  // The files that INCLUDE is reading
  std::vector<string_view> activeFiles;
  // The symbol of the PROVIDE whose value is being read
  std::optional<string_view> activeProvide;
  // The output section whose braces are being read
  OutputDesc *output = nullptr;
};
} // namespace

// Version scripts and dynamic lists

// extern "C++" { ns::*; "f(int, double)"; }
void ScriptParser::readExtern(std::vector<SymbolPattern> &patterns) {
  string_view tok = next();
  const bool isCpp = tok == "\"C++\"";
  if (!isCpp && tok != "\"C\"")
    setError("Unknown language");
  expect("{");
  while (until("}", tok)) {
    const bool isQuoted = tok[0] == '"';
    patterns.emplace_back(unquote(tok), isCpp, /*mayBeGlob=*/!isQuoted);
    // The last semicolon is optional.
    if (consume("}"))
      return;
    expect(";");
  }
}

// { global: foo; bar; local: *; }, after the first brace
VersionDef ScriptParser::readSymbols() {
  VersionDef def;
  std::vector<SymbolPattern> *patterns = &def.globals;
  string_view tok;
  while (until("}", tok)) {
    while ((tok == "local" || tok == "global") && consume(":")) {
      patterns = tok == "local" ? &def.locals : &def.globals;
      if (!until("}", tok))
        return def;
    }
    if (tok == "extern")
      readExtern(*patterns);
    else
      patterns->emplace_back(unquote(tok), /*isCpp=*/false, /*mayBeGlob=*/true);
    expect(";");
  }
  return def;
}

void ScriptParser::readDynamicList() {
  state = Version;
  expect("{");
  const VersionDef def = readSymbols();
  expect(";");
  const string_view tok = peek();
  if (!tok.empty())
    setError("EOF expected, but got " + str(tok));
  else if (!def.locals.empty())
    setError("\"local:\" scope not supported in --dynamic-list");
  else
    ctx.arg.dynamicList.insert(ctx.arg.dynamicList.end(), def.globals.begin(), def.globals.end());
}

void ScriptParser::readVersions() {
  SaveAndRestore saved(state, Version);
  std::vector<VersionDef> &defs = ctx.arg.versions;
  if (consume("{")) {
    // Without a name, there is no version. This only says which symbols are local.
    const VersionDef def = readSymbols();
    std::vector<SymbolPattern> &locals = defs[VER_NDX_LOCAL].locals;
    std::vector<SymbolPattern> &globals = defs[VER_NDX_GLOBAL].globals;
    locals.insert(locals.end(), def.locals.begin(), def.locals.end());
    globals.insert(globals.end(), def.globals.begin(), def.globals.end());
    expect(";");
    return;
  }

  if (atEnd())
    setError("unexpected EOF");
  while (peek() != "}" && !atEnd()) {
    const string_view name = next();
    if (name == "{") {
      setError("anonymous version definition is used in combination with other version definitions");
      return;
    }
    expect("{");
    defs.push_back(readSymbols());
    defs.back().name = name;
    // The name of a parent has no effect.
    if (next() != ";")
      expect(";");
  }
}

void ScriptParser::readVersionScript() {
  readVersions();
  const string_view tok = peek();
  if (!tok.empty())
    setError("EOF expected, but got " + str(tok));
}

// Commands

void ScriptParser::readStatements(Statement read) {
  while (!atEnd()) {
    const string_view tok = next();
    if (!atEnd())
      (this->*read)(tok);
  }
}

void ScriptParser::readLinkerScript(const Arg &arg) {
  input = {.name = "", .state = arg.state, .inLib = arg.inLib, .group = arg.group};
  activeFiles.push_back(cur.path);
  readStatements(&ScriptParser::readStatement);
  if (input.state.isBinary != arg.state.isBinary)
    unsupported(ctx, str(cur.path) + ": TARGET for files that the script does not name");
}

void ScriptParser::readStatement(string_view tok) {
  if (tok == ";")
    return;
  if (tok == "ENTRY") {
    // -e takes precedence.
    const string_view name = readParenName();
    if (ctx.arg.entry.empty())
      ctx.arg.entry = name;
  } else if (tok == "OUTPUT") {
    // -o takes precedence.
    const string_view name = readParenName();
    if (ctx.arg.output.empty())
      ctx.arg.output = name;
  } else if (tok == "EXTERN") {
    expect("(");
    while (until(")", tok))
      ctx.arg.undefined.push_back(str(unquote(tok)));
  } else if (tok == "GROUP") {
    // Inside --start-group, it is part of that group.
    SaveAndRestore saved(input.group, input.group ? input.group : ++ctx.arg.numGroups);
    readInput();
  } else if (tok == "INCLUDE") {
    readInclude(&ScriptParser::readStatement);
  } else if (tok == "INPUT") {
    readInput();
  } else if (tok == "OUTPUT_ARCH") {
    // This has no effect.
    expect("(");
    while (until(")", tok))
      ;
  } else if (tok == "OUTPUT_FORMAT") {
    readOutputFormat();
  } else if (tok == "SEARCH_DIR") {
    const string_view dir = readParenName();
    if (!ctx.arg.nostdlib)
      ctx.arg.searchPaths.push_back(str(dir));
  } else if (tok == "TARGET") {
    readTarget();
  } else if (tok == "VERSION") {
    expect("{");
    readVersions();
    expect("}");
  } else if (tok == "SECTIONS") {
    readSections();
  } else if (tok == "MEMORY") {
    readMemory();
  } else if (tok == "PHDRS") {
    readPhdrs();
  } else if (tok == "REGION_ALIAS") {
    readRegionAlias();
  } else if (tok == "OVERWRITE_SECTIONS") {
    readOverwrites();
  } else if (tok == "NOCROSSREFS" || tok == "NOCROSSREFS_TO") {
    readNoCrossRefs(/*toFirst=*/tok == "NOCROSSREFS_TO");
  } else if (Assignment *assignment = readAssignment(tok)) {
    script.commands.push_back(assignment);
  } else {
    setError("unknown directive: " + str(tok));
  }
}

// INCLUDE: reads the statements of another file as if they were here.
void ScriptParser::readInclude(Statement read) {
  const string_view name = readName();
  if (std::count(activeFiles.begin(), activeFiles.end(), name)) {
    setError("there is a cycle in linker script INCLUDEs");
    return;
  }
  const string path = findScript(ctx, str(name));
  if (path.empty()) {
    setError("cannot find linker script " + str(name));
    return;
  }
  Mapped file{path};
  if (!mapInput(ctx, file))
    return;

  activeFiles.push_back(name);
  const string_view data{(const char *)file.data, file.size};
  SaveAndRestore savedBuffer(cur, Buffer{save(path), data, data});
  readStatements(read);
  eof = false;
  activeFiles.pop_back();
}

void ScriptParser::readInput() {
  expect("(");
  string_view tok;
  while (until(")", tok)) {
    if (tok != "AS_NEEDED") {
      addFile(unquote(tok));
      continue;
    }
    SaveAndRestore saved(input.state.asNeeded, true);
    expect("(");
    while (until(")", tok))
      addFile(unquote(tok));
  }
}

// lld: ScriptParser::addFile
void ScriptParser::addFile(string_view name) {
  Arg file = input;
  file.name = name;
  const string scriptPath = str(cur.path);
  const string &sysroot = ctx.arg.sysroot;
  if (name.starts_with('=')) {
    // The rest is a path in the sysroot.
    file.name = name.substr(1);
    if (!sysroot.empty())
      file.name = sysroot + "/" + file.name;
  } else if (name.starts_with('/') && isUnder(scriptPath, sysroot)) {
    file.name = sysroot + file.name;
    if (!fileExists(file.name)) {
      setError("cannot find " + str(name) + " inside " + sysroot);
      return;
    }
  } else if (name.starts_with("-l")) {
    file.name = name.substr(2);
    file.kind = Arg::Library;
  } else if (!name.starts_with('/')) {
    // Look next to the script, in the current directory, and then in the directories for libraries.
    const size_t slash = scriptPath.rfind('/');
    const string nextToScript = slash == string::npos ? "" : scriptPath.substr(0, slash + 1) + file.name;
    if (fileExists(nextToScript)) {
      file.name = nextToScript;
    } else if (!fileExists(file.name)) {
      file.kind = Arg::Library;
      file.name = ":" + file.name;
      if (findLibrary(ctx, file).empty()) {
        setError("unable to find " + str(name));
        return;
      }
    }
  }
  addInput(ctx, file);
}

// OUTPUT_FORMAT(default) or OUTPUT_FORMAT(default, big endian, little endian)
void ScriptParser::readOutputFormat() {
  expect("(");
  string_view name = readName();
  if (!consume(")")) {
    expect(",");
    const string_view bigEndian = readName();
    expect(",");
    const string_view littleEndian = readName();
    consume(")");
    // -EB and -EL choose.
    if (ctx.arg.bigEndian)
      name = bigEndian;
    else if (ctx.arg.littleEndian)
      name = littleEndian;
  }
  // The first one counts.
  if (!ctx.arg.bfdName.empty())
    return;
  ctx.arg.bfdName = name;
  if (name == "binary") {
    ctx.arg.oformatBinary = true;
    return;
  }

  constexpr string_view freebsdSuffix = "-freebsd";
  if (name.ends_with(freebsdSuffix)) {
    name.remove_suffix(freebsdSuffix.size());
    ctx.osabi = ELFOSABI_FREEBSD;
  }
  // The names that lld knows besides those of Arch::outputFormats. (lld: parseBfdName)
  constexpr string_view otherFormats =
      " elf32-i386 elf32-avr elf32-iamcu elf32-littlearm elf32-bigarm elf32-x86-64 elf64-bigaarch64 "
      "elf32-powerpc elf32-powerpcle elf64-powerpc elf64-powerpcle elf32-tradbigmips elf32-bigmips elf32-ntradbigmips "
      "elf32-tradlittlemips elf32-ntradlittlemips elf64-tradbigmips elf64-tradlittlemips elf32-littleriscv "
      "elf64-sparc elf32-msp430 elf32-loongarch elf64-loongarch elf64-s390 elf32-hexagon "
      "elf32-littlehexagon ";
  if (const Arch *arch = findArchOfFormat(name))
    ctx.arch = arch;
  else if (otherFormats.find(" " + str(name) + " ") != string_view::npos)
    unsupported(ctx, "OUTPUT_FORMAT(" + ctx.arg.bfdName + ")");
  else
    setError("unknown output format name: " + ctx.arg.bfdName);
}

// The same as --format
void ScriptParser::readTarget() {
  const string_view name = readParenName();
  input.state.isBinary = name == "binary";
  if (name != "binary" && !name.starts_with("elf"))
    setError("unknown target: " + str(name));
}

// Assignments and expressions

void ScriptParser::readDefsym() {
  if (ctx.e.count)
    return;
  state = Expression;
  const string_view name = readName();
  expect("=");
  const Expr value = readExpr();
  if (!atEnd())
    setError("EOF expected, but got " + str(next()));
  script.commands.push_back(new Assignment{.name = name, .expr = value, .order = 0, .loc = cur.path, .text = {}});
}

// Replaces each sequence of white space with one space, for the map file.
static string_view squeezeSpaces(string_view s) {
  string result;
  for (char c : s) {
    if (!isspace((unsigned char)c))
      result += c;
    else if (result.empty() || result.back() != ' ')
      result += ' ';
  }
  return save(result);
}

static bool isAssignment(string_view op) {
  if (op == "=" || op == "<<=" || op == ">>=")
    return true;
  return op.size() == 2 && op[1] == '=' && strchr("+-*/&^|", op[0]);
}

// Returns null if the statement is something else.
Assignment *ScriptParser::readAssignment(string_view tok) {
  if (tok == "ASSERT") {
    const Expr check = readAssert();
    return new Assignment{.name = ".", .expr = check, .order = 0, .loc = savedLocation(), .text = {}};
  }

  const char *textBegin = cur.prevTok.data();
  const bool seenRelroEnd = script.seenRelroEnd;
  Assignment *assignment = nullptr;
  const string_view op = peek();
  if (op.starts_with("=") || isAssignment(op)) {
    // No space needs to follow the operator.
    SaveAndRestore saved(state, Expression);
    assignment = readSymbolAssignment(unquote(tok));
  } else if (tok == "PROVIDE" || tok == "HIDDEN" || tok == "PROVIDE_HIDDEN") {
    SaveAndRestore saved(state, Expression);
    assignment = readProvide(/*provide=*/tok != "HIDDEN", /*hidden=*/tok != "PROVIDE");
  }
  if (!assignment)
    return nullptr;

  assignment->isRelroEnd = script.seenRelroEnd && !seenRelroEnd;
  const string_view after = peek().empty() ? cur.rest : peek();
  assignment->text = squeezeSpaces({textBegin, size_t(after.data() - textBegin)});
  expect(";");
  return assignment;
}

Assignment *ScriptParser::readProvide(bool provide, bool hidden) {
  expect("(");
  const string_view name = readName();
  if (peek() != "=") {
    setError("= expected, but got " + str(next()));
    return nullptr;
  }
  SaveAndRestore saved(activeProvide, provide ? std::optional(name) : activeProvide);
  Assignment *assignment = readSymbolAssignment(name);
  assignment->provide = provide;
  assignment->hidden = hidden;
  expect(")");
  return assignment;
}

// Reads the rest of an assignment to a symbol, which may be a compound one.
Assignment *ScriptParser::readSymbolAssignment(string_view name) {
  Ctx &ctx = this->ctx;
  const string_view op = next();
  if (!isAssignment(op))
    setError("= expected, but got " + str(op));
  Expr value = readExpr();
  if (op != "=") {
    Expr old = [&ctx, name, loc = savedLocation()] { return symbolValue(ctx, name, loc); };
    // Unlike those of a & b, the operands may both be relative.
    if (strchr("&^|", op[0])) {
      old = [&ctx, old] { return valueOf(ctx, old()); };
      value = [&ctx, value] { return valueOf(ctx, value()); };
    }
    value = combine(op.substr(0, op.size() - 1), old, value);
  }
  const u32 order = script.numOrdered++;
  return new Assignment{.name = name, .expr = value, .order = order, .loc = savedLocation(), .text = {}};
}

Expr ScriptParser::readExpr() {
  if (atEnd())
    return [] { return 0; };
  SaveAndRestore saved(state, Expression);
  return readBinary(readPrimary(), 0);
}

// Returns the value of a name in a table.
template <class T, size_t N>
static std::optional<T> lookUp(const std::pair<string_view, T> (&table)[N], string_view key) {
  for (const auto &[name, value] : table)
    if (name == key)
      return value;
  return {};
}

// Returns -1 if it is no binary operator. (lld: precedence)
static int precedenceOf(string_view op) {
  static constexpr std::pair<string_view, int> table[] = {
      {"*", 11}, {"/", 11}, {"%", 11}, {"+", 10}, {"-", 10}, {"<<", 9}, {">>", 9}, {"<", 8},  {"<=", 8}, {">", 8},
      {">=", 8}, {"==", 7}, {"!=", 7}, {"&", 6},  {"^", 5},  {"|", 4},  {"&&", 3}, {"||", 2}, {"?", 1}};
  return lookUp(table, op).value_or(-1);
}

// Reads the rest of an expression that starts with `left`. (lld: ScriptParser::readExpr1)
Expr ScriptParser::readBinary(Expr left, int minPrecedence) {
  while (!atEnd()) {
    const string_view op = peek();
    const int precedence = precedenceOf(op);
    if (precedence < minPrecedence)
      break;
    next();
    if (op == "?") {
      const Expr ifTrue = readExpr();
      expect(":");
      const Expr ifFalse = readExpr();
      return [=, &ctx = ctx] { return valueOf(ctx, left()) ? ifTrue() : ifFalse(); };
    }
    // Operators that bind more tightly belong to the right operand.
    Expr right = readPrimary();
    while (!atEnd() && precedenceOf(peek()) > precedence)
      right = readBinary(right, precedenceOf(peek()));
    left = combine(op, left, right);
  }
  return left;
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
  return a.withOffset(offsetIn(ctx, a) + valueOf(ctx, b), a.forceAbsolute);
}

static ExprValue subtract(Ctx &ctx, const ExprValue &a, const ExprValue &b) {
  if (!a.isAbsolute() && !b.isAbsolute())
    return valueOf(ctx, a) - valueOf(ctx, b);
  return a.withOffset(offsetIn(ctx, a) - valueOf(ctx, b), /*isForcedAbsolute=*/false);
}

static ExprValue combineBits(Ctx &ctx, char op, ExprValue a, ExprValue b) {
  moveAbsoluteRight(ctx, a, b);
  const u64 left = valueOf(ctx, a);
  const u64 right = valueOf(ctx, b);
  u64 value;
  if (op == '&')
    value = left & right;
  else if (op == '^')
    value = left ^ right;
  else
    value = left | right;
  const u64 secAddr = left - offsetIn(ctx, a);
  return a.withOffset(value - secAddr, a.forceAbsolute);
}

static u64 divide(Ctx &ctx, const Expr &left, const Expr &right, string_view loc) {
  const u64 divisor = valueOf(ctx, right());
  if (divisor)
    return valueOf(ctx, left()) / divisor;
  error(ctx, str(loc) + ": division by zero");
  return 0;
}

static u64 modulo(Ctx &ctx, const Expr &left, const Expr &right, string_view loc) {
  const u64 divisor = valueOf(ctx, right());
  if (divisor)
    return valueOf(ctx, left()) % divisor;
  error(ctx, str(loc) + ": modulo by zero");
  return 0;
}

// lld: ScriptParser::combine
Expr ScriptParser::combine(string_view op, Expr left, Expr right) {
  Ctx &ctx = this->ctx;
  if (op == "+")
    return [=, &ctx] { return add(ctx, left(), right()); };
  if (op == "-")
    return [=, &ctx] { return subtract(ctx, left(), right()); };
  if (op == "&" || op == "^" || op == "|")
    return [=, &ctx, op = op[0]] { return combineBits(ctx, op, left(), right()); };
  if (op == "/")
    return [=, &ctx, loc = savedLocation()] { return divide(ctx, left, right, loc); };
  if (op == "%")
    return [=, &ctx, loc = savedLocation()] { return modulo(ctx, left, right, loc); };
  if (op == "||")
    return [=, &ctx] { return valueOf(ctx, left()) || valueOf(ctx, right()); };
  if (op == "&&")
    return [=, &ctx] { return valueOf(ctx, left()) && valueOf(ctx, right()); };

  // The other operators have no special rules.
  using Function = u64 (*)(u64, u64);
  static constexpr std::pair<string_view, Function> functions[] = {
      {"*", [](u64 a, u64 b) { return a * b; }},
      {"<<", [](u64 a, u64 b) { return a << b % 64; }},
      {">>", [](u64 a, u64 b) { return a >> b % 64; }},
      {"<", [](u64 a, u64 b) { return u64(a < b); }},
      {">", [](u64 a, u64 b) { return u64(a > b); }},
      {"<=", [](u64 a, u64 b) { return u64(a <= b); }},
      {">=", [](u64 a, u64 b) { return u64(a >= b); }},
      {"==", [](u64 a, u64 b) { return u64(a == b); }},
      {"!=", [](u64 a, u64 b) { return u64(a != b); }},
      {"MAX", [](u64 a, u64 b) { return std::max(a, b); }},
      {"MIN", [](u64 a, u64 b) { return std::min(a, b); }},
  };
  const Function function = *lookUp(functions, op);
  return [=, &ctx] { return function(valueOf(ctx, left()), valueOf(ctx, right())); };
}

Expr ScriptParser::readParenExpr() {
  expect("(");
  const Expr expr = readExpr();
  expect(")");
  return expr;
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

// ASSERT(expr, "message") has the value of `.`.
Expr ScriptParser::readAssert() {
  expect("(");
  const Expr condition = readExpr();
  expect(",");
  const string_view message = readName();
  expect(")");
  return [=, &ctx = ctx] {
    if (!valueOf(ctx, condition()))
      ctx.script->recordedErrors.push_back(str(message));
    return ctx.script->dot;
  };
}

// 0x10, 10H, 16, 1K or 1M
static std::optional<u64> parseInt(string_view s) {
  if (s.empty())
    return {};
  int base = 10;
  int shift = 0;
  if (s.starts_with("0x") || s.starts_with("0X")) {
    base = 16;
    s.remove_prefix(2);
  } else if (s.back() == 'h' || s.back() == 'H') {
    base = 16;
    s.remove_suffix(1);
  } else if (s.back() == 'k' || s.back() == 'K') {
    shift = 10;
    s.remove_suffix(1);
  } else if (s.back() == 'm' || s.back() == 'M') {
    shift = 20;
    s.remove_suffix(1);
  }
  u64 value;
  const char *end = s.data() + s.size();
  const auto [parsed, problem] = std::from_chars(s.data(), end, value, base);
  if (problem != std::errc() || parsed != end)
    return {};
  return value << shift;
}

static bool isSymbolName(string_view s) {
  auto isNameChar = [](unsigned char c) { return isalnum(c) || c == '$' || c == '.' || c == '_'; };
  return !s.empty() && !isdigit((unsigned char)s[0]) && std::all_of(s.begin(), s.end(), isNameChar);
}

// Returns a section of the linker in an output section. As in lld, they exist even if they are not needed.
static const Sec *findUnneeded(Ctx &ctx, u32 cls) {
  for (int i = 0; i < numSynthetics; ++i) {
    const Sec &sec = synSec(ctx, Synthetic(i));
    if (sec.osec == cls && sec.type)
      return &sec;
  }
  return nullptr;
}

// Records an error if there is no output section with the class. (lld: checkIfExists)
static void checkSection(Ctx &ctx, u32 cls, string_view loc) {
  if (!ctx.script->hasAddresses || outOf(ctx, cls) || ctx.script->describedClasses.contains(cls) ||
      findUnneeded(ctx, cls))
    return;
  ctx.script->recordedErrors.push_back(str(loc) + ": undefined section " + str(className(ctx, cls)));
}

static u64 alignmentOf(Ctx &ctx, const Expr &expr, string_view loc) {
  const u64 align = std::max<u64>(valueOf(ctx, expr()), 1);
  if (std::has_single_bit(align))
    return align;
  error(ctx, str(loc) + ": alignment must be power of 2");
  return 1;
}

// lld: ScriptParser::readPrimary
Expr ScriptParser::readPrimary() {
  Ctx &ctx = this->ctx;
  if (peek() == "(")
    return readParenExpr();
  if (consume("~")) {
    const Expr operand = readPrimary();
    return [=, &ctx] { return ~valueOf(ctx, operand()); };
  }
  if (consume("!")) {
    const Expr operand = readPrimary();
    return [=, &ctx] { return u64(!valueOf(ctx, operand())); };
  }
  if (consume("-")) {
    const Expr operand = readPrimary();
    return [=, &ctx] { return -valueOf(ctx, operand()); };
  }
  if (consume("+"))
    return readPrimary();

  string_view tok = next();
  const string_view loc = savedLocation();
  if (tok == "ABSOLUTE") {
    const Expr expr = readParenExpr();
    return [=] {
      ExprValue value = expr();
      value.forceAbsolute = true;
      return value;
    };
  }
  if (tok == "ADDR") {
    const u32 cls = internClass(ctx, readParenName());
    script.usedClasses.insert(cls);
    return [=, &ctx] {
      checkSection(ctx, cls, loc);
      return ExprValue(cls, 0, loc);
    };
  }
  if (tok == "ALIGN") {
    expect("(");
    const Expr expr = readExpr();
    // With one operand, it aligns `.`.
    if (consume(")"))
      return [=, &ctx] { return alignTo(ctx.script->dot, alignmentOf(ctx, expr, loc)); };
    expect(",");
    const Expr align = readExpr();
    expect(")");
    return [=, &ctx] {
      ExprValue value = expr();
      value.align = alignmentOf(ctx, align, loc);
      return value;
    };
  }
  if (tok == "ALIGNOF") {
    const u32 cls = internClass(ctx, readParenName());
    return [=, &ctx] {
      checkSection(ctx, cls, loc);
      if (const OutSec *out = outOf(ctx, cls))
        return u64(out->align);
      const Sec *unneeded = findUnneeded(ctx, cls);
      return u64(1) << (unneeded ? unneeded->p2align : 0);
    };
  }
  if (tok == "ASSERT")
    return readAssert();
  if (tok == "CONSTANT") {
    const string_view name = readParenName();
    if (name != "COMMONPAGESIZE" && name != "MAXPAGESIZE")
      setError("unknown constant: " + str(name));
    // The sizes are not known yet.
    return [=, &ctx] {
      const u64 size = name == "MAXPAGESIZE" ? ctx.maxPageSize : ctx.commonPageSize;
      if (!size)
        error(ctx, str(loc) + ": unable to calculate page size");
      return size;
    };
  }
  if (tok == "DATA_SEGMENT_ALIGN") {
    expect("(");
    const Expr align = readExpr();
    expect(",");
    readExpr();
    expect(")");
    script.seenDataAlign = true;
    return [=, &ctx] { return alignTo(ctx.script->dot, std::max<u64>(valueOf(ctx, align()), 1)); };
  }
  if (tok == "DATA_SEGMENT_RELRO_END") {
    // This is the next page, whatever the operands are.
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
    const string_view name = readParenName();
    const u32 order = script.numOrdered++;
    return [=, &ctx] {
      const u32 id = findSymbol(ctx, name);
      if (!id || kindOf(ctx, id) != KDefined)
        return u64(0);
      // The definition of a script counts if it precedes this.
      const auto it = ctx.script->definedAt.find(id);
      return u64(it == ctx.script->definedAt.end() || it->second < order);
    };
  }
  if (tok == "LOADADDR") {
    const u32 cls = internClass(ctx, readParenName());
    script.usedClasses.insert(cls);
    return [=, &ctx] {
      checkSection(ctx, cls, loc);
      const OutSec *out = outOf(ctx, cls);
      return out ? loadAddress(ctx, *out) : 0;
    };
  }
  if (tok == "LOG2CEIL") {
    const Expr expr = readParenExpr();
    return [=, &ctx] {
      const u64 value = std::max<u64>(valueOf(ctx, expr()), 1);
      return u64(64 - std::countl_zero(value - 1));
    };
  }
  if (tok == "MAX" || tok == "MIN") {
    expect("(");
    const Expr left = readExpr();
    expect(",");
    const Expr right = readExpr();
    expect(")");
    return combine(tok, left, right);
  }
  if (tok == "ORIGIN" || tok == "LENGTH") {
    const string_view name = readParenName();
    if (const MemoryRegion *region = findRegion(ctx, name))
      return tok == "ORIGIN" ? region->origin : region->length;
    setError("memory region not defined: " + str(name));
    return [] { return 0; };
  }
  if (tok == "SEGMENT_START") {
    // This is the default, whatever the options say.
    expect("(");
    next();
    expect(",");
    const Expr expr = readExpr();
    expect(")");
    return expr;
  }
  if (tok == "SIZEOF") {
    const u32 cls = internClass(ctx, readParenName());
    return [=, &ctx] {
      const OutSec *out = outOf(ctx, cls);
      return out ? out->size : 0;
    };
  }
  if (tok == "SIZEOF_HEADERS")
    return [&ctx] { return ctx.headerSize; };

  if (tok != ".") {
    const std::optional<u64> number = parseInt(tok);
    if (number)
      return [value = *number] { return value; };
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
  const size_t first = script.commands.size();
  string_view tok;
  while (until("}", tok))
    readSectionsStatement(tok);
  const std::span<Command> commands = std::span(script.commands).subspan(first);
  if (!script.seenRelroEnd)
    forEachOf<OutputDesc>(commands, [](OutputDesc &out) { out.mayBeRelro = false; });
  if (!atEnd() && consume("INSERT"))
    readInsertion(commands);
  else
    script.hasSections = true;
}

// Reads what follows INSERT: AFTER .text
void ScriptParser::readInsertion(std::span<Command> commands) {
  Insertion insertion;
  insertion.isAfter = consume("AFTER");
  if (!insertion.isAfter && !consume("BEFORE"))
    setError("expected AFTER/BEFORE, but got '" + str(next()) + "'");
  insertion.where = readName();
  forEachOf<OutputDesc>(commands, [&](const OutputDesc &out) { insertion.names.push_back(out.name); });
  if (!insertion.names.empty())
    script.insertions.push_back(insertion);
}

void ScriptParser::readOverwrites() {
  expect("{");
  string_view tok;
  while (until("}", tok))
    script.overwrites.push_back(readOutput(tok));
}

void ScriptParser::readNoCrossRefs(bool toFirst) {
  expect("(");
  NoCrossRefs noCrossRefs;
  noCrossRefs.toFirst = toFirst;
  string_view tok;
  while (until(")", tok))
    noCrossRefs.names.push_back(unquote(tok));
  if (noCrossRefs.names.size() < 2)
    warn(ctx, location() + ": ignored with fewer than 2 output sections");
  else
    script.noCrossRefs.push_back(noCrossRefs);
}

void ScriptParser::readSectionsStatement(string_view tok) {
  if (tok == "OVERLAY")
    readOverlay();
  else if (tok == "CLASS")
    unsupported(ctx, str(cur.path) + ": linker script command CLASS");
  else if (tok == "INCLUDE")
    readInclude(&ScriptParser::readSectionsStatement);
  else if (Assignment *assignment = readAssignment(tok))
    script.commands.push_back(assignment);
  else
    script.commands.push_back(readOutput(tok));
}

OutputDesc *ScriptParser::addOutput(string_view name) {
  // A second description with the same name has a class of its own.
  int cls = internClass(ctx, name);
  const bool isNew = script.describedClasses.insert(cls).second;
  if (!isNew)
    cls = newClass(ctx, name);
  OutputDesc *out = new OutputDesc{};
  out->name = name;
  out->loc = savedLocation();
  out->cls = cls;
  return out;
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
  Expr lma;
  if (consume("AT"))
    lma = readParenExpr();

  expect("{");
  std::vector<OutputDesc *> outputs;
  while (!ctx.e.count && !consume("}")) {
    OutputDesc *out = addOutput(readName());
    out->inOverlay = true;
    expect("{");
    SaveAndRestore saved(output, out);
    string_view tok;
    while (until("}", tok))
      readOutputStatement(tok);
    readPhdrNames();
    out->addr = addr;
    out->lma = lma;
    lma = [&ctx, cls = out->cls] {
      const OutSec *previous = outOf(ctx, cls);
      return previous ? loadAddress(ctx, *previous) + previous->size : 0;
    };
    if (outputs.empty()) {
      // The others take its address, even if it is empty.
      out->startsOverlay = true;
      script.usedClasses.insert(out->cls);
      addr = [cls = out->cls] { return ExprValue(cls, 0, ""); };
    }
    outputs.push_back(out);
    script.commands.push_back(out);
  }

  if (consume(">")) {
    const string_view regionName = readName();
    for (OutputDesc *out : outputs)
      out->regionName = regionName;
  }
  if (noCrossRefs) {
    std::vector<string_view> &names = script.noCrossRefs.emplace_back().names;
    for (const OutputDesc *out : outputs)
      names.push_back(out->name);
  }

  // `.` moves to the end of the largest section.
  const Expr end = [=, &ctx] {
    if (!addr)
      return ctx.script->dot;
    u64 maxSize = 0;
    for (const OutputDesc *desc : outputs)
      if (const OutSec *out = outOf(ctx, desc->cls))
        maxSize = std::max(maxSize, out->size);
    return valueOf(ctx, addr()) + maxSize;
  };
  script.commands.push_back(new Assignment{.name = ".", .expr = end, .order = 0, .loc = savedLocation(), .text = {}});
}

// (NOLOAD), (COPY), (INFO), (OVERLAY) or (TYPE=SHT_NOTE), after the parenthesis. Returns false if it is something else.
bool ScriptParser::readType() {
  static constexpr std::pair<string_view, u32> types[] = {
      {"SHT_PROGBITS", SHT_PROGBITS},     {"SHT_NOTE", SHT_NOTE},
      {"SHT_NOBITS", SHT_NOBITS},         {"SHT_INIT_ARRAY", SHT_INIT_ARRAY},
      {"SHT_FINI_ARRAY", SHT_FINI_ARRAY}, {"SHT_PREINIT_ARRAY", SHT_PREINIT_ARRAY},
  };
  if (consume("NOLOAD")) {
    output->type = SHT_NOBITS;
  } else if (consume("COPY") || consume("INFO") || consume("OVERLAY")) {
    output->nonAlloc = true;
  } else if (consume("TYPE")) {
    expect("=");
    const string_view name = peek();
    output->type = lookUp(types, name);
    if (output->type)
      next();
    else if (name.starts_with("SHT_"))
      setError("unknown section type " + str(name));
    else
      output->type = valueOf(ctx, readExpr()());
  } else {
    return false;
  }
  expect(")");
  return true;
}

// .foo ADDR (TYPE) :, after the name. A parenthesis starts either of them.
void ScriptParser::readAddressAndType() {
  SaveAndRestore saved(state, state);
  if (consume("(")) {
    // For TYPE=<value> without spaces
    state = Expression;
    if (readType())
      return;
    output->addr = readExpr();
    expect(")");
    state = saved.old;
  } else {
    output->addr = readExpr();
  }
  if (consume("(")) {
    state = Expression;
    const string_view tok = peek();
    if (!readType())
      setError("unknown section directive: " + str(tok));
  }
}

// lld: ScriptParser::readOutputSectionDescription
OutputDesc *ScriptParser::readOutput(string_view name) {
  Ctx &ctx = this->ctx;
  OutputDesc *out = addOutput(unquote(name));
  SaveAndRestore saved(output, out);
  out->mayBeRelro = script.seenDataAlign && !script.seenRelroEnd;
  const size_t numReferenced = script.referencedSymbols.size();
  if (peek() != ":")
    readAddressAndType();
  expect(":");

  const string_view loc = savedLocation();
  auto readAlignment = [&]() -> Expr {
    return [&ctx, expr = readParenExpr(), loc] { return alignmentOf(ctx, expr, loc); };
  };
  if (consume("AT"))
    out->lma = readParenExpr();
  if (consume("ALIGN"))
    out->align = readAlignment();
  if (consume("SUBALIGN"))
    out->subalign = readAlignment();
  if (consume("ONLY_IF_RO"))
    out->when = OutputDesc::IfReadOnly;
  if (consume("ONLY_IF_RW"))
    out->when = OutputDesc::IfWritable;

  expect("{");
  string_view tok;
  while (until("}", tok))
    readOutputStatement(tok);

  if (consume(">"))
    out->regionName = readName();
  if (consume("AT")) {
    expect(">");
    out->lmaRegionName = readName();
    if (out->lma)
      error(ctx, "section can't have both LMA and a load region");
  }
  readPhdrNames();
  if (peek().starts_with("=")) {
    // No space needs to follow the operator.
    state = Expression;
    consume("=");
    out->filler = readFiller();
    state = Script;
  }
  consume(",");
  out->usesSymbols = script.referencedSymbols.size() > numReferenced;
  return out;
}

// :text :data
void ScriptParser::readPhdrNames() {
  while (!ctx.e.count && peek().starts_with(":")) {
    const string_view tok = next();
    // A space may follow the colon.
    output->phdrs.push_back(tok.size() == 1 ? readName() : tok.substr(1));
  }
}

// PHDRS

void ScriptParser::readPhdrs() {
  expect("{");
  string_view tok;
  while (until("}", tok)) {
    PhdrDesc phdr{tok, readPhdrType()};
    while (!ctx.e.count && !consume(";")) {
      if (consume("FILEHDR"))
        phdr.hasFileHeader = true;
      else if (consume("PHDRS"))
        phdr.hasPhdrs = true;
      else if (consume("AT"))
        phdr.lma = readParenExpr();
      else if (consume("FLAGS"))
        phdr.flags = valueOf(ctx, readParenExpr()());
      else
        setError("unexpected header attribute: " + str(next()));
    }
    script.phdrs.push_back(phdr);
  }
}

// Reads the type of a segment, a name or a number.
u32 ScriptParser::readPhdrType() {
  static constexpr std::pair<string_view, u32> types[] = {
      {"PT_NULL", PT_NULL},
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
      {"PT_OPENBSD_MUTABLE", PT_OPENBSD_MUTABLE},
      {"PT_OPENBSD_RANDOMIZE", PT_OPENBSD_RANDOMIZE},
      {"PT_OPENBSD_WXNEEDED", PT_OPENBSD_WXNEEDED},
      {"PT_OPENBSD_SYSCALLS", PT_OPENBSD_SYSCALLS},
      {"PT_OPENBSD_BOOTDATA", PT_OPENBSD_BOOTDATA},
  };
  const string_view tok = next();
  if (const std::optional<u64> number = parseInt(tok))
    return *number;
  if (const std::optional<u32> type = lookUp(types, tok))
    return *type;
  setError("invalid program header type: " + str(tok));
  return PT_NULL;
}

// MEMORY

void ScriptParser::readMemory() {
  expect("{");
  string_view tok;
  while (until("}", tok))
    readRegion(tok);
}

// Reads a memory region, or INCLUDE, in MEMORY.
void ScriptParser::readRegion(string_view name) {
  if (name == "INCLUDE") {
    readInclude(&ScriptParser::readRegion);
    return;
  }
  MemoryRegion *region = new MemoryRegion{.name = name};
  if (consume("(")) {
    readAttributes(*region);
    expect(")");
  }

  // The keyword has two short forms.
  auto readValue = [&](const char *keyword, const char *shorter, const char *shortest) -> Expr {
    if (!consume(keyword) && !consume(shorter) && !consume(shortest)) {
      setError("expected one of: " + str(keyword) + ", " + shorter + ", or " + shortest);
      return [] { return 0; };
    }
    expect("=");
    return readExpr();
  };
  expect(":");
  region->origin = readValue("ORIGIN", "org", "o");
  expect(",");
  region->length = readValue("LENGTH", "len", "l");
  if (findRegion(ctx, name))
    setError("region '" + str(name) + "' already defined");
  script.regions.push_back({name, region});
}

// (rwx!a): the flags of the sections that may be in the region without its name
void ScriptParser::readAttributes(MemoryRegion &region) {
  MemoryRegion::Attributes *attributes = &region.allowed;
  for (char c : next()) {
    switch (tolower(c)) {
    case '!':
      attributes = attributes == &region.allowed ? &region.forbidden : &region.allowed;
      break;
    case 'w':
      attributes->set |= SHF_WRITE;
      break;
    case 'x':
      attributes->set |= SHF_EXECINSTR;
      break;
    case 'a':
      attributes->set |= SHF_ALLOC;
      break;
    case 'r':
      attributes->clear |= SHF_WRITE;
      break;
    default:
      setError("invalid memory region attribute");
    }
  }
}

void ScriptParser::readRegionAlias() {
  expect("(");
  const string_view alias = readName();
  expect(",");
  const string_view name = readName();
  expect(")");
  if (findRegion(ctx, alias))
    setError("redefinition of memory region '" + str(alias) + "'");
  MemoryRegion *region = findRegion(ctx, name);
  if (!region)
    setError("memory region '" + str(name) + "' is not defined");
  script.regions.push_back({alias, region});
}

// Reads a statement in the braces of an output section.
void ScriptParser::readOutputStatement(string_view tok) {
  auto &commands = output->commands;
  if (tok == ";" || tok == "CONSTRUCTORS")
    return;
  if (Assignment *assignment = readAssignment(tok)) {
    commands.push_back(assignment);
  } else if (DataCommand *data = readData(tok)) {
    commands.push_back(data);
  } else if (tok == "FILL") {
    // As in lld, this is the same as =fillexp.
    if (peek() != "(")
      setError("( expected, but got " + str(peek()));
    output->filler = readFiller();
  } else if (tok == "SORT") {
    expect("(");
    expect("CONSTRUCTORS");
    expect(")");
  } else if (tok == "INCLUDE") {
    readInclude(&ScriptParser::readOutputStatement);
  } else if (tok == "(" || tok == ")") {
    setError("expected filename pattern");
  } else if (peek() == "(") {
    commands.push_back(readInputDesc(tok));
  } else {
    // All sections of a file
    InputDesc *in = new InputDesc{.file = parsePattern(tok, /*isSectionName=*/false)};
    in->patterns.push_back({{}, {parsePattern("*", /*isSectionName=*/true)}});
    commands.push_back(in);
  }
}

// The number is big-endian. One with an operator needs parentheses.
std::array<u8, 4> ScriptParser::readFiller() {
  const u64 value = valueOf(ctx, readPrimary()());
  if (value > UINT32_MAX)
    setError("filler expression result does not fit 32-bit: " + hex(value));
  return {u8(value >> 24), u8(value >> 16), u8(value >> 8), u8(value)};
}

// Returns null if the statement is something else.
DataCommand *ScriptParser::readData(string_view tok) {
  static constexpr std::pair<string_view, u32> sizes[] = {{"BYTE", 1}, {"SHORT", 2}, {"LONG", 4}, {"QUAD", 8}};
  const std::optional<u32> size = lookUp(sizes, tok);
  if (!size)
    return nullptr;
  const char *textBegin = cur.prevTok.data();
  const Expr value = readParenExpr();
  const string_view text = squeezeSpaces({textBegin, size_t(cur.rest.data() - textBegin)});
  return new DataCommand{.expr = value, .size = *size, .text = text};
}

// Names of files in quotes are no patterns.
NamePattern ScriptParser::parsePattern(string_view tok, bool isSectionName) {
  const bool isQuoted = tok.size() > 1 && tok.front() == '"' && tok.back() == '"';
  if (!isSectionName && isQuoted)
    return {.text = unquote(tok), .isExact = true, .glob = {}};
  NamePattern pattern{.text = tok, .isExact = false, .glob = {}};
  const string problem = pattern.glob.parse(tok);
  if (!problem.empty())
    error(ctx, problem + ": " + str(tok));
  return pattern;
}

SortBy ScriptParser::peekSort() {
  static constexpr std::pair<string_view, SortBy> table[] = {
      {"REVERSE", SortBy::Reverse},
      {"SORT", SortBy::Name},
      {"SORT_BY_NAME", SortBy::Name},
      {"SORT_BY_ALIGNMENT", SortBy::Alignment},
      {"SORT_BY_INIT_PRIORITY", SortBy::Priority},
      {"SORT_NONE", SortBy::None},
  };
  return lookUp(table, peek()).value_or(SortBy::Default);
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
      {"SHF_WRITE", SHF_WRITE},
      {"SHF_ALLOC", SHF_ALLOC},
      {"SHF_EXECINSTR", SHF_EXECINSTR},
      {"SHF_MERGE", SHF_MERGE},
      {"SHF_STRINGS", SHF_STRINGS},
      {"SHF_INFO_LINK", SHF_INFO_LINK},
      {"SHF_LINK_ORDER", SHF_LINK_ORDER},
      {"SHF_OS_NONCONFORMING", SHF_OS_NONCONFORMING},
      {"SHF_GROUP", SHF_GROUP},
      {"SHF_TLS", SHF_TLS},
      {"SHF_COMPRESSED", SHF_COMPRESSED},
      {"SHF_EXCLUDE", SHF_EXCLUDE},
      {"SHF_ARM_PURECODE", SHF_ARM_PURECODE},
      {"SHF_AARCH64_PURECODE", SHF_AARCH64_PURECODE},
  };
  expect("(");
  while (!ctx.e.count) {
    string_view tok = readName();
    const bool isNegated = tok.starts_with("!");
    if (isNegated)
      tok.remove_prefix(1);
    std::optional<u64> flag = parseInt(tok);
    if (!flag)
      flag = lookUp(flags, tok);
    if (!flag)
      setError("unrecognised flag: " + str(tok));
    else if (isNegated)
      in.withoutFlags |= *flag;
    else
      in.withFlags |= *flag;

    if (consume(")"))
      break;
    if (!consume("&")) {
      next();
      setError("expected & or )");
    }
  }
}

// EXCLUDE_FILE(a.o) .foo .bar EXCLUDE_FILE(b.o) .baz, up to a parenthesis or SORT*
// (lld: ScriptParser::readInputSectionsList)
void ScriptParser::readPatterns(InputDesc &in) {
  while (!ctx.e.count && peek() != ")") {
    SectionPattern pattern;
    string_view tok;
    if (consume("EXCLUDE_FILE")) {
      expect("(");
      while (until(")", tok))
        pattern.excludedFiles.push_back(parsePattern(tok, /*isSectionName=*/false));
    }
    while (!ctx.e.count && peekSort() == SortBy::Default) {
      tok = peek();
      if (tok == ")" || tok == "EXCLUDE_FILE")
        break;
      if (!tok.empty() && strchr("(){}", tok[0])) {
        next();
        setError("section pattern is expected");
        return;
      }
      pattern.names.push_back(parsePattern(readName(), /*isSectionName=*/true));
    }

    if (!pattern.names.empty())
      in.patterns.push_back(std::move(pattern));
    else if (pattern.excludedFiles.empty())
      return;
    else
      setError("section pattern is expected");
  }
}

// KEEP(INPUT_SECTION_FLAGS(SHF_ALLOC) a.o(.foo SORT(SORT_BY_ALIGNMENT(.bar))))
InputDesc *ScriptParser::readInputDesc(string_view tok) {
  InputDesc *in = new InputDesc;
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
  in->file = parsePattern(tok, /*isSectionName=*/false);

  expect("(");
  while (peek() != ")" && !atEnd()) {
    // SORT*(SORT*(patterns))
    const SortBy outer = readSort();
    SortBy inner = SortBy::Default;
    if (outer != SortBy::Default) {
      expect("(");
      inner = readSort();
      if (inner != SortBy::Default)
        expect("(");
    }
    const size_t first = in->patterns.size();
    readPatterns(*in);
    if (outer != SortBy::Default)
      expect(")");
    if (inner != SortBy::Default)
      expect(")");
    for (SectionPattern &pattern : std::span(in->patterns).subspan(first)) {
      pattern.outer = outer;
      pattern.inner = inner;
    }
  }
  expect(")");
  if (in->keep)
    expect(")");
  return in;
}

void yauld::readLinkerScript(Ctx &ctx, const Arg &arg) {
  ScriptParser(ctx, save(arg.file.path), arg.file).readLinkerScript(arg);
}

void yauld::readDefsym(Ctx &ctx, string_view text) { ScriptParser(ctx, text).readDefsym(); }

void yauld::readVersionScripts(Ctx &ctx) {
  for (const string &path : ctx.arg.dynamicLists) {
    Mapped file{path};
    if (mapInput(ctx, file))
      ScriptParser(ctx, save(path), file).readDynamicList();
  }
  for (const string &path : ctx.arg.versionScripts) {
    const string found = findScript(ctx, path);
    if (found.empty()) {
      error(ctx, "cannot find version script " + path);
      continue;
    }
    Mapped file{found};
    if (mapInput(ctx, file))
      ScriptParser(ctx, save(found), file).readVersionScript();
  }
}
