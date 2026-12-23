// Version scripts, dynamic lists and the version of each symbol.
#include "Glob.h"
#include "InputFiles.h"
#include "ScriptLexer.h"
#include <algorithm>

namespace {
struct VersionParser : ScriptLexer {
  using ScriptLexer::ScriptLexer;
  void readDynamicList();
  void readVersionScript();

private:
  std::vector<SymbolPattern> globals, locals;
  void readSymbols();
  void readExtern(std::vector<SymbolPattern> &to);
};
} // namespace

SymbolPattern::SymbolPattern(string_view s, bool isCpp, bool mayBeGlob)
    : name(s), isCpp(isCpp), isGlob(mayBeGlob && s.find_first_of("?*[") != string_view::npos) {}

// extern "C++" { ns::*; "f(int, double)"; }
void VersionParser::readExtern(std::vector<SymbolPattern> &to) {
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
void VersionParser::readSymbols() {
  globals.clear();
  locals.clear();
  std::vector<SymbolPattern> *to = &globals;
  for (string_view tok; until("}", tok); expect(";")) {
    if (tok == "extern") {
      readExtern(*to);
      continue;
    }
    while ((tok == "local" || tok == "global") && consume(":")) {
      to = tok == "local" ? &locals : &globals;
      if (!until("}", tok))
        return;
    }
    if (tok == "extern")
      readExtern(*to);
    else
      to->emplace_back(unquote(tok), false, true);
  }
}

void VersionParser::readDynamicList() {
  expect("{");
  readSymbols();
  expect(";");
  if (string_view tok = peek(); !tok.empty())
    return setError("EOF expected, but got " + str(tok));
  if (!locals.empty())
    return setError("\"local:\" scope not supported in --dynamic-list");
  ctx.arg.dynamicList.insert(ctx.arg.dynamicList.end(), globals.begin(), globals.end());
}

void VersionParser::readVersionScript() {
  std::vector<VersionDef> &defs = ctx.arg.versions;
  if (consume("{")) {
    readSymbols();
    auto append = [](std::vector<SymbolPattern> &to, auto &from) { to.insert(to.end(), from.begin(), from.end()); };
    append(defs[VER_NDX_LOCAL].locals, locals);
    append(defs[VER_NDX_GLOBAL].globals, globals);
    expect(";");
  } else {
    if (atEnd())
      setError("unexpected EOF");
    while (peek() != "}" && !atEnd()) {
      string_view name = next();
      if (name == "{") {
        setError("anonymous version definition is used in combination with other version definitions");
        return;
      }
      expect("{");
      readSymbols();
      defs.push_back({name, globals, locals});
      if (next() != ";") // The name of a parent has no effect.
        expect(";");
    }
  }
  if (string_view tok = peek(); !tok.empty())
    setError("EOF expected, but got " + str(tok));
}

void readVersionScripts(Ctx &ctx) {
  auto read = [&](const string &path, void (VersionParser::*parse)()) {
    ctx.dependencies.push_back(path);
    Mapped m{path};
    mapFile(m);
    if (m.error)
      return error(ctx, "cannot open " + path + ": " + strerror(m.error));
    (VersionParser(ctx, save(path), {(const char *)m.data, m.size}).*parse)();
  };
  for (const string &path : ctx.arg.dynamicLists)
    read(path, &VersionParser::readDynamicList);
  for (const string &path : ctx.arg.versionScripts)
    if (string found = findScript(ctx, path); !found.empty())
      read(found, &VersionParser::readVersionScript);
    else
      error(ctx, "cannot find version script " + path);
}

// Versions of symbols

namespace {
struct Matcher {
  GlobPattern glob;
  bool isCpp;
  u16 version;
};
struct Versioner {
  Ctx &ctx;
  std::unordered_map<string, std::vector<u32>> demangled;
  Vec<u32> found;
  bool canHaveVersion(u32 id) const { return kindOf(ctx, id) == KDefined || kindOf(ctx, id) == KLazy; }
  void find(const SymbolPattern &p); // sets `found`
  bool matches(const std::vector<SymbolPattern> &patterns, string_view name);
  void assignExact(const SymbolPattern &p, const VersionDef &def, u16 version);
  void add(std::vector<Matcher> &to, const SymbolPattern &p, u16 version);
  template <class F> void forEachMatch(const std::vector<Matcher> &matchers, F f);
  void scanVersions();
  void scanDynamicList();
  void parseNames();
};
} // namespace

// Without the version, unless it is a default one
static string demangleForVersion(string_view name) {
  size_t at = std::min(name.find('@'), name.size());
  return demangle(name.substr(0, at)) + (name.substr(at).starts_with("@@") ? "" : str(name.substr(at)));
}

static u16 versionOf(Ctx &ctx, u32 id) {
  return ctx.symState[id] & VersionLocal ? VER_NDX_LOCAL : ctx.symVersion[id] ? ctx.symVersion[id] : VER_NDX_GLOBAL;
}
static void setVersion(Ctx &ctx, u32 id, u16 version) {
  ctx.symState[id] = (ctx.symState[id] & ~VersionLocal) | (version ? 0 : VersionLocal);
  ctx.symVersion[id] = version;
}

void Versioner::find(const SymbolPattern &p) {
  found.n = 0;
  if (!p.isCpp) {
    if (u32 id = findSymbol(ctx, p.name); id && ctx.symState[id] & Inserted && canHaveVersion(id))
      found.push(id);
    return;
  }
  if (demangled.empty())
    for (u32 id : ctx.symVector)
      if (canHaveVersion(id))
        demangled[demangleForVersion(fullName(ctx, id))].push_back(id);
  if (auto it = demangled.find(str(p.name)); it != demangled.end())
    for (u32 id : it->second)
      found.push(id);
}

void Versioner::assignExact(const SymbolPattern &p, const VersionDef &def, u16 version) {
  auto nameOf = [&](u16 v) {
    return v == VER_NDX_LOCAL    ? "VER_NDX_LOCAL"
           : v == VER_NDX_GLOBAL ? "VER_NDX_GLOBAL"
                                 : "version '" + str(ctx.arg.versions[v].name) + "'";
  };
  find(p);
  for (u32 id : found) {
    if (ctx.symState[id] & Versioned)
      continue;
    if (!(ctx.symState[id] & VersionAssigned)) {
      ctx.symState[id] |= VersionAssigned;
      setVersion(ctx, id, version);
    }
    if (u16 old = versionOf(ctx, id); old != version)
      warn(ctx, "attempt to reassign symbol '" + str(p.name) + "' of " + nameOf(old) + " to " + nameOf(version));
  }
  bool isDefined = found.n;
  string versioned = str(p.name) + "@" + str(def.name);
  find({versioned, p.isCpp, false}); // parseNames() sets its version
  if (!isDefined && !found.n && !ctx.arg.undefinedVersion)
    errorOrWarn(ctx, "version script assignment of '" + str(ctx.arg.versions[version].name) + "' to symbol '" +
                         str(p.name) + "' failed: symbol not defined");
}

void Versioner::add(std::vector<Matcher> &to, const SymbolPattern &p, u16 version) {
  Matcher m{{}, p.isCpp, version};
  if (string message = m.glob.parse(p.name); !message.empty())
    return error(ctx, message + ": " + str(p.name));
  to.push_back(m);
}

// Calls f with each symbol that can have a version and the first pattern that matches it.
template <class F> void Versioner::forEachMatch(const std::vector<Matcher> &matchers, F f) {
  bool anyCpp = std::any_of(matchers.begin(), matchers.end(), [](const Matcher &m) { return m.isCpp; });
  if (!matchers.empty())
    parallelForSymbols(ctx, [&](u32 id) {
      if (!canHaveVersion(id))
        return;
      string_view name = fullName(ctx, id);
      string cppName = anyCpp ? demangleForVersion(name) : "";
      for (const Matcher &m : matchers)
        if (m.glob.match(m.isCpp ? string_view(cppName) : name))
          return f(id, m.version);
    });
}

// lld: SymbolTable::scanVersionScript
void Versioner::scanVersions() {
  const std::vector<VersionDef> &defs = ctx.arg.versions;
  for (u16 v = 0; v < defs.size(); ++v) {
    for (const SymbolPattern &p : defs[v].globals)
      if (!p.isGlob)
        assignExact(p, defs[v], v);
    for (const SymbolPattern &p : defs[v].locals)
      if (!p.isGlob)
        assignExact(p, defs[v], VER_NDX_LOCAL);
  }

  // The last definition takes precedence, and "*" comes after all others.
  std::vector<Matcher> matchers, asterisks;
  bool inGlobal = false, inLocal = false, reported = false;
  for (u16 v = defs.size(); v-- > 0;)
    for (bool isLocal : {false, true})
      for (const SymbolPattern &p : isLocal ? defs[v].locals : defs[v].globals) {
        if (!p.isGlob)
          continue;
        add(p.name == "*" ? asterisks : matchers, p, isLocal ? u16(VER_NDX_LOCAL) : v);
        if (p.name != "*" || reported)
          continue;
        reported = isLocal ? inGlobal : inGlobal || inLocal;
        if (isLocal ? inGlobal : inLocal)
          warn(ctx, "wildcard pattern '*' is used for both 'local' and 'global' scopes in version script");
        else if (reported)
          warn(ctx, "wildcard pattern '*' is used for multiple version definitions in version script");
        inLocal = isLocal;
        inGlobal = !isLocal;
      }
  matchers.insert(matchers.end(), asterisks.begin(), asterisks.end());
  forEachMatch(matchers, [&](u32 id, u16 version) {
    if (!(ctx.symState[id] & (VersionAssigned | Versioned)))
      setVersion(ctx, id, version);
  });
}

void Versioner::scanDynamicList() {
  std::vector<Matcher> matchers;
  auto list = [&](u32 id, u16) { ctx.symState[id] |= Exported | InDynamicList; };
  for (const SymbolPattern &p : ctx.arg.dynamicList) {
    if (p.isGlob) {
      add(matchers, p, 0);
      continue;
    }
    find(p);
    for (u32 id : found)
      list(id, 0);
  }
  forEachMatch(matchers, list);
}

bool Versioner::matches(const std::vector<SymbolPattern> &patterns, string_view name) {
  string cppName = demangle(name);
  return std::any_of(patterns.begin(), patterns.end(), [&](const SymbolPattern &p) {
    string_view s = p.isCpp ? string_view(cppName) : name;
    if (!p.isGlob)
      return p.name == s;
    std::vector<Matcher> m;
    add(m, p, 0);
    return !m.empty() && m[0].glob.match(s);
  });
}

// lld: Symbol::parseSymbolVersion. foo@v and foo@@v override the version script, except for its local patterns.
void Versioner::parseNames() {
  const std::vector<VersionDef> &defs = ctx.arg.versions;
  for (u32 id : ctx.symVector) {
    u32 st = ctx.symState[id];
    if ((st & (Versioned | VersionLocal)) == (Versioned | VersionLocal)) {
      // The output has the full name.
      string_view name = fullName(ctx, id);
      ctx.symKeys[id].name = (ctx.symKeys[id].name & ~0ull << 48) | u64(name.data());
      ctx.symKeys[id].len = name.size();
      ctx.symState[id] &= ~Versioned;
      continue;
    }
    if (!(st & Versioned) || st & IsCommon || kindOf(ctx, id) != KDefined)
      continue;
    string_view full = fullName(ctx, id), name = symName(ctx, id), version = full.substr(name.size() + 1);
    bool isDefault = version.starts_with('@');
    if (version.empty())
      continue;
    version.remove_prefix(isDefault);
    auto def = std::find_if(defs.begin() + 2, defs.end(), [&](const VersionDef &d) { return d.name == version; });
    if (def != defs.end())
      setVersion(ctx, id,
                 !matches(def->globals, name) && matches(def->locals, name)
                     ? VER_NDX_LOCAL
                     : u16(def - defs.begin()) | (isDefault ? 0 : 0x8000));
    else if (ctx.arg.shared)
      error(ctx, fileOf(ctx, id) + ": symbol " + str(full) + " has undefined version " + str(version));
  }
}

// lld: excludeLibs
static void localizeLibs(Ctx &ctx) {
  const std::vector<string> &libs = ctx.arg.excludeLibs;
  auto contains = [&](string_view s) { return std::find(libs.begin(), libs.end(), s) != libs.end(); };
  bool all = contains("ALL");
  if (!libs.empty())
    parallelForSymbols(ctx, [&](u32 id) {
      if (SymDef d = ctx.symDef[id]; kindOf(ctx, id) == KDefined && d.file)
        if (const ObjFile &f = *ctx.objs[d.file];
            !f.member.empty() && (all || contains(f.path.substr(f.path.rfind('/') + 1)))) {
          setVersion(ctx, id, VER_NDX_LOCAL);
          ctx.symState[id] &= ~Exported;
        }
    });
}

void assignVersions(Ctx &ctx) {
  ctx.symVersion = allocBound<u16>(ctx.symBound);
  localizeLibs(ctx);
  Versioner v{ctx, {}, {}};
  v.scanVersions();
  v.scanDynamicList();
  if (!ctx.versionedNames.empty())
    v.parseNames();
  localizeLibs(ctx); // overrides the version script
}
