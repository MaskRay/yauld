//===- Versions.cpp - the version of each symbol --------------------------===//

// Version scripts, --dynamic-list, --exclude-libs, and versions in the names of symbols. (lld: SymbolTable.cpp)

#include "Versions.h"
#include "Diagnostics.h"
#include "Names.h"
#include <algorithm>

using namespace yauld;

// In .gnu.version, only references with this version see the symbol.
constexpr u16 hiddenVersion = 0x8000;

SymbolPattern::SymbolPattern(string_view name, bool isCpp, bool mayBeGlob)
    : name(name), isCpp(isCpp), isGlob(mayBeGlob && name.find_first_of("?*[") != string_view::npos) {}

namespace {
// A pattern that may match many symbols, and the version it gives them.
struct Matcher {
  GlobPattern glob;
  bool isCpp;
  u16 version;
};

class Versioner {
public:
  Versioner(Ctx &ctx) : ctx(ctx) {}
  void scanVersions();
  void scanDynamicList();
  void parseNames();

private:
  bool canHaveVersion(u32 id) const { return kindOf(ctx, id) == KDefined || kindOf(ctx, id) == KLazy; }
  void find(const SymbolPattern &pattern);
  bool matches(const std::vector<SymbolPattern> &patterns, string_view name);
  void assignExact(const SymbolPattern &pattern, const VersionDef &def, u16 version);
  void addMatcher(std::vector<Matcher> &matchers, const SymbolPattern &pattern, u16 version);
  template <class F> void forEachMatch(const std::vector<Matcher> &matchers, F fn);

  Ctx &ctx;
  // Symbols by demangled name, for patterns in extern "C++". Filled by the first of these.
  DenseMap<string, std::vector<u32>> demangled;
  // The result of find()
  Vec<u32> found;
};
} // namespace

// Demangles a name without its version. Keeps the version unless it is a default one.
static string demangleForVersion(string_view name) {
  const size_t at = std::min(name.find('@'), name.size());
  const string_view version = name.substr(at);
  const string demangled = demangle(name.substr(0, at));
  return version.starts_with("@@") ? demangled : demangled + str(version);
}

static u16 versionOf(Ctx &ctx, u32 id) {
  if (ctx.symState[id] & VersionLocal)
    return VER_NDX_LOCAL;
  // 0 stands for VER_NDX_GLOBAL.
  return ctx.symVersion[id] ? ctx.symVersion[id] : VER_NDX_GLOBAL;
}

static void setVersion(Ctx &ctx, u32 id, u16 version) {
  ctx.symState[id] &= ~VersionLocal;
  if (version == VER_NDX_LOCAL)
    ctx.symState[id] |= VersionLocal;
  ctx.symVersion[id] = version;
}

// Sets `found` to the symbols with the name of the pattern, which is no glob. (lld: SymbolTable::findByVersion)
void Versioner::find(const SymbolPattern &pattern) {
  found.size = 0;
  if (!pattern.isCpp) {
    const u32 id = findSymbol(ctx, pattern.name);
    if (id && ctx.symState[id] & Inserted && canHaveVersion(id))
      found.push(id);
    return;
  }

  if (demangled.empty())
    for (u32 id : ctx.symVector)
      if (canHaveVersion(id))
        demangled[demangleForVersion(fullName(ctx, id))].push_back(id);
  auto it = demangled.find(pattern.name);
  if (it == demangled.end())
    return;
  for (u32 id : it->second)
    found.push(id);
}

// lld: SymbolTable::assignExactVersion
void Versioner::assignExact(const SymbolPattern &pattern, const VersionDef &def, u16 version) {
  auto describe = [&](u16 version) -> string {
    if (version == VER_NDX_LOCAL)
      return "VER_NDX_LOCAL";
    if (version == VER_NDX_GLOBAL)
      return "VER_NDX_GLOBAL";
    return "version '" + str(ctx.arg.versions[version].name) + "'";
  };

  find(pattern);
  for (u32 id : found) {
    if (ctx.symState[id] & Versioned)
      continue;
    // The first pattern counts.
    if (!(ctx.symState[id] & VersionAssigned)) {
      ctx.symState[id] |= VersionAssigned;
      setVersion(ctx, id, version);
    }
    const u16 oldVersion = versionOf(ctx, id);
    if (oldVersion != version)
      warn(ctx, "attempt to reassign symbol '" + str(pattern.name) + "' of " + describe(oldVersion) + " to " +
                    describe(version));
  }

  // The pattern is also good for foo@v, whose version parseNames() sets.
  bool isDefined = found.size;
  const string versionedName = str(pattern.name) + "@" + str(def.name);
  find({versionedName, pattern.isCpp, /*mayBeGlob=*/false});
  isDefined |= found.size != 0;
  if (!isDefined && !ctx.arg.undefinedVersion)
    errorOrWarn(ctx, "version script assignment of '" + str(ctx.arg.versions[version].name) + "' to symbol '" +
                         str(pattern.name) + "' failed: symbol not defined");
}

void Versioner::addMatcher(std::vector<Matcher> &matchers, const SymbolPattern &pattern, u16 version) {
  Matcher matcher{{}, pattern.isCpp, version};
  const string problem = matcher.glob.parse(pattern.name);
  if (problem.empty())
    matchers.push_back(matcher);
  else
    error(ctx, problem + ": " + str(pattern.name));
}

// Calls fn with each symbol that can have a version, and the version of the first pattern that matches it.
template <class F> void Versioner::forEachMatch(const std::vector<Matcher> &matchers, F fn) {
  if (matchers.empty())
    return;
  // Demangling is slow.
  const bool hasCpp = std::any_of(matchers.begin(), matchers.end(), [](const Matcher &m) { return m.isCpp; });

  // One pass over a name finds which matchers are worth a try. Each has a bit, which it may share with others.
  auto bitOf = [](size_t matcher) { return 1ull << matcher % 64; };
  constexpr u32 textSize = 3;
  constexpr u32 tableBits = 12;
  auto slotOf = [](const char *text) {
    return (u8(text[0]) | u8(text[1]) << 8 | u8(text[2]) << 16) * 0x9e3779b1 >> (32 - tableBits);
  };
  std::vector<u64> byText; // the matchers whose requiredText() starts with these characters
  u64 others = 0;
  for (size_t i = 0; i < matchers.size(); ++i) {
    const string_view text = matchers[i].glob.requiredText();
    if (text.size() < textSize) {
      others |= bitOf(i);
      continue;
    }
    byText.resize(1 << tableBits);
    byText[slotOf(text.data())] |= bitOf(i);
  }
  auto candidatesFor = [&](string_view name) {
    u64 candidates = others;
    for (size_t end = textSize; !byText.empty() && end <= name.size(); ++end)
      candidates |= byText[slotOf(&name[end - textSize])];
    return candidates;
  };

  parallelForSymbols(ctx, [&](u32 id) {
    if (!canHaveVersion(id))
      return;
    const string_view name = fullName(ctx, id);
    const string cppName = hasCpp ? demangleForVersion(name) : "";
    const u64 candidates = candidatesFor(name) | candidatesFor(cppName);
    for (size_t i = 0; i < matchers.size(); ++i) {
      const Matcher &matcher = matchers[i];
      if (candidates & bitOf(i) && matcher.glob.match(matcher.isCpp ? string_view(cppName) : name)) {
        fn(id, matcher.version);
        return;
      }
    }
  });
}

// lld: SymbolTable::scanVersionScript
void Versioner::scanVersions() {
  const std::vector<VersionDef> &defs = ctx.arg.versions;
  auto patternsOf = [&](u16 version, bool isLocal) -> const std::vector<SymbolPattern> & {
    return isLocal ? defs[version].locals : defs[version].globals;
  };

  // Names take precedence over globs.
  for (u16 version = 0; version < defs.size(); ++version)
    for (bool isLocal : {false, true})
      for (const SymbolPattern &pattern : patternsOf(version, isLocal))
        if (!pattern.isGlob)
          assignExact(pattern, defs[version], isLocal ? u16(VER_NDX_LOCAL) : version);

  // Of the globs, the last definition takes precedence, and "*" comes after all others.
  std::vector<Matcher> matchers;
  std::vector<Matcher> asterisks;
  bool isInGlobal = false;
  bool isInLocal = false;
  bool hasWarned = false;
  for (u16 version = defs.size(); version-- > 0;)
    for (bool isLocal : {false, true})
      for (const SymbolPattern &pattern : patternsOf(version, isLocal)) {
        if (!pattern.isGlob)
          continue;
        const bool isAsterisk = pattern.name == "*";
        addMatcher(isAsterisk ? asterisks : matchers, pattern, isLocal ? u16(VER_NDX_LOCAL) : version);
        if (!isAsterisk || hasWarned)
          continue;

        if (isLocal ? isInGlobal : isInLocal) {
          warn(ctx, "wildcard pattern '*' is used for both 'local' and 'global' scopes in version script");
          hasWarned = true;
        } else if (!isLocal && isInGlobal) {
          warn(ctx, "wildcard pattern '*' is used for multiple version definitions in version script");
          hasWarned = true;
        }
        isInLocal = isLocal;
        isInGlobal = !isLocal;
      }
  matchers.insert(matchers.end(), asterisks.begin(), asterisks.end());
  forEachMatch(matchers, [&](u32 id, u16 version) {
    if (!(ctx.symState[id] & (VersionAssigned | Versioned)))
      setVersion(ctx, id, version);
  });
}

// lld: SymbolTable::handleDynamicList
void Versioner::scanDynamicList() {
  std::vector<Matcher> matchers;
  auto addToList = [&](u32 id, u16) { ctx.symState[id] |= Exported | InDynamicList; };
  for (const SymbolPattern &pattern : ctx.arg.dynamicList) {
    if (pattern.isGlob) {
      addMatcher(matchers, pattern, 0);
      continue;
    }
    find(pattern);
    for (u32 id : found)
      addToList(id, 0);
  }
  forEachMatch(matchers, addToList);
}

// Returns whether any of the patterns matches a name.
bool Versioner::matches(const std::vector<SymbolPattern> &patterns, string_view name) {
  const string cppName = demangle(name);
  return std::any_of(patterns.begin(), patterns.end(), [&](const SymbolPattern &pattern) {
    const string_view candidate = pattern.isCpp ? string_view(cppName) : name;
    if (!pattern.isGlob)
      return pattern.name == candidate;
    std::vector<Matcher> matchers;
    addMatcher(matchers, pattern, 0);
    return !matchers.empty() && matchers[0].glob.match(candidate);
  });
}

// foo@v and foo@@v override the version script, except for its local patterns. (lld: Symbol::parseSymbolVersion)
void Versioner::parseNames() {
  constexpr u32 numPredefined = 2; // "local" and "global"
  const std::vector<VersionDef> &defs = ctx.arg.versions;
  for (u32 id : ctx.symVector) {
    const u32 state = ctx.symState[id];
    if ((state & (Versioned | VersionLocal)) == (Versioned | VersionLocal)) {
      // The output has the full name. The upper 16 bits of SymKey::name are a part of the hash.
      const string_view name = fullName(ctx, id);
      SymKey &key = ctx.symKeys[id];
      key.name = (key.name & ~0ull << 48) | u64(name.data());
      key.len = name.size();
      ctx.symState[id] &= ~Versioned;
      continue;
    }
    if (!(state & Versioned) || state & IsCommon || kindOf(ctx, id) != KDefined)
      continue;

    const string_view full = fullName(ctx, id);
    const string_view name = symName(ctx, id);
    string_view versionName = full.substr(name.size() + 1);
    if (versionName.empty())
      continue;
    const bool isDefault = versionName.starts_with('@');
    versionName.remove_prefix(isDefault);

    auto def = std::find_if(defs.begin() + numPredefined, defs.end(),
                            [&](const VersionDef &def) { return def.name == versionName; });
    if (def == defs.end()) {
      if (ctx.arg.shared)
        error(ctx, fileOf(ctx, id) + ": symbol " + str(full) + " has undefined version " + str(versionName));
      continue;
    }
    const u16 version = def - defs.begin();
    if (!matches(def->globals, name) && matches(def->locals, name))
      setVersion(ctx, id, VER_NDX_LOCAL);
    else
      setVersion(ctx, id, isDefault ? version : version | hiddenVersion);
  }
}

// --exclude-libs (lld: excludeLibs)
static void localizeLibs(Ctx &ctx) {
  const std::vector<string> &libs = ctx.arg.excludeLibs;
  if (libs.empty())
    return;
  auto contains = [&](string_view lib) { return std::find(libs.begin(), libs.end(), lib) != libs.end(); };
  const bool excludesAll = contains("ALL");
  parallelForSymbols(ctx, [&](u32 id) {
    const SymDef def = ctx.symDef[id];
    if (kindOf(ctx, id) != KDefined || !def.file)
      return;
    const ObjFile &file = *ctx.objs[def.file];
    if (file.member.empty())
      return;
    const string_view baseName = file.path.substr(file.path.rfind('/') + 1);
    if (!excludesAll && !contains(baseName))
      return;
    setVersion(ctx, id, VER_NDX_LOCAL);
    ctx.symState[id] &= ~Exported;
  });
}

void yauld::assignVersions(Ctx &ctx) {
  ctx.symVersion = allocBound<u16>(ctx.symBound);
  // foo@v remains as it is.
  if (ctx.arg.relocatable)
    return;
  Versioner versioner(ctx);
  versioner.scanVersions();
  versioner.scanDynamicList();
  localizeLibs(ctx);
  if (!ctx.versionedNames.empty())
    versioner.parseNames();
}
