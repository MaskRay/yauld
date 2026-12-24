//===- Diagnostics.cpp - messages about symbols, places, reports ----------===//

#include "DWARF.h"
#include "MarkLive.h"
#include <algorithm>
#include <cerrno>
#include <llvm/Demangle/Demangle.h>
#include <span>
#include <spawn.h>
#include <strings.h>
#include <sys/wait.h>
#include <unistd.h>
#include <unordered_map>
#include <utility>

using namespace yauld;

// Names

string yauld::fileName(Ctx &ctx, u32 file) {
  if (!file)
    return "<internal>";
  if (file & dsoBit)
    return ctx.dsos[file & ~dsoBit]->name();
  return ctx.objs[file]->name();
}

string yauld::fileOf(Ctx &ctx, u32 id) {
  const SymDef def = ctx.symDef[id];
  if (!def.file && kindOf(ctx, id) == KDefined) {
    const string_view script = ctx.linkerSyms[def.sym].script;
    if (!script.empty())
      return str(script);
  }
  return fileName(ctx, def.file);
}

u32 yauld::wrappedOf(Ctx &ctx, u32 id) {
  if (!ctx.redirected.empty())
    for (const Ctx::Wrapped &wrapped : ctx.wrapped)
      if (wrapped.real == id)
        return wrapped.sym;
  return id;
}

void yauld::printTraced(Ctx &ctx, u32 id, u32 file, const char *what) {
  puts((fileName(ctx, file) + ": " + what + " " + str(fullName(ctx, wrappedOf(ctx, id)))).c_str());
}

string_view yauld::rawName(Ctx &ctx, const ObjFile &file, u32 symIndex) {
  if (symIndex < file.firstGlobal)
    return file.strtab + file.syms[symIndex].name;
  return symName(ctx, file.symId[symIndex - file.firstGlobal]);
}

string_view yauld::fullName(Ctx &ctx, u32 id) {
  if (ctx.symState[id] & Versioned) {
    auto it = ctx.versionedNames.find(id);
    if (it != ctx.versionedNames.end())
      return it->second;
  }
  // The upper 16 bits of SymKey::name are a part of the hash.
  const SymKey &key = ctx.symKeys[id];
  return {(const char *)(key.name << 16 >> 16), key.len};
}

string yauld::demangleId(Ctx &ctx, u32 id) {
  const string_view name = symName(ctx, id);
  const string_view version = fullName(ctx, id).substr(name.size());
  return demangle(ctx, name) + str(version);
}

string yauld::symbolName(Ctx &ctx, const ObjFile &file, u32 symIndex) {
  if (symIndex < file.firstGlobal)
    return demangle(ctx, rawName(ctx, file, symIndex));
  return demangleId(ctx, file.symId[symIndex - file.firstGlobal]);
}

// Places

u32 yauld::enclosingSymbol(Ctx &ctx, const ObjFile &file, const Sec *sec, u64 offset, int type) {
  for (u32 i = 0; i < file.numSyms; ++i) {
    const ElfSym *sym = &file.syms[i];
    if (i >= file.firstGlobal) {
      const u32 id = file.symId[i - file.firstGlobal];
      if (kindOf(ctx, id) != KDefined || ctx.symSec[id] != sec || !ctx.symDef[id].file)
        continue;
      sym = &elfSym(ctx, id);
    } else if (file.secOf(*sym) != file.indexOf(sec)) {
      continue;
    }
    const bool containsOffset = sym->value <= offset && offset - sym->value < sym->size;
    if (containsOffset && (type == STT_NOTYPE || type == sym->type()))
      return i;
  }
  return 0;
}

// lld: InputSectionBase::getLocation
string yauld::locationOf(Ctx &ctx, const ObjFile &file, const Sec *sec, u64 offset) {
  const string function = demangle(ctx, rawName(ctx, file, enclosingSymbol(ctx, file, sec, offset, STT_FUNC)));
  const string prefix = function.empty() ? "" : "function " + function + ": ";
  return file.name() + ":(" + prefix + file.secName(sec) + "+" + hex(offset) + ")";
}

string yauld::sourceOf(Ctx &ctx, const ObjFile &file, const Sec *sec, u64 offset, string_view name) {
  ctx.e.mutex.lock();
  dwarf::DWARFCache *&cache = ctx.dwarfCaches[&file];
  if (!cache) {
    dwarf::Diags diags;
    cache = new dwarf::DWARFCache(ctx, file, diags);
    for (const dwarf::Diag &diag : diags) {
      if (diag.kind != dwarf::Diag::Report) {
        warn(ctx, file.name() + ": " + diag.msg);
        continue;
      }
      for (string_view line : splitLines(diag.msg))
        warn(ctx, str(line));
    }
  }
  std::optional<dwarf::DILineInfo> line = cache->getDILineInfo(offset, file.headerOf(sec));
  if (!line)
    line = cache->getVariableLoc(name);
  ctx.e.mutex.unlock();

  if (line) {
    const string &path = line->FileName;
    const string baseName = path.substr(path.rfind('/') + 1);
    const string number = ":" + std::to_string(line->Line);
    return baseName + number + (baseName == path ? "" : " (" + path + number + ")");
  }

  // As in lld, the last STT_FILE symbol counts.
  string source;
  for (u32 i = 0; i < file.firstGlobal; ++i)
    if (file.syms[i].type() == STT_FILE)
      source = file.strtab + file.syms[i].name;
  return source;
}

// lld: InputSectionBase::getObjMsg
string yauld::placeOf(Ctx &ctx, const ObjFile &file, const Sec *sec, u64 offset) {
  string symbol = demangle(ctx, rawName(ctx, file, enclosingSymbol(ctx, file, sec, offset, STT_NOTYPE)));
  if (symbol.empty())
    symbol = file.secName(sec) + "+" + hex(offset);
  if (file.member.empty())
    return str(file.path) + ":(" + symbol + ")";
  return str(file.member) + ":(" + symbol + ") in archive " + str(file.path);
}

// Returns `verb` with the source location, if there is one, above the location in the object file.
static string describePlace(Ctx &ctx, const char *verb, const ObjFile &file, const Sec *sec, u64 offset,
                            string_view name) {
  string msg = string("\n>>> ") + verb + " ";
  const string source = sourceOf(ctx, file, sec, offset, name);
  if (!source.empty())
    msg += source + "\n>>>" + string(strlen(verb) + 2, ' ');
  return msg + placeOf(ctx, file, sec, offset);
}

string yauld::referencedBy(Ctx &ctx, const ObjFile &file, const Sec *sec, u64 offset, string_view name) {
  return describePlace(ctx, "referenced by", file, sec, offset, name);
}

string yauld::duplicateSymbol(Ctx &ctx, u32 id, const ObjFile &file, u32 symIndex) {
  const string msg = "duplicate symbol: " + demangle(ctx, fullName(ctx, id));
  const ObjFile *firstFile = ctx.objs[ctx.symDef[id].file];
  const Sec *firstSection = ctx.symSec[id];
  const u32 secIndex = file.secOf(file.syms[symIndex]);
  // lld does not know the sections of an object yet when it adds a binary file.
  const bool isUnknown = file.isBinary && !firstFile->isBinary;
  if (!firstSection || secIndex < firstSec || isUnknown)
    return msg + "\n>>> defined in " + fileOf(ctx, id) + "\n>>> defined in " + file.name();

  const string_view name = symName(ctx, id);
  return msg + describePlace(ctx, "defined at", *firstFile, firstSection, elfSym(ctx, id).value, name) +
         describePlace(ctx, "defined at", file, &file.secs[secIndex], file.syms[symIndex].value, name);
}

// Undefined symbols

// Returns the file that keeps the COMDAT group with the signature of this one, or null. header: the section header
// index of the group (lld: ObjFile::findComdatOwner)
static const ObjFile *findComdatOwner(Ctx &ctx, const ObjFile &file, u32 header) {
  const u32 membersOff = file.shdrs[header].offset + sizeof(u32);
  const Group *lost =
      std::find_if(file.groups.begin(), file.groups.end(), [&](const Group &group) { return group.off == membersOff; });
  if (lost == file.groups.end() || !lost->signature)
    return nullptr;
  for (const ObjFile *other : ctx.liveObjs)
    for (const Group &group : other->groups)
      if (group.kept && group.signature == lost->signature)
        return other;
  return nullptr;
}

// Returns the message if the symbol is defined in a section that has been discarded, otherwise an empty string.
// findsOwner: whether to look for the file that has the section instead (lld: maybeReportDiscarded)
static string discardedMessage(Ctx &ctx, const ObjFile &file, u32 symIndex, bool findsOwner) {
  const ElfSym &sym = file.syms[symIndex];
  const u32 shndx = file.headerOf(sym);
  if (!shndx)
    return "";

  string msg;
  if (sym.type() == STT_SECTION)
    msg = string("relocation refers to a discarded section: ") + (file.shstrtab + file.shdrs[shndx].name);
  else
    msg = "relocation refers to a symbol in a discarded section: " + symbolName(ctx, file, symIndex);
  msg += "\n>>> defined in " + file.name();

  // As in lld, only the first member of a group gets an explanation.
  const Shdr &previous = file.shdrs[shndx - 1];
  if (previous.type != SHT_GROUP)
    return msg;
  msg += string("\n>>> section group signature: ") + (file.strtab + file.syms[previous.info].name);
  const ObjFile *owner = findsOwner ? findComdatOwner(ctx, file, shndx - 1) : nullptr;
  if (!owner)
    return msg;
  msg += "\n>>> prevailing definition is in " + owner->name();
  if (symIndex >= file.firstGlobal)
    msg += "\n>>> or the symbol in the prevailing group had STB_WEAK binding and the symbol in a non-prevailing group "
           "had STB_GLOBAL binding. Mixing groups with STB_WEAK and STB_GLOBAL binding signature is not supported";
  return msg;
}

// Returns the demangled name of a function without its parameters, or an empty string.
static string functionName(string_view mangled) {
  // The demangler keeps pointers into its input.
  const string input = str(mangled);
  llvm::ItaniumPartialDemangler demangler;
  if (demangler.partialDemangle(input.c_str()))
    return "";
  char *buf = demangler.getFunctionName(nullptr, nullptr);
  const string name = buf ? buf : "";
  free(buf);
  return name;
}

namespace {
// The words around the name of a suggested symbol
struct Phrase {
  const char *before = ": ";
  const char *after = "";
};

// Looks for a symbol with a name similar to that of an undefined one. The functions return the lines that suggest it,
// or an empty string. (lld: getAlternativeSpelling)
class Speller {
public:
  Speller(Ctx &ctx, const ObjFile &file, string_view name);
  string run();

private:
  bool isDefined(u32 id) const {
    const u32 kind = kindOf(ctx, id);
    return kind != KNone && kind != KUndef;
  }
  static string suggest(const string &name, const string &file, Phrase phrase) {
    return string("\n>>> did you mean") + phrase.before + name + phrase.after + "\n>>> defined in: " + file;
  }
  string suggestGlobal(u32 id, Phrase phrase = {}) const {
    return suggest(demangleId(ctx, id), fileOf(ctx, id), phrase);
  }
  string suggestLocal(u32 symIndex, Phrase phrase = {}) const {
    return suggest(symbolName(ctx, file, symIndex), file.name(), phrase);
  }
  string find(const string &candidate, Phrase phrase = {}) const;
  string findTypo() const;
  string findOtherCase() const;
  string findOtherLinkage() const;

  Ctx &ctx;
  const ObjFile &file;
  const string_view name;
  // From the names of the local symbols of the file to their indices
  std::unordered_map<string_view, u32> locals;
};
} // namespace

Speller::Speller(Ctx &ctx, const ObjFile &file, string_view name) : ctx(ctx), file(file), name(name) {
  for (u32 i = 0; i < file.firstGlobal; ++i) {
    const ElfSym &sym = file.syms[i];
    if (sym.shndx == SHN_UNDEF || !sym.name)
      continue;
    const u32 secIndex = file.secOf(sym);
    if (secIndex == noSec || file.state[secIndex].load(relaxed) & Live)
      locals.try_emplace(file.strtab + sym.name, i);
  }
}

string Speller::find(const string &candidate, Phrase phrase) const {
  auto it = locals.find(candidate);
  if (it != locals.end())
    return suggestLocal(it->second, phrase);
  const u32 id = findSymbol(ctx, candidate);
  return id && isDefined(id) ? suggestGlobal(id, phrase) : "";
}

// Tries all names at edit distance 1, and those with two neighbours exchanged.
string Speller::findTypo() const {
  for (size_t i = 0; i <= name.size(); ++i) {
    const string before = str(name.substr(0, i));
    // Insert a character, then replace one.
    for (size_t numReplaced = 0; numReplaced < 2 && i + numReplaced <= name.size(); ++numReplaced) {
      string candidate = before + "0" + str(name.substr(i + numReplaced));
      for (char c = '0'; c <= 'z'; ++c) {
        candidate[i] = c;
        const string suggestion = find(candidate);
        if (!suggestion.empty())
          return suggestion;
      }
    }
    if (i + 1 < name.size()) {
      string candidate = str(name);
      std::swap(candidate[i], candidate[i + 1]);
      const string suggestion = find(candidate);
      if (!suggestion.empty())
        return suggestion;
    }
    if (i < name.size()) {
      const string suggestion = find(before + str(name.substr(i + 1)));
      if (!suggestion.empty())
        return suggestion;
    }
  }
  return "";
}

// Looks for a name that differs only in upper and lower case, also in those that a shared library has with a version.
string Speller::findOtherCase() const {
  auto hasSameLetters = [&](string_view other) {
    return other.size() == name.size() && !strncasecmp(other.data(), name.data(), other.size());
  };
  for (auto [other, symIndex] : locals)
    if (hasSameLetters(other))
      return suggestLocal(symIndex);
  for (u32 id : ctx.symVector)
    if (isDefined(id) && hasSameLetters(symName(ctx, id)))
      return suggestGlobal(id);

  constexpr u16 hiddenBit = 0x8000;
  for (const DsoFile *dso : ctx.liveDsos)
    for (u32 i = dso->firstGlobal; i < dso->numSyms; ++i) {
      const u16 versionId = dso->versionOf(i);
      const u16 version = versionId & ~hiddenBit;
      if (!(versionId & hiddenBit) || version >= dso->verdefs.size || !dso->verdefs[version])
        continue;
      const ElfSym &sym = dso->syms[i];
      const char *other = dso->strtab + sym.name;
      if (sym.shndx != SHN_UNDEF && hasSameLetters(other))
        return suggest(demangle(ctx, other) + "@" + dso->verdefs[version], dso->name(), {});
    }
  return "";
}

// Looks for a missing extern "C", on either side.
string Speller::findOtherLinkage() const {
  if (name.starts_with("_Z"))
    return find(functionName(name), {": extern \"C\" ", ""});

  auto isFunction = [&](string_view other) {
    // Demangling is slow.
    return other.find(name) != string_view::npos && functionName(other) == name;
  };
  const Phrase phrase{" to declare ", " as extern \"C\"?"};
  for (auto [other, symIndex] : locals)
    if (isFunction(other))
      return suggestLocal(symIndex, phrase);
  for (u32 id : ctx.symVector)
    if (isFunction(symName(ctx, id)))
      return suggestGlobal(id, phrase);
  return "";
}

string Speller::run() {
  string suggestion = findTypo();
  if (suggestion.empty())
    suggestion = findOtherCase();
  if (suggestion.empty())
    suggestion = findOtherLinkage();
  return suggestion;
}

Unresolved yauld::policyFor(Ctx &ctx, u32 id) {
  // The output would need a Verneed entry, for which the file is not known.
  if (ctx.symState[id] & Versioned)
    return Unresolved::Error;
  if (id && ctx.symState[id] & Weak)
    return Unresolved::Ignore;
  const Unresolved policy = id && !visOf(ctx, id) ? ctx.arg.unresolved : Unresolved::Error;
  if (policy == Unresolved::Error && ctx.e.noinhibitExec)
    return Unresolved::Warn;
  return policy;
}

// lld: ErrorHandler::error with a tag
void yauld::errorWithScript(Ctx &ctx, const string &msg, const char *tag, const string &name) {
  const string &script = ctx.arg.errorHandlingScript;
  if (script.empty()) {
    error(ctx, msg);
    return;
  }

  pid_t pid;
  int status = 0;
  const char *argv[] = {script.c_str(), tag, name.c_str(), nullptr};
  const bool isExecuted = !posix_spawn(&pid, script.c_str(), nullptr, nullptr, (char **)argv, environ);
  while (isExecuted && waitpid(pid, &status, 0) < 0 && errno == EINTR)
    ;
  if (isExecuted && !status) {
    error(ctx, msg);
    return;
  }

  // The shell and posix_spawn() use these codes if they cannot run the program.
  const int code = WEXITSTATUS(status);
  string problem;
  if (!isExecuted || (WIFEXITED(status) && (code == 126 || code == 127)))
    problem = "failed to execute";
  else if (WIFSIGNALED(status))
    problem = "crashed or timeout";
  else
    problem = "exited with code " + std::to_string(code);

  // Both messages count as one error.
  const u64 limit = std::exchange(ctx.e.limit, 0);
  error(ctx, msg);
  ctx.e.limit = limit;
  --ctx.e.count;
  error(ctx, "error handling script '" + script + "' " + problem);
}

// Reports one symbol. slowHints: whether to look for a similar name, or for the owner of a COMDAT group. (lld:
// reportUndefinedSymbol)
static void reportUndefinedSymbol(Ctx &ctx, const std::vector<const UndefRef *> &uses, bool slowHints) {
  constexpr size_t maxUses = 3;
  const UndefRef &first = *uses[0];
  const u32 id = first.sym < first.file->firstGlobal ? 0 : first.file->symId[first.sym - first.file->firstGlobal];
  const string_view name = rawName(ctx, *first.file, first.sym);

  // This is the first reference, or the definition in a discarded section.
  const SymDef def = id ? ctx.symDef[id] : SymDef{first.file->id, first.sym};
  const bool isInObject = def.file && !(def.file & dsoBit);
  const ObjFile &file = isInObject ? *ctx.objs[def.file] : *first.file;

  bool isSuggested = slowHints;
  string msg = isInObject ? discardedMessage(ctx, file, def.sym, slowHints) : "";
  if (msg.empty()) {
    const char *visibility[] = {"", "internal ", "hidden ", "protected "};
    msg = string("undefined ") + visibility[id ? visOf(ctx, id) : 0] +
          "symbol: " + symbolName(ctx, *first.file, first.sym);
  } else {
    const u32 secIndex = file.secOf(file.syms[def.sym]);
    const bool isDiscarded = file.state[secIndex].load(relaxed) & Discarded;
    isSuggested &= !isDiscarded && !name.empty();
  }

  const size_t numShown = std::min(uses.size(), maxUses);
  for (const UndefRef *use : std::span(uses).first(numShown)) {
    // Without line numbers, the variable that contains the reference may have a declaration.
    const string_view variable =
        rawName(ctx, *use->file, enclosingSymbol(ctx, *use->file, use->sec, use->off, STT_NOTYPE));
    msg += referencedBy(ctx, *use->file, use->sec, use->off, variable.empty() ? name : variable);
  }
  if (uses.size() > numShown)
    msg += "\n>>> referenced " + std::to_string(uses.size() - numShown) + " more times";

  if (isSuggested)
    msg += Speller(ctx, file, name).run();
  if (name.starts_with("_ZTV"))
    msg += "\n>>> the vtable symbol may be undefined because the class is missing its key function "
           "(see https://lld.llvm.org/missingkeyfunction)";
  if (ctx.arg.gcSections && name.starts_with("__start_"))
    msg += "\n>>> the encapsulation symbol needs to be retained under --gc-sections properly; consider "
           "-z nostart-stop-gc (see https://lld.llvm.org/ELF/start-stop-gc)";

  if (policyFor(ctx, id) == Unresolved::Warn)
    warn(ctx, msg);
  else
    errorWithScript(ctx, msg, "undefined-symbol", str(name));
}

void yauld::reportUndefined(Ctx &ctx, Vec<UndefRef> &refs) {
  std::sort(refs.begin(), refs.end(), [](const UndefRef &a, const UndefRef &b) { return a.key < b.key; });

  // Group the references by symbol, in the order of the first ones.
  std::unordered_map<u64, u32> indices;
  std::vector<std::vector<const UndefRef *>> usesOfSymbols;
  for (const UndefRef &ref : refs) {
    const ObjFile &file = *ref.file;
    const bool isLocal = ref.sym < file.firstGlobal;
    const u64 symbol = isLocal ? u64(file.id) << 32 | ref.sym : file.symId[ref.sym - file.firstGlobal];
    auto [it, isNew] = indices.try_emplace(symbol, usesOfSymbols.size());
    if (isNew)
      usesOfSymbols.emplace_back();
    usesOfSymbols[it->second].push_back(&ref);
  }

  constexpr size_t maxSlowHints = 2;
  for (size_t i = 0; i < usesOfSymbols.size(); ++i)
    reportUndefinedSymbol(ctx, usesOfSymbols[i], i < maxSlowHints);
}

// Report files

FILE *yauld::openReport(Ctx &ctx, const string &path, const char *cannotOpen) {
  if (path == "-")
    return stdout;
  const bool isNew = ctx.openedReports.insert(path).second;
  FILE *file = fopen(path.c_str(), isNew ? "w" : "a");
  if (!file)
    error(ctx, cannotOpen + path + ": " + strerror(errno));
  return file;
}

bool yauld::isWritten(FILE *file) {
  // fclose() does not tell whether an earlier write has failed.
  const bool hasFailed = ferror(file);
  const int status = file == stdout ? fflush(file) : fclose(file);
  return !status && !hasFailed;
}

void yauld::closeReport(Ctx &ctx, FILE *file, const string &path) {
  if (!isWritten(file))
    error(ctx, "cannot write " + path + ": " + strerror(errno));
}

// --warn-backrefs
static void warnBackrefs(Ctx &ctx) {
  std::vector<std::pair<u32, Backref>> backrefs(ctx.backrefs.begin(), ctx.backrefs.end());
  std::sort(backrefs.begin(), backrefs.end(), [](auto &a, auto &b) { return a.second.index < b.second.index; });

  for (const auto &[id, backref] : backrefs) {
    const string to = fileName(ctx, backref.file);
    // For example, *.o is for files between --start-lib and --end-lib, and *.a(*.o) for members of archives.
    const std::vector<GlobPattern> &patterns = ctx.arg.warnBackrefsExclude;
    if (std::any_of(patterns.begin(), patterns.end(), [&](const GlobPattern &pattern) { return pattern.match(to); }))
      continue;
    warn(ctx, "backward reference detected: " + str(symName(ctx, id)) + " in " + fileName(ctx, backref.from) +
                  " refers to " + to);
  }
}

// --print-archive-stats
static void printArchiveStats(Ctx &ctx) {
  const string &path = ctx.arg.printArchiveStats;
  FILE *out = openReport(ctx, path, "--print-archive-stats=: cannot open ");
  if (!out)
    return;

  std::unordered_map<string_view, u32> numExtracted;
  for (const ObjFile *file : ctx.liveObjs)
    if (!file->member.empty())
      ++numExtracted[file->path];

  fputs("members\textracted\tarchive\n", out);
  for (const auto &[archive, numMembers] : ctx.archiveUses) {
    // An archive that is listed again has no more members to extract.
    const u32 num = std::exchange(numExtracted[archive], 0);
    fprintf(out, "%u\t%u\t%s\n", numMembers, num, archive.c_str());
  }
  closeReport(ctx, out, path);
}

// --why-extract
static void printExtractions(Ctx &ctx) {
  const string &path = ctx.arg.whyExtract;
  FILE *out = openReport(ctx, path, "cannot open --why-extract= file ");
  if (!out)
    return;
  fputs("reference\textracted\tsymbol\n", out);
  for (const Extraction &extraction : ctx.extractions)
    fprintf(out, "%s\t%s\t%s\n", extraction.from.c_str(), fileName(ctx, extraction.file).c_str(),
            demangleId(ctx, extraction.id).c_str());
  closeReport(ctx, out, path);
}

void yauld::reportExtractions(Ctx &ctx) {
  warnBackrefs(ctx);
  if (!ctx.arg.printArchiveStats.empty())
    printArchiveStats(ctx);
  if (!ctx.arg.whyExtract.empty())
    printExtractions(ctx);
}
