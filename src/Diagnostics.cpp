// Messages about symbols and relocations.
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

string yauld::fileName(Ctx &ctx, u32 file) {
  return !file ? "<internal>" : file & dsoBit ? ctx.dsos[file & ~dsoBit]->name() : ctx.objs[file]->name();
}

string yauld::fileOf(Ctx &ctx, u32 id) {
  SymDef d = ctx.symDef[id];
  if (!d.file && kindOf(ctx, id) == KDefined && !ctx.linkerSyms[d.sym].script.empty())
    return str(ctx.linkerSyms[d.sym].script);
  return fileName(ctx, d.file);
}

void yauld::printTraced(Ctx &ctx, u32 id, u32 file, const char *what) {
  puts((fileName(ctx, file) + ": " + what + " " + str(fullName(ctx, id))).c_str());
}

string_view yauld::rawName(Ctx &ctx, const ObjFile &f, u32 sym) {
  return sym < f.firstGlobal ? string_view(f.strtab + f.syms[sym].name) : symName(ctx, f.symId[sym - f.firstGlobal]);
}
string_view yauld::fullName(Ctx &ctx, u32 id) {
  if (ctx.symState[id] & Versioned)
    if (auto it = ctx.versionedNames.find(id); it != ctx.versionedNames.end())
      return it->second;
  return {(const char *)(ctx.symKeys[id].name << 16 >> 16), ctx.symKeys[id].len};
}
string yauld::demangleId(Ctx &ctx, u32 id) {
  string_view name = symName(ctx, id);
  return demangle(ctx, name) + str(fullName(ctx, id).substr(name.size()));
}
string yauld::symbolName(Ctx &ctx, const ObjFile &f, u32 sym) {
  return sym < f.firstGlobal ? demangle(ctx, rawName(ctx, f, sym)) : demangleId(ctx, f.symId[sym - f.firstGlobal]);
}

// The name of the symbol whose range contains the offset, or an empty string.
static string_view enclosingSymbol(Ctx &ctx, const ObjFile &f, const Sec *s, u64 off, int type) {
  for (u32 i = 0; i < f.numSyms; ++i) {
    const ElfSym *sym = &f.syms[i];
    if (i >= f.firstGlobal) {
      u32 id = f.symId[i - f.firstGlobal];
      if (kindOf(ctx, id) != KDefined || ctx.symSec[id] != s || !ctx.symDef[id].file)
        continue;
      sym = &elfSym(ctx, id);
    } else if (f.secOf(*sym) != f.indexOf(s))
      continue;
    if (sym->value <= off && off - sym->value < sym->size && (type == STT_NOTYPE || type == sym->type()))
      return rawName(ctx, f, i);
  }
  return "";
}

string yauld::locationOf(Ctx &ctx, const ObjFile &f, const Sec *s, u64 off) {
  string function = demangle(ctx, enclosingSymbol(ctx, f, s, off, STT_FUNC));
  return f.name() + ":(" + (function.empty() ? "" : "function " + function + ": ") + f.secName(s) + "+" + hex(off) +
         ")";
}

string yauld::sourceOf(Ctx &ctx, const ObjFile &f, const Sec *s, u64 off, string_view name) {
  ctx.e.mutex.lock();
  dwarf::DWARFCache *&cache = ctx.dwarfCaches[&f];
  if (!cache) {
    dwarf::Diags diags;
    cache = new dwarf::DWARFCache(ctx, f, diags);
    for (const dwarf::Diag &d : diags)
      if (d.kind == dwarf::Diag::Report)
        for (string_view line : splitLines(d.msg))
          warn(ctx, str(line));
      else
        warn(ctx, f.name() + ": " + d.msg);
  }
  std::optional<dwarf::DILineInfo> line = cache->getDILineInfo(off, f.headerOf(s));
  if (!line)
    line = cache->getVariableLoc(name);
  ctx.e.mutex.unlock();
  if (line) {
    string number = ":" + std::to_string(line->Line), file = line->FileName.substr(line->FileName.rfind('/') + 1);
    return file + number + (file == line->FileName ? "" : " (" + line->FileName + number + ")");
  }
  string source;
  for (u32 i = 0; i < f.firstGlobal; ++i)
    if (f.syms[i].type() == STT_FILE)
      source = f.strtab + f.syms[i].name;
  return source;
}

string yauld::placeOf(Ctx &ctx, const ObjFile &f, const Sec *s, u64 off) {
  string symbol = demangle(ctx, enclosingSymbol(ctx, f, s, off, STT_NOTYPE));
  return str(f.member.empty() ? f.path : f.member) + ":(" + (symbol.empty() ? f.secName(s) + "+" + hex(off) : symbol) +
         ")" + (f.member.empty() ? "" : " in archive " + str(f.path));
}

// `verb` with the source location, if there is one, above the location in the object file.
static string at(Ctx &ctx, const char *verb, const ObjFile &f, const Sec *s, u64 off, string_view name) {
  string source = sourceOf(ctx, f, s, off, name), head = string("\n>>> ") + verb + " ";
  if (!source.empty())
    head += source + "\n>>>" + string(strlen(verb) + 2, ' ');
  return head + placeOf(ctx, f, s, off);
}

string yauld::referencedBy(Ctx &ctx, const ObjFile &f, const Sec *s, u64 off, string_view name) {
  return at(ctx, "referenced by", f, s, off, name);
}

string yauld::duplicateSymbol(Ctx &ctx, u32 id, const ObjFile &f, u32 sym) {
  string msg = "duplicate symbol: " + demangle(ctx, fullName(ctx, id));
  const Sec *first = ctx.symSec[id];
  u32 second = f.secOf(f.syms[sym]);
  // ld.lld does not know the sections of an object yet when it adds a binary file.
  if (!first || second < firstSec || (f.isBinary && !ctx.objs[ctx.symDef[id].file]->isBinary))
    return msg + "\n>>> defined in " + fileOf(ctx, id) + "\n>>> defined in " + f.name();
  return msg + at(ctx, "defined at", *ctx.objs[ctx.symDef[id].file], first, elfSym(ctx, id).value, symName(ctx, id)) +
         at(ctx, "defined at", f, &f.secs[second], f.syms[sym].value, symName(ctx, id));
}

// Undefined symbols

// If the symbol is defined in a discarded section, the message about that.
static string discardedMessage(Ctx &ctx, const ObjFile &f, u32 sym) {
  const ElfSym &e = f.syms[sym];
  const u32 shndx = f.headerOf(e);
  if (!shndx)
    return "";
  string msg = e.type() == STT_SECTION
                   ? string("relocation refers to a discarded section: ") + (f.shstrtab + f.shdrs[shndx].name)
                   : "relocation refers to a symbol in a discarded section: " + symbolName(ctx, f, sym);
  msg += "\n>>> defined in " + f.name();
  if (f.shdrs[shndx - 1].type != SHT_GROUP)
    return msg;
  for (const Group &g : f.groups) {
    bool isMember = false;
    for (u32 i = 0; i < g.n; ++i)
      isMember |= read<u32>(f.data + g.off + 4 * i) == shndx;
    if (!g.sig || !isMember)
      continue;
    for (ObjFile *o : ctx.liveObjs)
      for (const Group &k : o->groups)
        if (k.sig == g.sig && k.kept) {
          msg += "\n>>> section group signature: " + str(symName(ctx, g.sig)) + "\n>>> prevailing definition is in " +
                 o->name();
          if (sym >= f.firstGlobal)
            msg += "\n>>> or the symbol in the prevailing group had STB_WEAK binding and the symbol in a "
                   "non-prevailing group had STB_GLOBAL binding. Mixing groups with STB_WEAK and STB_GLOBAL binding "
                   "signature is not supported";
          return msg;
        }
  }
  return msg;
}

// The demangled name of a function without its parameters.
static string functionName(string_view mangled) {
  llvm::ItaniumPartialDemangler d;
  char *s = d.partialDemangle(str(mangled).c_str()) ? nullptr : d.getFunctionName(nullptr, nullptr);
  string name = s ? s : "";
  free(s);
  return name;
}

// The line that suggests another symbol for the undefined one of f, or an empty string.
static string suggestion(Ctx &ctx, const ObjFile &f, string_view name) {
  std::unordered_map<string_view, u32> locals;
  for (u32 i = 0; i < f.firstGlobal; ++i)
    if (const ElfSym &s = f.syms[i];
        s.shndx != SHN_UNDEF && s.name && (f.secOf(s) == noSec || f.state[f.secOf(s)].load(relaxed) & Live))
      locals.try_emplace(f.strtab + s.name, i);
  auto describe = [&](const string &name, const string &file, const char *before, const char *after) {
    return string("\n>>> did you mean") + before + name + after + "\n>>> defined in: " + file;
  };
  auto isDefined = [&](u32 id) {
    u32 kind = kindOf(ctx, id);
    return kind != KNone && kind != KUndef;
  };
  auto global = [&](u32 id, const char *before = ": ", const char *after = "") {
    return describe(demangleId(ctx, id), fileOf(ctx, id), before, after);
  };
  auto local = [&](u32 sym, const char *before = ": ", const char *after = "") {
    return describe(symbolName(ctx, f, sym), f.name(), before, after);
  };
  auto find = [&](const string &s, const char *before = ": ") -> string {
    if (auto it = locals.find(s); it != locals.end())
      return local(it->second, before);
    u32 id = findSymbol(ctx, s);
    return id && isDefined(id) ? global(id, before) : "";
  };

  // All names at edit distance 1, and those with two neighbours exchanged.
  for (size_t i = 0; i <= name.size(); ++i) {
    string before = str(name.substr(0, i));
    for (size_t replaced = 0; replaced < 2 && i + replaced <= name.size(); ++replaced) {
      string s = before + "0" + str(name.substr(i + replaced));
      for (char c = '0'; c <= 'z'; ++c) {
        s[i] = c;
        if (string r = find(s); !r.empty())
          return r;
      }
    }
    if (i + 1 < name.size()) {
      string s = str(name);
      std::swap(s[i], s[i + 1]);
      if (string r = find(s); !r.empty())
        return r;
    }
    if (i < name.size())
      if (string r = find(before + str(name.substr(i + 1))); !r.empty())
        return r;
  }

  auto sameLetters = [&](string_view s) {
    return s.size() == name.size() && !strncasecmp(s.data(), name.data(), s.size());
  };
  for (auto [s, sym] : locals)
    if (sameLetters(s))
      return local(sym);
  for (u32 id : ctx.symVector)
    if (isDefined(id) && sameLetters(symName(ctx, id)))
      return global(id);
  for (DsoFile *d : ctx.liveDsos)
    for (u32 i = d->firstGlobal; i < d->numSyms; ++i)
      if (u16 v = d->versionOf(i); v & 0x8000 && (v & 0x7fff) < d->verdefs.n && d->verdefs[v & 0x7fff] &&
                                   d->syms[i].shndx != SHN_UNDEF && sameLetters(d->strtab + d->syms[i].name))
        return describe(demangle(ctx, d->strtab + d->syms[i].name) + "@" + d->verdefs[v & 0x7fff], d->name(), ": ", "");

  // A missing extern "C", on either side.
  if (name.starts_with("_Z"))
    return find(functionName(name), ": extern \"C\" ");
  auto isFunction = [&](string_view s) { return s.find(name) != string_view::npos && functionName(s) == name; };
  const char *before = " to declare ", *after = " as extern \"C\"?";
  for (auto [s, sym] : locals)
    if (isFunction(s))
      return local(sym, before, after);
  for (u32 id : ctx.symVector)
    if (isFunction(symName(ctx, id)))
      return global(id, before, after);
  return "";
}

Unresolved yauld::policyFor(Ctx &ctx, u32 id) {
  if (ctx.symState[id] & Versioned) // The file for a Verneed is not known.
    return Unresolved::Error;
  if (id && ctx.symState[id] & Weak)
    return Unresolved::Ignore;
  Unresolved r = id && !visOf(ctx, id) ? ctx.arg.unresolved : Unresolved::Error;
  return r == Unresolved::Error && ctx.e.noinhibitExec ? Unresolved::Warn : r;
}

void yauld::errorWithScript(Ctx &ctx, const string &msg, const char *tag, const string &name) {
  const string &script = ctx.arg.errorHandlingScript;
  pid_t pid;
  int status = 0;
  const char *argv[] = {script.c_str(), tag, name.c_str(), nullptr};
  if (script.empty())
    return error(ctx, msg);
  bool executed = !posix_spawn(&pid, script.c_str(), nullptr, nullptr, (char **)argv, environ);
  while (executed && waitpid(pid, &status, 0) < 0 && errno == EINTR)
    ;
  int code = WEXITSTATUS(status);
  if (executed && !status)
    return error(ctx, msg);
  // Both messages count as one error.
  u64 limit = std::exchange(ctx.e.limit, 0);
  error(ctx, msg);
  ctx.e.limit = limit;
  --ctx.e.count;
  error(ctx, "error handling script '" + script + "' " +
                 (!executed || (WIFEXITED(status) && (code == 126 || code == 127)) ? "failed to execute"
                  : WIFSIGNALED(status) ? "crashed or timeout"
                                        : "exited with code " + std::to_string(code)));
}

void yauld::reportUndefined(Ctx &ctx, Vec<UndefRef> &refs) {
  std::sort(refs.begin(), refs.end(), [](const UndefRef &a, const UndefRef &b) { return a.key < b.key; });
  std::unordered_map<u64, u32> indexOf;
  std::vector<std::vector<const UndefRef *>> symbols; // the references by symbol
  for (const UndefRef &r : refs) {
    const ObjFile &f = *r.file;
    u64 symbol = r.sym < f.firstGlobal ? u64(f.id) << 32 | r.sym : f.symId[r.sym - f.firstGlobal];
    auto [it, isNew] = indexOf.try_emplace(symbol, symbols.size());
    if (isNew)
      symbols.emplace_back();
    symbols[it->second].push_back(&r);
  }
  for (const auto &uses : symbols) {
    const UndefRef &r = *uses[0];
    bool suggest = &r - refs.begin() < 2; // as lld: a second reference to one symbol counts
    u32 id = r.sym < r.file->firstGlobal ? 0 : r.file->symId[r.sym - r.file->firstGlobal];
    SymDef d = id ? ctx.symDef[id] : SymDef{r.file->id, r.sym};
    bool inObject = d.file && !(d.file & dsoBit); // the first reference, or the definition in a discarded section
    const ObjFile &f = inObject ? *ctx.objs[d.file] : *r.file;
    string_view name = rawName(ctx, *r.file, r.sym);
    string msg = inObject ? discardedMessage(ctx, f, d.sym) : "";
    if (!msg.empty())
      suggest &= !(f.state[f.secOf(f.syms[d.sym])].load(relaxed) & Discarded) && !name.empty();
    else {
      const char *visibility[] = {"", "internal ", "hidden ", "protected "};
      msg = string("undefined ") + visibility[id ? visOf(ctx, id) : 0] + "symbol: " + symbolName(ctx, *r.file, r.sym);
    }
    size_t shown = std::min<size_t>(uses.size(), 3);
    for (const UndefRef *use : std::span(uses).first(shown)) {
      // Without line numbers, the variable that contains the reference may have a declaration.
      string_view variable = enclosingSymbol(ctx, *use->file, use->sec, use->off, STT_NOTYPE);
      msg += referencedBy(ctx, *use->file, use->sec, use->off, variable.empty() ? name : variable);
    }
    if (uses.size() > shown)
      msg += "\n>>> referenced " + std::to_string(uses.size() - shown) + " more times";
    if (suggest)
      msg += suggestion(ctx, f, name);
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
}

FILE *yauld::openReport(Ctx &ctx, const string &path, const char *cannotOpen) {
  if (path == "-")
    return stdout;
  FILE *f = fopen(path.c_str(), ctx.openedReports.insert(path).second ? "w" : "a");
  if (!f)
    error(ctx, cannotOpen + path + ": " + strerror(errno));
  return f;
}
bool yauld::isWritten(FILE *f) {
  const bool failed = ferror(f); // fclose() does not tell.
  return !(f == stdout ? fflush : fclose)(f) && !failed;
}
void yauld::closeReport(Ctx &ctx, FILE *f, const string &path) {
  if (!isWritten(f))
    error(ctx, "cannot write " + path + ": " + strerror(errno));
}

void yauld::reportExtractions(Ctx &ctx) {
  std::vector<std::pair<u32, Backref>> backrefs(ctx.backrefs.begin(), ctx.backrefs.end());
  std::sort(backrefs.begin(), backrefs.end(), [](auto &a, auto &b) { return a.second.index < b.second.index; });
  for (auto &[id, b] : backrefs) {
    string to = fileName(ctx, b.file);
    // For example *.o with --start-lib, and *.a(*.o)
    const std::vector<GlobPattern> &exclude = ctx.arg.warnBackrefsExclude;
    if (std::none_of(exclude.begin(), exclude.end(), [&](const GlobPattern &p) { return p.match(to); }))
      warn(ctx, "backward reference detected: " + str(symName(ctx, id)) + " in " + fileName(ctx, b.from) +
                    " refers to " + to);
  }

  if (const string &path = ctx.arg.printArchiveStats; !path.empty())
    if (FILE *out = openReport(ctx, path, "--print-archive-stats=: cannot open ")) {
      std::unordered_map<string_view, u32> extracted;
      for (const ObjFile *f : ctx.liveObjs)
        if (!f->member.empty())
          ++extracted[f->path];
      fputs("members\textracted\tarchive\n", out);
      for (auto &[archive, members] : ctx.archiveUses)
        fprintf(out, "%u\t%u\t%s\n", members, std::exchange(extracted[archive], 0), archive.c_str());
      closeReport(ctx, out, path);
    }
  if (const string &path = ctx.arg.whyExtract; !path.empty())
    if (FILE *out = openReport(ctx, path, "cannot open --why-extract= file ")) {
      fputs("reference\textracted\tsymbol\n", out);
      for (const Extraction &e : ctx.extractions)
        fprintf(out, "%s\t%s\t%s\n", e.from.c_str(), fileName(ctx, e.file).c_str(), demangleId(ctx, e.id).c_str());
      closeReport(ctx, out, path);
    }
}
