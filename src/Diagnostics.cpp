// Messages about symbols and relocations.
#include "MarkLive.h"
#include <algorithm>
#include <strings.h>
#include <unordered_map>

string relocName(u32 type) {
  static const char *const names[] = {"R_X86_64_NONE",
                                      "R_X86_64_64",
                                      "R_X86_64_PC32",
                                      "R_X86_64_GOT32",
                                      "R_X86_64_PLT32",
                                      "R_X86_64_COPY",
                                      "R_X86_64_GLOB_DAT",
                                      "R_X86_64_JUMP_SLOT",
                                      "R_X86_64_RELATIVE",
                                      "R_X86_64_GOTPCREL",
                                      "R_X86_64_32",
                                      "R_X86_64_32S",
                                      "R_X86_64_16",
                                      "R_X86_64_PC16",
                                      "R_X86_64_8",
                                      "R_X86_64_PC8",
                                      "R_X86_64_DTPMOD64",
                                      "R_X86_64_DTPOFF64",
                                      "R_X86_64_TPOFF64",
                                      "R_X86_64_TLSGD",
                                      "R_X86_64_TLSLD",
                                      "R_X86_64_DTPOFF32",
                                      "R_X86_64_GOTTPOFF",
                                      "R_X86_64_TPOFF32",
                                      "R_X86_64_PC64",
                                      "R_X86_64_GOTOFF64",
                                      "R_X86_64_GOTPC32",
                                      "R_X86_64_GOT64",
                                      "R_X86_64_GOTPCREL64",
                                      "R_X86_64_GOTPC64",
                                      "R_X86_64_GOTPLT64",
                                      "R_X86_64_PLTOFF64",
                                      "R_X86_64_SIZE32",
                                      "R_X86_64_SIZE64",
                                      "R_X86_64_GOTPC32_TLSDESC",
                                      "R_X86_64_TLSDESC_CALL",
                                      "R_X86_64_TLSDESC",
                                      "R_X86_64_IRELATIVE",
                                      "R_X86_64_RELATIVE64",
                                      "",
                                      "",
                                      "R_X86_64_GOTPCRELX",
                                      "R_X86_64_REX_GOTPCRELX"};
  return type < std::size(names) && *names[type] ? names[type] : "Unknown (" + std::to_string(type) + ")";
}

string fileOf(Ctx &ctx, u32 id) {
  u32 file = ctx.symDef[id].file;
  // A definition that became undefined: the shared library is not needed.
  bool demoted = file & dsoBit && kindOf(ctx, id) == KUndef && elfSym(ctx, id).shndx != SHN_UNDEF;
  return !file || demoted ? "<internal>" : file & dsoBit ? dsoOf(ctx, id).name() : ctx.objs[file]->name();
}

string symbolName(Ctx &ctx, const ObjFile &f, u32 sym) {
  return demangle(ctx, sym < f.firstGlobal ? string_view(f.strtab + f.syms[sym].name)
                                           : symName(ctx, f.symId[sym - f.firstGlobal]));
}

// The name of the symbol whose range contains the offset, or an empty string.
static string enclosingSymbol(Ctx &ctx, const ObjFile &f, const Sec *s, u64 off, int type) {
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
      return symbolName(ctx, f, i);
  }
  return "";
}

string locationOf(Ctx &ctx, const ObjFile &f, const Sec *s, u64 off) {
  string function = enclosingSymbol(ctx, f, s, off, STT_FUNC);
  return f.name() + ":(" + (function.empty() ? "" : "function " + function + ": ") + f.secName(s) + "+" + hex(off) +
         ")";
}

// The source file, or an empty string.
static string sourceOf(const ObjFile &f) {
  string name;
  for (u32 i = 0; i < f.firstGlobal; ++i)
    if (f.syms[i].type() == STT_FILE)
      name = f.strtab + f.syms[i].name;
  return name;
}

string placeOf(Ctx &ctx, const ObjFile &f, const Sec *s, u64 off) {
  string symbol = enclosingSymbol(ctx, f, s, off, STT_NOTYPE);
  return str(f.member.empty() ? f.path : f.member) + ":(" + (symbol.empty() ? f.secName(s) + "+" + hex(off) : symbol) +
         ")" + (f.member.empty() ? "" : " in archive " + str(f.path));
}

// `verb` with the source location, if there is one, above the location in the object file.
static string at(Ctx &ctx, const char *verb, const ObjFile &f, const Sec *s, u64 off) {
  string source = sourceOf(f), head = string("\n>>> ") + verb + " ";
  if (!source.empty())
    head += source + "\n>>>" + string(strlen(verb) + 2, ' ');
  return head + placeOf(ctx, f, s, off);
}

string referencedBy(Ctx &ctx, const ObjFile &f, const Sec *s, u64 off) { return at(ctx, "referenced by", f, s, off); }

string duplicateSymbol(Ctx &ctx, u32 id, const ObjFile &f, u32 sym) {
  string msg = "duplicate symbol: " + demangle(ctx, symName(ctx, id));
  const Sec *first = ctx.symSec[id];
  u32 second = f.secOf(f.syms[sym]);
  if (!first || second < firstSec)
    return msg + "\n>>> defined in " + fileOf(ctx, id) + "\n>>> defined in " + f.name();
  return msg + at(ctx, "defined at", *ctx.objs[ctx.symDef[id].file], first, elfSym(ctx, id).value) +
         at(ctx, "defined at", f, &f.secs[second], f.syms[sym].value);
}

// Undefined symbols

// If the symbol is defined in a discarded section, the message about that.
static string discardedMessage(Ctx &ctx, const ObjFile &f, u32 sym) {
  const ElfSym &e = f.syms[sym];
  if (e.shndx == SHN_UNDEF || e.shndx >= SHN_LORESERVE)
    return "";
  string msg = e.type() == STT_SECTION
                   ? string("relocation refers to a discarded section: ") + (f.shstrtab + f.shdrs[e.shndx].name)
                   : "relocation refers to a symbol in a discarded section: " + symbolName(ctx, f, sym);
  msg += "\n>>> defined in " + f.name();
  if (f.shdrs[e.shndx - 1].type != SHT_GROUP)
    return msg;
  for (const Group &g : f.groups) {
    auto has = [&](const Group &g, const ObjFile &f, u32 shndx) {
      for (u32 i = 0; i < g.n; ++i)
        if (read<u32>(f.data + g.off + 4 * i) == shndx)
          return true;
      return false;
    };
    if (!g.sig || !has(g, f, e.shndx))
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

// The line that suggests another symbol for the undefined one of f, or an empty string.
static string suggestion(Ctx &ctx, const ObjFile &f, string_view name) {
  std::unordered_map<string_view, u32> locals;
  for (u32 i = 0; i < f.firstGlobal; ++i)
    if (const ElfSym &s = f.syms[i]; s.shndx != SHN_UNDEF && s.name && !(f.state[f.secOf(s)].load(relaxed) & Discarded))
      locals.try_emplace(f.strtab + s.name, i);
  auto describe = [&](const string &name, const string &file, const char *before, const char *after) {
    return string("\n>>> did you mean") + before + name + after + "\n>>> defined in: " + file;
  };
  auto isDefined = [&](u32 id) {
    u32 kind = kindOf(ctx, id);
    return kind != KNone && kind != KUndef;
  };
  auto global = [&](u32 id, const char *before = ": ", const char *after = "") {
    return describe(demangle(ctx, symName(ctx, id)), fileOf(ctx, id), before, after);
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
    string s = str(name.substr(0, i)) + "0" + str(name.substr(i));
    for (char c = '0'; c <= 'z'; ++c) {
      s[i] = c;
      if (string r = find(s); !r.empty())
        return r;
    }
    if (i == name.size())
      break;
    s = name;
    for (char c = '0'; c <= 'z'; ++c) {
      s[i] = c;
      if (string r = find(s); !r.empty())
        return r;
    }
    if (i + 1 < name.size()) {
      s[i] = name[i + 1];
      s[i + 1] = name[i];
      if (string r = find(s); !r.empty())
        return r;
    }
    if (string r = find(str(name.substr(0, i)) + str(name.substr(i + 1))); !r.empty())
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
  if (name.starts_with("_Z")) {
    string d = demangle(name);
    return find(d.substr(0, d.find('(')), ": extern \"C\" ");
  }
  auto isFunction = [&](string_view s) { return s.starts_with("_Z") && demangle(s).starts_with(str(name) + "("); };
  const char *before = " to declare ", *after = " as extern \"C\"?";
  for (auto [s, sym] : locals)
    if (isFunction(s))
      return local(sym, before, after);
  for (u32 id : ctx.symVector)
    if (isFunction(symName(ctx, id)))
      return global(id, before, after);
  return "";
}

void reportUndefined(Ctx &ctx, Vec<UndefRef> &refs) {
  std::sort(refs.begin(), refs.end(), [](const UndefRef &a, const UndefRef &b) { return a.key < b.key; });
  std::unordered_map<u64, u32> indexOf;
  std::vector<std::vector<const UndefRef *>> symbols; // the references by symbol
  std::vector<bool> suggest;
  for (const UndefRef &r : refs) {
    const ObjFile &f = *r.file;
    u64 symbol = r.sym < f.firstGlobal ? u64(f.id) << 32 | r.sym : f.symId[r.sym - f.firstGlobal];
    auto [it, isNew] = indexOf.try_emplace(symbol, symbols.size());
    if (isNew) {
      symbols.emplace_back();
      suggest.push_back(&r - refs.begin() < 2); // as lld: a second reference to one symbol counts
    }
    symbols[it->second].push_back(&r);
  }
  for (size_t k = 0; k < symbols.size(); ++k) {
    const UndefRef &r = *symbols[k][0];
    u32 id = r.sym < r.file->firstGlobal ? 0 : r.file->symId[r.sym - r.file->firstGlobal];
    SymDef d = id ? ctx.symDef[id] : SymDef{r.file->id, r.sym};
    bool inObject = d.file && !(d.file & dsoBit); // the first reference, or the definition in a discarded section
    const ObjFile &f = inObject ? *ctx.objs[d.file] : *r.file;
    string_view name = id ? symName(ctx, id) : string_view(r.file->strtab + r.file->syms[r.sym].name);
    string msg = inObject ? discardedMessage(ctx, f, d.sym) : "";
    if (!msg.empty())
      suggest[k] = false;
    else {
      const char *visibility[] = {"", "internal ", "hidden ", "protected "};
      msg = string("undefined ") + visibility[id ? visOf(ctx, id) : 0] + "symbol: " + demangle(ctx, name);
    }
    size_t shown = std::min<size_t>(symbols[k].size(), 3);
    for (size_t i = 0; i < shown; ++i)
      msg += referencedBy(ctx, *symbols[k][i]->file, symbols[k][i]->sec, symbols[k][i]->off);
    if (symbols[k].size() > shown)
      msg += "\n>>> referenced " + std::to_string(symbols[k].size() - shown) + " more times";
    if (suggest[k])
      msg += suggestion(ctx, f, name);
    if (name.starts_with("_ZTV"))
      msg += "\n>>> the vtable symbol may be undefined because the class is missing its key function "
             "(see https://lld.llvm.org/missingkeyfunction)";
    if (ctx.arg.gcSections && name.starts_with("__start_"))
      msg += "\n>>> the encapsulation symbol needs to be retained under --gc-sections properly; consider "
             "-z nostart-stop-gc (see https://lld.llvm.org/ELF/start-stop-gc)";
    error(ctx, msg);
  }
}
