// Symbol resolution: serial and exact as in lld, while other threads digest the files.
#include "Glob.h"
#include "LinkerScript.h"
#include "MarkLive.h"
#include <algorithm>

using namespace yauld;

static const ElfSym &symOf(Ctx &ctx, SymDef d) {
  return d.file & dsoBit ? ctx.dsos[d.file & ~dsoBit]->syms[d.sym] : ctx.objs[d.file]->syms[d.sym];
}
const ElfSym &yauld::elfSym(Ctx &ctx, u32 id) { return symOf(ctx, ctx.symDef[id]); }

static u32 insertId(Ctx &ctx, u32 id) {
  if (!(ctx.symState[id] & Inserted)) {
    ctx.symState[id] |= Inserted;
    ctx.symVector.push(id);
  }
  return id;
}
u32 yauld::insertSymbol(Ctx &ctx, string_view name) {
  size_t at = name.find('@');
  if (likely(at == string_view::npos))
    return insertId(ctx, intern(ctx, name));
  bool isDefault = name.substr(at).starts_with("@@");
  u32 id = insertId(ctx, intern(ctx, isDefault ? name.substr(0, at) : name));
  ctx.symState[id] |= Versioned;
  ctx.versionedNames[id] = name;
  return id;
}
// Names with '@' have no ids yet.
static u32 insertGlobal(Ctx &ctx, ObjFile &f, u32 i) {
  if (u32 id = f.symId[i]; likely(id))
    return insertId(ctx, id);
  return f.symId[i] = insertSymbol(ctx, f.strtab + f.syms[f.firstGlobal + i].name);
}

// Returns whether the file is for the target.
template <class T> static bool waitDigest(Ctx &ctx, T &f) {
  while (f.digestState.load(acquire) < DigestDone)
    if (!digestNow(ctx, f) && !digestNext(ctx))
      spinUntil([&] { return f.digestState.load(acquire) >= DigestDone; });
  if (likely(f.digestState.load(relaxed) == DigestDone))
    return true;
  // lld: isCompatible
  const string &target = ctx.arg.bfdName.empty() ? ctx.arg.emulation : ctx.arg.bfdName;
  string other = !target.empty()  ? target
                 : ctx.liveObjs.n ? ctx.liveObjs[0]->name()
                 : ctx.liveDsos.n ? ctx.liveDsos[0]->name()
                                  : "";
  errorOrWarn(ctx, f.name() + " is incompatible" + (other.empty() ? "" : " with " + other));
  return false;
}

static u32 bindingOf(u8 info) { return info & IWeak ? Weak : info & IUnique ? Unique : 0; }

// lld: Symbol::resolve(CommonSymbol)
static void resolveCommon(Ctx &ctx, const ObjFile &f, u32 i) {
  const ElfSym &sym = f.syms[f.firstGlobal + i];
  u8 info = f.symInfo[i];
  u32 id = f.symId[i], st = mergeVisibility(ctx.symState[id], info & IVis) | UsedInObj, kind = st & KindMask;
  if (!sym.value || sym.value >= UINT32_MAX)
    errorOrWarn(ctx, f.name() + ": common symbol '" + str(symName(ctx, id)) +
                         "' has invalid alignment: " + std::to_string(sym.value));
  if (st & IsCommon) {
    if (ctx.arg.warnCommon)
      warn(ctx, "multiple common of " + str(symName(ctx, id)));
    Common &c = ctx.commons[id];
    c.align = std::max(c.align, sym.value);
    if (c.size < sym.size) {
      c.size = sym.size;
      ctx.symDef[id] = {f.id, f.firstGlobal + i};
    }
  } else if (kind == KDefined && !(st & Weak)) {
    if (ctx.arg.warnCommon)
      warn(ctx, "common " + str(symName(ctx, id)) + " is overridden");
  } else {
    u64 sharedSize = kind == KShared ? u64(elfSym(ctx, id).size) : 0;
    ctx.commons[id] = {sym.value, std::max(u64(sym.size), sharedSize), sym.type()};
    st = (st & ~(KindMask | BindingMask)) | KDefined | IsCommon | bindingOf(info);
    ctx.symDef[id] = {f.id, f.firstGlobal + i};
    traceSymbol(ctx, id, st, f.id, "common definition of");
  }
  ctx.symState[id] = st;
}

// lld: ObjFile::parse up to the undefined symbols, which run() handles because they may extract other files.
static void beginObject(Ctx &ctx, ObjFile &f, u32 cause = 0, u32 from = 0) {
  f.extracted = true;
  ctx.script->hasDescriptions |= f.callGraph && ctx.arg.callGraphSort; // to order input sections
  if (ctx.arg.trace)
    puts(f.name().c_str());
  if (f.problem)
    failFile(ctx, f, f.problem);
  if (f.needsExecStack)
    errorOrWarn(ctx, f.name() + ": requires an executable stack, but -z execstack is not specified");
  if (ctx.arg.icf == Config::FoldSafe && f.addrsig && !f.shdrs[f.addrsig].link)
    warn(ctx, f.name() + ": --icf=safe conservatively ignores SHT_LLVM_ADDRSIG [index " + std::to_string(f.addrsig) +
                  "] with sh_link=0 (likely created using objcopy or ld -r)");
  for (Dependent d : f.dependents)
    if (f.secs[d.sec].flags & SLinkOrder && f.secs[d.on].flags & (SPieces | SEh))
      error(ctx, "a section " + f.secName(&f.secs[d.sec]) +
                     " with SHF_LINK_ORDER should not refer a non-regular section: " + f.name() + ":(" +
                     f.secName(&f.secs[d.on]) + ")");
  if (f.hasDependentLibraries)
    findDependentLibraries(ctx, f);
  for (Group &g : f.groups)
    if (g.sig) {
      g.kept = !(ctx.symState[g.sig] & ComdatKept);
      ctx.symState[g.sig] |= ComdatKept;
    }
  f.pos = ctx.liveObjs.n;
  ctx.liveObjs.push(&f);
  u32 n = f.numSyms - f.firstGlobal;
  for (u32 i = 0; i < n; ++i) {
    if (i + 8 < n)
      prefetch(&ctx.symState[f.symId[i + 8]]);
    insertGlobal(ctx, f, i);
  }
  for (u32 i = 0; i < n; ++i) {
    u8 info = f.symInfo[i];
    if (!(info & IDefined))
      continue;
    u32 id = f.symId[i], st = mergeVisibility(ctx.symState[id], info & IVis) | UsedInObj;
    if (unlikely(info & ICommon)) {
      resolveCommon(ctx, f, i);
      continue;
    }
    if (unlikely(st & IsCommon && ctx.arg.warnCommon))
      warn(ctx, "common " + str(symName(ctx, id)) + " is overridden");
    if ((st & KindMask) != KDefined ||
        (st & (BindingMask | IsCommon) && !(info & (st & IsCommon ? IWeak : IWeak | IUnique)))) {
      st = (st & ~(KindMask | BindingMask | IsCommon)) | KDefined | bindingOf(info);
      ctx.symDef[id] = {f.id, f.firstGlobal + i};
      traceSymbol(ctx, id, st, f.id, "definition of");
    }
    ctx.symState[id] = st;
  }
  ctx.resolveStack.push({&f, 0, false, cause, from});
}

// lld: Symbol::resolve(Undefined). Returns the file to extract.
static ObjFile *resolveUndefined(Ctx &ctx, u32 id, u8 info, SymDef ref) {
  u32 st = mergeVisibility(ctx.symState[id], info & IVis), kind = st & KindMask, binding = bindingOf(info);
  ObjFile *extract = nullptr;
  bool fromObj = !(ref.file & dsoBit);
  traceSymbol(ctx, id, st, ref.file, "reference to");
  if (kind == KNone || (kind == KShared && info & IVis)) {
    st = (st & ~(KindMask | BindingMask)) | KUndef | binding;
    ctx.symDef[id] = ref;
  } else if (kind == KLazy) {
    if (binding == Weak)
      st = withType((st & ~BindingMask) | Weak, ref.file ? symOf(ctx, ref).type() : 0);
    else
      extract = ctx.objs[ctx.symDef[id].file];
  } else if (fromObj && kind != KDefined) {
    if (binding != Weak || !(st & Referenced))
      st = (st & ~BindingMask) | binding;
    if (!ctx.symDef[id].file) // --undefined
      ctx.symDef[id] = ref;
  }
  ctx.symState[id] = st;
  return extract;
}

// fr: an object that has been extracted, together with those that it needs
static void recordExtraction(Ctx &ctx, const ResolveFrame &fr) {
  u32 file = ctx.symDef[fr.cause].file;
  if (!ctx.arg.whyExtract.empty())
    ctx.extractions.push_back({fileName(ctx, fr.from), file, fr.cause});
  if (ctx.arg.warnBackrefs && fr.f->order < orderOf(ctx, fr.from) && !(ctx.symState[fr.cause] & Weak))
    ctx.backrefs.try_emplace(fr.cause, Backref{fr.from, file, ctx.nextBackref++});
}

// A definition in a later archive, too, makes the extraction of the earlier one harmless.
static void dismissBackref(Ctx &ctx, u32 id) {
  if (kindOf(ctx, id) == KDefined && !(ctx.symState[id] & IsCommon))
    ctx.backrefs.erase(id);
}

static void run(Ctx &ctx) {
  while (ctx.resolveStack.n) {
    ResolveFrame &fr = ctx.resolveStack.back();
    ObjFile &f = *fr.f;
    u32 n = f.numSyms - f.firstGlobal;
    ObjFile *extract = nullptr;
    u32 cause = 0, from = f.id;
    if (fr.lazy) {
      // lld: ObjFile::parseLazy
      while (fr.next < n && !f.extracted && !extract) {
        u32 i = fr.next++;
        if (i + 8 < n)
          prefetch(&ctx.symState[f.symId[i + 8]]);
        if (!(f.symInfo[i] & IDefined))
          continue;
        u32 id = insertGlobal(ctx, f, i), st = ctx.symState[id], kind = st & KindMask;
        if (kind == KUndef && !(st & Weak)) {
          extract = &f;
          cause = id;
          from = ctx.symDef[id].file;
        } else if (kind == KNone || kind == KUndef) {
          ctx.symState[id] = withType((st & ~KindMask) | KLazy, kind == KUndef ? typeOf(ctx, id) : 0);
          ctx.symDef[id] = {f.id, f.firstGlobal + i};
          traceSymbol(ctx, id, st, f.id, "lazy definition of");
        } else if (unlikely(!ctx.backrefs.empty()))
          dismissBackref(ctx, id);
      }
    } else {
      while (fr.next < n && !extract) {
        u32 i = fr.next++;
        if (f.symInfo[i] & IDefined)
          continue;
        u32 id = cause = f.symId[i];
        extract = resolveUndefined(ctx, id, f.symInfo[i], {f.id, f.firstGlobal + i});
        ctx.symState[id] |= UsedInObj | Referenced;
      }
    }
    if (extract)
      beginObject(ctx, *extract, cause, from);
    else {
      if (fr.cause)
        recordExtraction(ctx, fr);
      ctx.resolveStack.pop();
    }
  }
}

static void addShared(Ctx &ctx, DsoFile &f) {
  if (ctx.arg.trace)
    puts(str(f.path).c_str());
  if (auto [it, inserted] = ctx.sonames.try_emplace(f.soname, &f); !inserted) {
    if (!f.asNeeded)
      it->second->needed.store(true, relaxed);
    return;
  }
  f.needed.store(!f.asNeeded, relaxed);
  ctx.liveDsos.push(&f);
  u32 file = f.id | dsoBit;
  auto define = [&](u32 i, u32 id) {
    const ElfSym &sym = f.syms[i];
    insertId(ctx, id);
    u32 binding = sym.binding() == STB_WEAK ? Weak : sym.binding() == STB_GNU_UNIQUE ? Unique : 0;
    u32 st = ctx.symState[id] | Exported | DsoDefined, kind = st & KindMask;
    if (unlikely(st & IsCommon)) {
      Common &c = ctx.commons[id];
      c.size = std::max(c.size, u64(sym.size));
      ctx.symState[id] = st;
      return;
    }
    traceSymbol(ctx, id, st, file, "shared definition of");
    if (kind == KNone || (!(st & VisMask) && (kind == KUndef || kind == KLazy))) {
      if (kind == KNone)
        st = (st & ~BindingMask) | binding;
      st = (st & ~KindMask) | KShared;
      ctx.symDef[id] = {file, i};
    }
    ctx.symState[id] = st;
  };
  for (u32 i = f.firstGlobal; i < f.numSyms; ++i) {
    u32 id = f.symId[i - f.firstGlobal], versioned = f.versionedId[i - f.firstGlobal];
    const ElfSym &sym = f.syms[i];
    if (!id && !versioned) {
      u32 ver = f.versionOf(i) & 0x7fff;
      error(ctx, string("corrupt input file: version ") + (sym.shndx == SHN_UNDEF ? "need" : "definition") + " index " +
                     std::to_string(ver) + " for symbol " + (f.strtab + sym.name) +
                     " is out of bounds\n>>> defined in " + f.name());
      continue;
    }
    if (sym.shndx == SHN_UNDEF) {
      id = insertId(ctx, id);
      ctx.symState[id] |= f.versionOf(i) > VER_NDX_GLOBAL ? Versioned : 0;
      u8 info = (sym.other & 3) | (sym.binding() == STB_WEAK ? IWeak : 0);
      ObjFile *extract = resolveUndefined(ctx, id, info, {file, i});
      ctx.symState[id] |= Exported;
      if (extract) {
        beginObject(ctx, *extract, id, file);
        run(ctx);
      }
      continue;
    }
    if (id)
      define(i, id);
    if (versioned) {
      define(i, versioned);
      ctx.symState[versioned] |= Versioned;
    }
  }
}

// Their sections follow those of all other files.
static void moveBinaryFiles(Ctx &ctx) {
  std::stable_partition(ctx.liveObjs.begin(), ctx.liveObjs.end(), [](ObjFile *f) { return !f->isBinary; });
  for (u32 i = 0; i < ctx.liveObjs.n; ++i)
    ctx.liveObjs[i]->pos = i;
}

ObjFile *yauld::addInternalObj(Ctx &ctx, u32 n) {
  ObjFile *f = new (alloc<ObjFile>()) ObjFile{};
  f->path = "<internal>";
  f->id = ctx.objs.size();
  f->numSecs = firstSec + n;
  f->secs = alloc<Sec>(f->numSecs);
  f->names = alloc<string_view>(f->numSecs);
  f->state = alloc<atomic<u8>>(f->numSecs);
  f->secOff = alloc<u64>(f->numSecs);
  ctx.objs.push_back(f);
  return f;
}

// lld's version string is the last input of .comment.
static void addVersionString(Ctx &ctx) {
  if (ctx.arg.relocatable)
    return;
  const char *env = getenv("LLD_VERSION");
  string_view s = save(env && *env ? env : "Linker: LLD 24.0.0");
  ObjFile *f = addInternalObj(ctx, 1);
  f->data = (const u8 *)s.data();
  f->pos = ctx.liveObjs.n;
  Sec &sec = f->secs[firstSec];
  sec.size = s.size() + 1;
  sec.file = f->id;
  sec.osec = OComment;
  f->names[firstSec] = ".comment";
  sec.entsize = 1;
  sec.flags = SMerge | SStrings | SPieces;
  sec.type = SHT_PROGBITS;
  f->merges.push({&sec, f->data, 0, 0, nullptr, nullptr, nullptr, 0, 0});
  ctx.liveObjs.push(f);
}

// lld: replaceCommonSymbols. Gives the common symbols sections of a file that precedes all others.
void yauld::addCommonSections(Ctx &ctx) {
  for (ObjFile *f : ctx.liveObjs) {
    u32 n = f->numSyms - f->firstGlobal;
    if (std::any_of(f->symInfo, f->symInfo + n, [](u8 info) { return info & ICommon; }))
      for (u32 i = 0; i < n; ++i)
        if (u32 id = f->symId[i]; ctx.symState[id] & IsCommon) {
          ctx.symState[id] &= ~IsCommon;
          ctx.commonSyms.push(id);
        }
  }
  ObjFile *f = ctx.commonFile = addInternalObj(ctx, ctx.commonSyms.n);
  for (u32 i = 0; i < ctx.commonSyms.n; ++i) {
    u32 id = ctx.commonSyms[i];
    const Common &c = ctx.commons[id];
    if (c.align & (c.align - 1))
      errorOrWarn(ctx, fileOf(ctx, id) + ":(COMMON): sh_addralign is not a power of 2");
    Sec &s = f->secs[firstSec + i];
    setSize(ctx, s, c.size);
    s.file = f->id;
    s.osec = OBss;
    f->names[firstSec + i] = "COMMON";
    s.flags = SAlloc | SWrite | SNobits;
    if (ctx.script->keeps && isKept(ctx, *ctx.objs[ctx.symDef[id].file], "COMMON", SHF_ALLOC | SHF_WRITE))
      s.flags |= SRoot;
    s.type = SHT_NOBITS;
    s.p2align = c.align & (c.align - 1) ? 0 : __builtin_ctzll(c.align | 1ull << 32);
    ctx.symSec[id] = &s;
    ctx.symFlags[id].store(Plain, relaxed);
    traceSymbol(ctx, id, ctx.symState[id], ctx.symDef[id].file, "definition of");
    const ElfSym &sym = elfSym(ctx, id);
    overwrite(&sym.info, u8((sym.info & 0xf0) | c.type));
    overwrite(&sym.value, u64(0));
    overwrite(&sym.size, c.size);
  }
  ctx.liveObjs.push(nullptr);
  for (u32 i = ctx.liveObjs.n - 1; i; --i) {
    ctx.liveObjs[i] = ctx.liveObjs[i - 1];
    ctx.liveObjs[i]->pos = i;
  }
  ctx.liveObjs[0] = f;
}

// lld: handleUndefined
static void require(Ctx &ctx, u32 id, const char *option) {
  ctx.symState[id] |= UsedInObj;
  if (kindOf(ctx, id) == KLazy) {
    beginObject(ctx, *ctx.objs[ctx.symDef[id].file]);
    run(ctx);
    if (!ctx.arg.whyExtract.empty())
      ctx.extractions.push_back({option, ctx.symDef[id].file, id});
  }
}

u32 yauld::addUndefined(Ctx &ctx, string_view name, u8 info) {
  u32 id = insertSymbol(ctx, save(str(name)));
  if (ObjFile *extract = resolveUndefined(ctx, id, info, {0, 0})) {
    beginObject(ctx, *extract, id);
    run(ctx);
  }
  return id;
}

static void requireGlob(Ctx &ctx, const string &pattern) {
  GlobPattern glob;
  if (string message = glob.parse(pattern); !message.empty())
    return error(ctx, "--undefined-glob: " + message + ": " + pattern);
  Vec<u32> matched;
  for (u32 id : ctx.symVector)
    if (Kind kind = kindOf(ctx, id);
        kind != KNone && (kind == KLazy || !(ctx.symState[id] & UsedInObj)) && glob.match(symName(ctx, id)))
      matched.push(id);
  for (u32 id : matched)
    require(ctx, id, "--undefined-glob");
}

// lld: addWrappedSymbols
static void addWrappedSymbols(Ctx &ctx) {
  std::unordered_set<string_view> seen;
  auto infoOf = [&](u32 id) -> u8 { return ctx.symState[id] & Weak ? IWeak : ctx.symState[id] & Unique ? IUnique : 0; };
  for (const string &name : ctx.arg.wrap) {
    u32 sym = findSymbol(ctx, name);
    if (!seen.insert(name).second || !sym || kindOf(ctx, sym) == KNone)
      continue;
    u32 wrap = addUndefined(ctx, "__wrap_" + name, infoOf(sym));
    if (u32 real = findSymbol(ctx, "__real_" + name); real && kindOf(ctx, real) != KNone) {
      addUndefined(ctx, name, infoOf(sym));
      ctx.symState[sym] = (ctx.symState[sym] & ~BindingMask) | (ctx.symState[real] & BindingMask);
    }
    ctx.wrapped.push({sym, addUndefined(ctx, "__real_" + name), wrap});
  }
}

// lld: combineVersionedSymbol. Merges foo@v with foo@@v, or with foo of the same version or place.
static void combineVersions(Ctx &ctx, std::unordered_map<u32, u32> &map) {
  auto eliminate = [&](u32 id, u32 by) {
    map.try_emplace(id, by);
    ctx.symState[id] &= ~(KindMask | UsedInObj | Exported);
  };
  auto isDefined = [&](u32 id) {
    return (ctx.symState[id] & (KindMask | IsCommon)) == KDefined && ctx.symDef[id].file;
  };
  for (u32 id : ctx.symVector) {
    if (!(ctx.symState[id] & Versioned))
      continue;
    string_view name = fullName(ctx, id), stem = symName(ctx, id), version = name.substr(stem.size() + 1);
    u32 other = version.starts_with('@') ? 0 : findSymbol(ctx, stem);
    if (!other || !isDefined(other))
      continue;
    if (fullName(ctx, other).substr(stem.size()) == "@@" + str(version)) {
      u32 st = ctx.symState[id], &to = ctx.symState[other];
      SymDef def = ctx.symDef[id];
      if (isDefined(id)) {
        if (!(st & Weak) && !(to & Weak))
          error(ctx, duplicateSymbol(ctx, other, *ctx.objs[def.file], def.sym));
        else if (to & Weak && !(st & Weak)) {
          to = (to & ~BindingMask) | (st & BindingMask);
          ctx.symDef[other] = def;
          ctx.symSec[other] = ctx.symSec[id];
          ctx.symFlags[other].store(ctx.symFlags[id].load(relaxed), relaxed);
        }
      }
      to = mergeVisibility(to, (st & VisMask) >> VisShift);
      eliminate(id, other);
    } else if (isDefined(id)) {
      u16 v = ctx.symState[other] & VersionLocal ? 0 : ctx.symVersion[other] & 0x7fff;
      if (v > VER_NDX_GLOBAL ? ctx.arg.versions[v].name == version
                             : ctx.symSec[id] == ctx.symSec[other] && elfSym(ctx, id).value == elfSym(ctx, other).value)
        eliminate(other, id);
    }
  }
}

// lld: redirectSymbols
void yauld::redirectSymbols(Ctx &ctx) {
  std::unordered_map<u32, u32> map, redirected;
  for (auto [sym, real, wrap] : ctx.wrapped) {
    redirected[sym] = wrap;
    redirected[real] = sym;
  }
  map = redirected;
  if (ctx.arg.versions.size() > 2 && !ctx.arg.relocatable)
    combineVersions(ctx, map);
  ctx.redirected = std::move(redirected);
  if (map.empty())
    return;
  parallelFor(ctx, ctx.liveObjs.n, [&](size_t pos) {
    ObjFile &f = *ctx.liveObjs[pos];
    for (u32 i = 0; i < f.numSyms - f.firstGlobal; ++i)
      if (auto it = map.find(f.symId[i]); it != map.end())
        f.symId[i] = it->second;
  });
  for (auto [sym, real, wrap] : ctx.wrapped) {
    u32 st = ctx.symState[sym];
    ctx.symState[wrap] |= st & UsedInObj;
    if (ctx.symState[real] & UsedInObj)
      st |= UsedInObj;
    else if ((st & KindMask) != KDefined || st & IsCommon)
      st &= ~UsedInObj;
    ctx.symState[sym] = st;
    // Nothing refers to __real_ any more.
    ctx.symState[real] = st & ~UsedInObj;
    ctx.symDef[real] = ctx.symDef[sym];
    ctx.symSec[real] = ctx.symSec[sym];
    ctx.symFlags[real].store(ctx.symFlags[sym].load(relaxed), relaxed);
  }
}

void yauld::resolveSymbols(Ctx &ctx) {
  ctx.symVector = {allocBound<u32>(ctx.symBound), 0, ctx.symBound};
  for (const string &s : ctx.arg.tracedSymbols)
    ctx.symState[insertSymbol(ctx, s)] |= Traced;
  for (const string &s : ctx.arg.undefined) {
    u32 id = insertSymbol(ctx, s);
    resolveUndefined(ctx, id, 0, {0, 0});
    ctx.symState[id] |= Referenced;
  }
  for (size_t next = 0, end; next < (end = ctx.items.size()); addDependentLibraries(ctx)) {
    parallelRun(ctx, [&] {
      if (threadId) {
        while (digestNext(ctx))
          ;
        return;
      }
      while (next < end) {
        InputItem it = ctx.items[next++];
        if (it.kind == InputItem::Dso) {
          if (waitDigest(ctx, *ctx.dsos[it.id]))
            addShared(ctx, *ctx.dsos[it.id]);
          continue;
        }
        ObjFile &f = *ctx.objs[it.id];
        if (!waitDigest(ctx, f))
          continue;
        if (it.kind == InputItem::Obj)
          beginObject(ctx, f);
        else if (!f.extracted)
          ctx.resolveStack.push({&f, 0, true, 0, 0});
        else if (!ctx.backrefs.empty()) // of an archive that is listed again
          for (u32 i = 0; i < f.numSyms - f.firstGlobal; ++i)
            if (f.symInfo[i] & IDefined)
              dismissBackref(ctx, f.symId[i]);
        run(ctx);
      }
    });
  }
  if (u32 id = findSymbol(ctx, ctx.arg.entry); id && ctx.symState[id] & Inserted)
    require(ctx, id, "--entry");
  for (const string &s : ctx.arg.undefinedGlobs)
    requireGlob(ctx, s);
  addReferencedSymbols(ctx);
  addWrappedSymbols(ctx);
  if (ctx.hasBinary)
    moveBinaryFiles(ctx);
  addVersionString(ctx);
  if (ctx.arg.trace || !ctx.arg.tracedSymbols.empty())
    fflush(stdout);
}

// lld: the check for --no-allow-shlib-undefined
void yauld::checkSharedReferences(Ctx &ctx) {
  if (ctx.arg.unresolvedInShlib == Unresolved::Ignore)
    return;
  bool isWarning = ctx.arg.unresolvedInShlib == Unresolved::Warn;
  auto known = [&](string_view soname) {
    return std::any_of(ctx.liveDsos.begin(), ctx.liveDsos.end(), [&](DsoFile *d) { return d->soname == soname; });
  };
  parallelFor(ctx, ctx.liveDsos.n, [&](size_t k) {
    DsoFile &d = *ctx.liveDsos[k];
    if (!std::all_of(d.dtNeeded.begin(), d.dtNeeded.end(), [&](const char *s) { return known(s); }))
      return;
    for (u32 i = d.firstGlobal; i < d.numSyms; ++i) {
      const ElfSym &sym = d.syms[i];
      if (sym.shndx != SHN_UNDEF || sym.binding() == STB_WEAK)
        continue;
      u32 id = d.symId[i - d.firstGlobal], st = ctx.symState[id], kind = st & KindMask;
      bool undefined = kind == KUndef && !(st & Weak);
      if ((!undefined && !(kind == KDefined && isLocalized(st))) || st & DsoDefined)
        continue;
      if (undefined)
        diag(ctx, {k, i},
             "undefined reference: " + demangleId(ctx, id) + "\n>>> referenced by " + str(d.path) +
                 " (disallowed by --no-allow-shlib-undefined)",
             isWarning);
      else
        diag(ctx, {k, i},
             "non-exported symbol '" + demangleId(ctx, id) + "' in '" + fileOf(ctx, id) + "' is referenced by DSO '" +
                 str(d.path) + "'",
             isWarning);
    }
  });
  reportDiags(ctx);
}
