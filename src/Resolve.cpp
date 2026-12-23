// Symbol resolution: serial and exact as in lld, while other threads digest the files.
#include "Glob.h"
#include "InputFiles.h"
#include "MarkLive.h"
#include <algorithm>

const ElfSym &elfSym(Ctx &ctx, u32 id) {
  SymDef d = ctx.symDef[id];
  return d.file & dsoBit ? ctx.dsos[d.file & ~dsoBit]->syms[d.sym] : ctx.objs[d.file]->syms[d.sym];
}

static u32 insertId(Ctx &ctx, u32 id) {
  if (!(ctx.symState[id] & Inserted)) {
    ctx.symState[id] |= Inserted;
    ctx.symVector.push(id);
  }
  return id;
}
u32 insertSymbol(Ctx &ctx, string_view name) { return insertId(ctx, intern(ctx, name)); }

void traceSymbol(Ctx &ctx, u32 id, const string &file, const char *what) {
  puts((file + ": " + what + " " + str(symName(ctx, id))).c_str());
}

template <class T> static void waitDigest(Ctx &ctx, T &f) {
  while (f.digestState.load(acquire) != 2)
    if (!digestNow(ctx, f) && !digestNext(ctx))
      spinUntil([&] { return f.digestState.load(acquire) == 2; });
}

static u32 bindingOf(u8 info) { return info & IWeak ? Weak : info & IUnique ? Unique : 0; }

// lld: ObjFile::parse up to the undefined symbols, which run() handles because they may extract other files.
static void beginObject(Ctx &ctx, ObjFile &f) {
  f.extracted = true;
  if (ctx.arg.trace)
    puts(f.name().c_str());
  if (f.problem)
    failFile(ctx, f, f.problem);
  for (Group &g : f.groups)
    if (g.sig) {
      g.kept = !(ctx.symState[g.sig] & ComdatKept);
      ctx.symState[g.sig] |= ComdatKept;
    }
  f.pos = ctx.liveObjs.n;
  ctx.liveObjs.push(&f);
  u32 n = f.numSyms - f.firstGlobal;
  ctx.symVector.reserve(ctx.symVector.n + n);
  for (u32 i = 0; i < n; ++i) {
    if (i + 8 < n)
      prefetch(&ctx.symState[f.symId[i + 8]]);
    insertId(ctx, f.symId[i]);
  }
  for (u32 i = 0; i < n; ++i) {
    u8 info = f.symInfo[i];
    if (!(info & IDefined))
      continue;
    u32 id = f.symId[i], st = mergeVisibility(ctx.symState[id], info & IVis) | UsedInObj;
    if ((st & KindMask) != KDefined || (st & BindingMask && !(info & (IWeak | IUnique)))) {
      st = (st & ~(KindMask | BindingMask)) | KDefined | bindingOf(info);
      ctx.symDef[id] = {f.id, f.firstGlobal + i};
      if (unlikely(st & Traced))
        traceSymbol(ctx, id, f.name(), "definition of");
    }
    ctx.symState[id] = st;
  }
  ctx.resolveStack.push({&f, 0, false});
}

// lld: Symbol::resolve(Undefined). Returns the file to extract.
static ObjFile *resolveUndefined(Ctx &ctx, u32 id, u8 info, SymDef ref) {
  u32 st = mergeVisibility(ctx.symState[id], info & IVis), kind = st & KindMask, binding = bindingOf(info);
  ObjFile *extract = nullptr;
  bool fromObj = !(ref.file & dsoBit);
  if (unlikely(st & Traced && ref.file))
    traceSymbol(ctx, id, fromObj ? ctx.objs[ref.file]->name() : str(ctx.dsos[ref.file & ~dsoBit]->path),
                "reference to");
  if (kind == KNone || (kind == KShared && info & IVis)) {
    st = (st & ~(KindMask | BindingMask)) | KUndef | binding;
    ctx.symDef[id] = ref;
  } else if (kind == KLazy) {
    if (binding == Weak)
      st = (st & ~BindingMask) | Weak;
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

static void run(Ctx &ctx) {
  while (ctx.resolveStack.n) {
    ResolveFrame &fr = ctx.resolveStack.back();
    ObjFile &f = *fr.f;
    u32 n = f.numSyms - f.firstGlobal;
    ObjFile *extract = nullptr;
    if (fr.lazy) {
      // lld: ObjFile::parseLazy
      while (fr.next < n && !f.extracted && !extract) {
        u32 i = fr.next++;
        if (i + 8 < n)
          prefetch(&ctx.symState[f.symId[i + 8]]);
        if (!(f.symInfo[i] & IDefined))
          continue;
        u32 id = insertId(ctx, f.symId[i]), st = ctx.symState[id], kind = st & KindMask;
        if (kind == KUndef && !(st & Weak))
          extract = &f;
        else if (kind == KNone || kind == KUndef) {
          ctx.symState[id] = (st & ~KindMask) | KLazy;
          ctx.symDef[id] = {f.id, f.firstGlobal + i};
          if (unlikely(st & Traced))
            traceSymbol(ctx, id, f.name(), "lazy definition of");
        }
      }
    } else {
      while (fr.next < n && !extract) {
        u32 i = fr.next++;
        if (f.symInfo[i] & IDefined)
          continue;
        u32 id = f.symId[i];
        extract = resolveUndefined(ctx, id, f.symInfo[i], {f.id, f.firstGlobal + i});
        ctx.symState[id] |= UsedInObj | Referenced;
      }
    }
    if (extract)
      beginObject(ctx, *extract);
    else
      ctx.resolveStack.pop();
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
  for (u32 i = f.firstGlobal; i < f.numSyms; ++i) {
    u32 id = f.symId[i - f.firstGlobal];
    if (!id)
      continue;
    const ElfSym &sym = f.syms[i];
    insertId(ctx, id);
    u32 binding = sym.binding() == STB_WEAK ? Weak : sym.binding() == STB_GNU_UNIQUE ? Unique : 0;
    if (sym.shndx == SHN_UNDEF) {
      u8 info = (sym.other & 3) | (binding == Weak ? IWeak : 0);
      ObjFile *extract = resolveUndefined(ctx, id, info, {file, i});
      ctx.symState[id] |= Exported;
      if (extract) {
        beginObject(ctx, *extract);
        run(ctx);
      }
      continue;
    }
    u32 st = ctx.symState[id] | Exported, kind = st & KindMask;
    if (unlikely(st & Traced))
      traceSymbol(ctx, id, str(f.path), "shared definition of");
    if (kind == KNone || (!(st & VisMask) && (kind == KUndef || kind == KLazy))) {
      if (kind == KNone)
        st = (st & ~BindingMask) | binding;
      st = (st & ~KindMask) | KShared;
      ctx.symDef[id] = {file, i};
    }
    ctx.symState[id] = st;
  }
}

// lld's version string is the last input of .comment.
static void addVersionString(Ctx &ctx) {
  const char *env = getenv("LLD_VERSION");
  string_view s = save(env && *env ? env : "Linker: LLD 24.0.0");
  ObjFile *f = new (alloc<ObjFile>()) ObjFile{};
  f->data = (const u8 *)s.data();
  f->path = "<internal>";
  f->id = ctx.objs.size();
  f->pos = ctx.liveObjs.n;
  f->features = ctx.liveObjs.n ? ~0u : 0;
  f->numSecs = firstSec + 1;
  f->secs = alloc<Sec>(f->numSecs);
  f->state = alloc<atomic<u8>>(f->numSecs);
  f->secOff = alloc<u64>(f->numSecs);
  Sec &sec = f->secs[firstSec];
  sec.size = s.size() + 1;
  sec.file = f->id;
  sec.osec = OComment;
  sec.entsize = 1;
  sec.flags = SMerge | SStrings | SPieces;
  sec.type = SHT_PROGBITS;
  f->merges.push({&sec, 0, 0, nullptr, nullptr, nullptr, 0, 0});
  ctx.objs.push_back(f);
  ctx.liveObjs.push(f);
}

// lld: handleUndefined
static void require(Ctx &ctx, u32 id) {
  ctx.symState[id] |= UsedInObj;
  if (kindOf(ctx, id) == KLazy) {
    beginObject(ctx, *ctx.objs[ctx.symDef[id].file]);
    run(ctx);
  }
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
    require(ctx, id);
}

void resolveSymbols(Ctx &ctx) {
  for (const string &s : ctx.arg.tracedSymbols)
    ctx.symState[insertSymbol(ctx, s)] |= Traced;
  for (const string &s : ctx.arg.undefined) {
    u32 id = insertSymbol(ctx, s);
    resolveUndefined(ctx, id, 0, {0, 0});
    ctx.symState[id] |= Referenced;
    if (ctx.symState[id] & Traced)
      traceSymbol(ctx, id, "<internal>", "reference to");
  }
  parallelRun(ctx, [&] {
    if (threadId) {
      while (digestNext(ctx))
        ;
      return;
    }
    for (InputItem it : ctx.items) {
      if (it.kind == InputItem::Dso) {
        waitDigest(ctx, *ctx.dsos[it.id]);
        addShared(ctx, *ctx.dsos[it.id]);
        continue;
      }
      ObjFile &f = *ctx.objs[it.id];
      waitDigest(ctx, f);
      if (it.kind == InputItem::Obj)
        beginObject(ctx, f);
      else if (!f.extracted)
        ctx.resolveStack.push({&f, 0, true});
      run(ctx);
    }
    if (u32 id = findSymbol(ctx, ctx.arg.entry); id && ctx.symState[id] & Inserted)
      require(ctx, id);
    for (const string &s : ctx.arg.undefinedGlobs)
      requireGlob(ctx, s);
  });
  addVersionString(ctx);
  if (ctx.arg.trace || !ctx.arg.tracedSymbols.empty())
    fflush(stdout);
}

// lld: the check for --no-allow-shlib-undefined
void checkSharedReferences(Ctx &ctx) {
  auto known = [&](string_view soname) {
    return std::any_of(ctx.liveDsos.begin(), ctx.liveDsos.end(), [&](DsoFile *d) { return d->soname == soname; });
  };
  auto definedByDso = [&](string_view name) {
    for (DsoFile *e : ctx.liveDsos)
      for (u32 i = e->firstGlobal; i < e->numSyms; ++i)
        if (e->syms[i].shndx != SHN_UNDEF && e->versionOf(i) && !(e->versionOf(i) & 0x8000) &&
            name == e->strtab + e->syms[i].name)
          return true;
    return false;
  };
  parallelFor(ctx, ctx.liveDsos.n, [&](size_t k) {
    DsoFile &d = *ctx.liveDsos[k];
    if (!std::all_of(d.dtNeeded.begin(), d.dtNeeded.end(), [&](const char *s) { return known(s); }))
      return;
    for (u32 i = d.firstGlobal; i < d.numSyms; ++i) {
      const ElfSym &sym = d.syms[i];
      if (sym.shndx != SHN_UNDEF || sym.binding() == STB_WEAK)
        continue;
      string_view name = d.strtab + sym.name;
      u16 ver = d.versionOf(i);
      if (ver > VER_NDX_GLOBAL) {
        const char *want = (ver & 0x7fff) < d.verneeds.n ? d.verneeds[ver & 0x7fff] : nullptr;
        if (!want)
          fatal(ctx, str(d.path) + ": invalid version index of symbol " + str(name));
        auto defines = [&](const DsoFile &e, u32 j) {
          const ElfSym &s = e.syms[j];
          u16 v = e.versionOf(j) & 0x7fff;
          return s.shndx != SHN_UNDEF && v > 1 && v < e.verdefs.n && e.verdefs[v] && !strcmp(e.verdefs[v], want) &&
                 name == e.strtab + s.name;
        };
        u32 id = findSymbol(ctx, name);
        bool ok = id && kindOf(ctx, id) == KShared && defines(dsoOf(ctx, id), ctx.symDef[id].sym);
        for (DsoFile *e : ctx.liveDsos)
          for (u32 j = e->firstGlobal; !ok && j < e->numSyms; ++j)
            ok = defines(*e, j);
        if (!ok)
          diag(ctx, {k, i},
               "undefined reference: " + demangle(ctx, name) + "@" + want + "\n>>> referenced by " + str(d.path) +
                   " (disallowed by --no-allow-shlib-undefined)");
        continue;
      }
      u32 id = d.symId[i - d.firstGlobal], st = ctx.symState[id], kind = st & KindMask;
      bool undefined = kind == KUndef && !(st & Weak);
      if ((!undefined && !(kind == KDefined && isHidden(st))) || definedByDso(name))
        continue;
      if (undefined)
        diag(ctx, {k, i},
             "undefined reference: " + demangle(ctx, name) + "\n>>> referenced by " + str(d.path) +
                 " (disallowed by --no-allow-shlib-undefined)");
      else
        diag(ctx, {k, i},
             "non-exported symbol '" + demangle(ctx, name) + "' in '" + fileOf(ctx, id) + "' is referenced by DSO '" +
                 str(d.path) + "'");
    }
  });
  checkErrors(ctx);
}
