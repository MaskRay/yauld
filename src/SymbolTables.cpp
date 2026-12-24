//===- SymbolTables.cpp - Symbol tables and what symbols need -----------===//

// Decides which symbols .symtab and .dynsym have, and gives symbols GOT and PLT entries and copy relocations.

#include "Layout.h"
#include "LinkerScript.h"
#include <algorithm>
#include <numeric>
#include <span>
#include <unordered_map>

using namespace yauld;

void yauld::demoteSymbols(Ctx &ctx) {
  parallelForSymbols(ctx, [&](u32 id) {
    u32 st = ctx.symState[id], kind = st & KindMask;
    if (kind == KDefined) {
      if (Sec *s = ctx.symSec[id]; s && !(ctx.objs[s->file]->stateOf(s) & Live)) {
        st = (st & ~(KindMask | UsedInObj)) | KUndef;
        if (st & Weak)
          st &= ~BindingMask;
        ctx.symSec[id] = nullptr;
        ctx.symFlags[id].store(ctx.symFlags[id].load(relaxed) & ~Plain, relaxed);
      }
    } else if (kind == KLazy) {
      st = (st & ~(KindMask | VersionLocal)) | KUndef;
      ctx.symDef[id] = {};
    } else if (kind == KShared && !dsoOf(ctx, id).needed.load(relaxed)) {
      // The dynamic linker resolves an ifunc of a shared library; here it is a function.
      u32 type = typeOf(ctx, id);
      st = withType((st & ~(KindMask | BindingMask)) | KUndef | Weak, type == STT_GNU_IFUNC ? STT_FUNC : type);
      ctx.symDef[id] = {};
    }
    ctx.symState[id] = st;
    if ((st & KindMask) == KUndef && kind != KUndef)
      traceSymbol(ctx, id, st, ctx.symDef[id].file, "reference to");
    // lld: isPreemptible, also for undefined symbols that are not weak
    if ((st & KindMask) != KDefined && !(st & VisMask) && ((st & KindMask) == KShared || ctx.dynamicUndefined) &&
        !(ctx.symFlags[id].load(relaxed) & Preempt))
      ctx.symFlags[id].fetch_or(Preempt, relaxed);
  });
}

bool yauld::localInSymtab(const ObjFile &f, u32 i) {
  if (f.localLen[i] == noName)
    return false;
  const ElfSym &sym = f.syms[i];
  u32 s = f.secOf(sym);
  if (s < firstSec)
    return s == noSec;
  if (!(f.state[s].load(relaxed) & Live))
    return false;
  if (!(f.secs[s].flags & SPieces))
    return true;
  const Merge &m = f.merges[f.secs[s].relOff];
  return m.hash[pieceAt(m, sym.value)].load(relaxed) & 1;
}

namespace {
struct Vernaux {
  u32 id = 0;
  bool weak = true;
};
} // namespace

static u32 hashSysV(string_view s) {
  u32 h = 0;
  for (char c : s) {
    h = (h << 4) + u8(c);
    h ^= h >> 24 & 0xf0;
  }
  return h & 0x0fffffff;
}

// lld: addCopyRelSymbol. Whether the symbol of the shared library is read-only at run time
static bool isReadOnly(const DsoFile &d, u64 va) {
  const Ehdr &eh = *(const Ehdr *)d.data;
  for (const Phdr &p : std::span((const Phdr *)(d.data + eh.phoff), eh.phnum))
    if ((p.type == PT_LOAD || p.type == PT_GNU_RELRO) && !(p.flags & PF_W) && va - p.vaddr < p.memsz)
      return true;
  return false;
}

namespace {
struct CopySlot {
  Sec sec;
  u64 size;
  string_view name;
};
} // namespace

static void copySymbol(Ctx &ctx, u32 id, Vec<CopySlot> &secs) {
  const DsoFile &d = dsoOf(ctx, id);
  const ElfSym &sym = elfSym(ctx, id);
  const Ehdr &eh = *(const Ehdr *)d.data;
  u64 align = sym.value ? sym.value & -sym.value : 1ull << 63;
  if (sym.shndx && sym.shndx < eh.shnum)
    align = std::min<u64>(align, ((const Shdr *)(d.data + eh.shoff))[sym.shndx].addralign);
  if (!sym.size || !align || align > UINT32_MAX) {
    string msg = "cannot create a copy relocation for symbol " + demangleId(ctx, id);
    if (sym.size)
      fatal(ctx, withoutRecovery(ctx, msg));
    diag(ctx, {ctx.copiedSyms.n}, msg);
  }
  const Synthetic place = isReadOnly(d, sym.value) ? SynBssRelRo : SynBss;
  Sec s{};
  s.osec = synSec(ctx, place).osec;
  s.flags = SAlloc | SWrite | SNobits;
  s.p2align = __builtin_ctzll(align | 1ull << 32);
  s.type = SHT_NOBITS;
  secs.push({s, sym.size, place == SynBss ? ".bss" : ".bss.rel.ro"});
  auto define = [&](u32 id, bool alias) {
    ctx.symState[id] = (ctx.symState[id] & ~KindMask) | KDefined | UsedInObj;
    if (ctx.symFlags[id].load(relaxed) & NeedPlt)
      unsupported(ctx, "a call to " + str(symName(ctx, id)) + ", which has a copy relocation");
    ctx.copiedSyms.push({id, firstSec + secs.n - 1, alias});
  };
  define(id, false);
  // The aliases move, too.
  for (u32 i = d.firstGlobal; i < d.numSyms; ++i) {
    const ElfSym &s = d.syms[i];
    if (s.shndx == SHN_UNDEF || s.shndx == SHN_ABS || s.type() == STT_TLS || s.value != sym.value)
      continue;
    u32 alias = d.symId[i - d.firstGlobal];
    if (!alias)
      alias = findSymbol(ctx, d.strtab + s.name);
    if (alias && kindOf(ctx, alias) == KShared)
      define(alias, true);
  }
}

// Defines the symbols of shared libraries that the code of an executable refers to as if it had them.
static void defineSharedSymbols(Ctx &ctx) {
  Vec<CopySlot> secs;
  for (u32 id : ctx.symVector)
    if (u16 fl = ctx.symFlags[id].load(relaxed); fl & (NeedCopy | NeedAddress) && kindOf(ctx, id) == KShared) {
      if (fl & NeedCopy)
        copySymbol(ctx, id, secs);
      else
        ctx.symState[id] = (ctx.symState[id] & ~KindMask) | KDefined;
    }
  ObjFile &f = *(ctx.copyFile = addInternalObj(ctx, secs.n));
  for (u32 i = 0; i < secs.n; ++i) {
    Sec &s = f.secs[firstSec + i] = secs[i].sec;
    s.file = f.id;
    setSize(ctx, s, secs[i].size);
    f.names[firstSec + i] = secs[i].name;
    appendSection(ctx, f, firstSec + i);
  }
  for (const CopiedSym &c : ctx.copiedSyms)
    ctx.symSec[c.id] = &f.secs[c.sec];
}

// lld: addSectionSymbols. Returns the id of the file of the symbol: that of the first section of the last description
// with one, or 0, the linker, for .interp and merged sections. An output section with other synthetic sections only has
// no symbol.
static std::optional<u32> fileOfSectionSym(Ctx &ctx, const OutSec &o) {
  std::optional<u32> file;
  forEachOf<InputDesc>(o.desc->commands, [&](InputDesc &in) {
    for (const RunRef &r : in.sections) {
      const Sec &s = r.file->secs[r.first];
      const bool isInterp = &s == &synSec(ctx, SynInterp); // not live yet, but it will be
      if (isInterp || (s.type != SHT_RELA && hasPlace(ctx, *r.file, r.first) && (r.file->shdrs || s.flags & SPieces))) {
        file = isInterp || s.flags & SPieces ? 0 : r.file->id;
        break;
      }
    }
  });
  return file;
}

// lld: sortSymTabSymbols. The symbols of sections and resolvers follow the other local symbols of their file, as do
// localized ones without an STT_FILE symbol.
static void orderLocals(Ctx &ctx, const std::vector<u32> &sectionFiles) {
  std::vector<std::vector<u32>> groups; // of indices
  std::unordered_map<u32, u32> groupOf; // by the id of the file
  u32 next = 1;
  auto add = [&](u32 file, u32 n = 1) {
    auto [it, inserted] = groupOf.try_emplace(file, groups.size());
    if (inserted)
      groups.emplace_back();
    for (; n; --n)
      groups[it->second].push_back(next++);
  };
  for (ObjFile *f : ctx.liveObjs)
    if (f->numLocals)
      add(f->id, f->numLocals);
  if (next == ctx.numLocalSyms)
    return;
  for (u32 file : sectionFiles)
    add(file);
  for (const Ifunc &f : ctx.ifuncs)
    if (f.isCanonical)
      add(fileOfIfunc(ctx, f).id);
  for (u32 id : ctx.symVector)
    if (!ctx.hasFileSym && symtabPart(ctx, id) == Localized)
      add(ctx.symDef[id].file);
  ctx.localOrder.resize(ctx.numLocalSyms);
  std::iota(ctx.localOrder.begin(), ctx.localOrder.end(), 0);
  u32 to = 1;
  for (auto &g : groups)
    for (u32 from : g)
      ctx.localOrder[from] = to++;
}

// For relocations in the output
static void indexSymbols(Ctx &ctx) {
  auto final = [&](u32 i) { return i < ctx.localOrder.size() ? ctx.localOrder[i] : i; };
  ctx.symIndex = allocBound<u32>(ctx.symBound);
  parallelFor(ctx, ctx.symChunks.n, [&](size_t c) {
    SymChunk s = ctx.symChunks[c];
    for (size_t i = c * symChunkSize, e = std::min<size_t>(ctx.symVector.n, i + symChunkSize); i < e; ++i)
      if (u32 id = ctx.symVector[i]; SymtabPart part = symtabPart(ctx, id))
        ctx.symIndex[id] = final(part == Global ? s.global++ : s.localized++);
  });
  std::vector<u32> ofClass(numClasses(ctx));
  for (u32 i = 0; i < ctx.sectionSyms.size(); ++i)
    ofClass[ctx.sectionSyms[i]] = final(ctx.firstResolver - ctx.sectionSyms.size() + i);
  parallelFor(ctx, ctx.liveObjs.n, [&](size_t pos) {
    ObjFile &f = *ctx.liveObjs[pos];
    f.localIndex = alloc<u32>(f.firstGlobal);
    u32 next = f.localStart + !f.fileSym.empty();
    for (u32 i = 1; i < f.firstGlobal; ++i)
      if (localInSymtab(f, i))
        f.localIndex[i] = final(next++);
      else if (u32 s = f.secOf(f.syms[i]); f.syms[i].type() == STT_SECTION && f.state[s].load(relaxed) & Live)
        f.localIndex[i] = ofClass[f.secs[s].osec];
  });
}

Slots &yauld::addSlots(Ctx &ctx, u32 id) {
  u32 &i = ctx.slotsOfSym[id];
  if (!i) {
    i = ctx.slots.n;
    ctx.slots.push({});
  }
  return ctx.slots[i];
}

void yauld::countSymbols(Ctx &ctx) {
  if (ctx.definesShared)
    defineSharedSymbols(ctx);
  ctx.symChunks.reserve(divCeil(ctx.symVector.n, symChunkSize));
  ctx.symChunks.n = divCeil(ctx.symVector.n, symChunkSize);
  std::vector<Vec<u32>> dyn(ctx.symChunks.n), needs(ctx.symChunks.n);
  parallelFor(ctx, ctx.symChunks.n + ctx.liveObjs.n, [&](size_t c) {
    if (c >= ctx.symChunks.n) {
      ObjFile &f = *ctx.liveObjs[c - ctx.symChunks.n];
      u32 n = 0;
      u64 names = 0;
      for (u32 i = 1; i < f.firstGlobal; ++i)
        if (localInSymtab(f, i)) {
          ++n;
          names += f.localLen[i] ? f.localLen[i] + 1 : 0;
        }
      if (ctx.arg.relocatable && n && !f.hasFile && ctx.arg.discard != Config::DiscardAll) {
        f.fileSym = f.member.empty() ? f.path : f.member;
        f.fileSym.remove_prefix(f.fileSym.rfind('/') + 1);
        ++n;
        names += f.fileSym.size() + 1;
      }
      f.numLocals = n;
      f.localNameSize = names;
      return;
    }
    SymChunk s{};
    for (size_t i = c * symChunkSize, e = std::min<size_t>(ctx.symVector.n, i + symChunkSize); i < e; ++i) {
      u32 id = ctx.symVector[i];
      u16 fl = ctx.symFlags[id].load(relaxed);
      if (fl & NeedMask)
        needs[c].push(id);
      SymtabPart part = symtabPart(ctx, id);
      if (part == NotInSymtab)
        continue;
      ++(part == Global ? s.global : s.localized);
      u32 len = nameInSymtab(ctx, id).size();
      s.name += len ? len + 1 : 0;
      if (ctx.hasDynsym && part == Global && (ctx.symState[id] & Exported || fl & Preempt))
        dyn[c].push(id);
    }
    ctx.symChunks[c] = s;
  });

  auto addGot = [&](u32 id, LocalSym local, GotUse use) {
    ctx.gotEntries.push({id, local, use, false});
    u32 slot = ctx.gotEntries.n;
    if (use != GotAddress && use != GotTlsIe)
      ctx.gotEntries.push({id, local, use, true});
    return slot;
  };
  if (ctx.needsTlsLd)
    addGot(0, {}, GotTlsLd); // the first entry
  ctx.slotsOfSym = allocBound<u32>(ctx.symBound);
  ctx.slots.push({});
  auto allocate = [&](u32 id, LocalSym local, bool isIfunc, u16 fl, Slots &s) {
    if (isIfunc) {
      ctx.ifuncs.push({id, local, bool(fl & NeedAddress), 0});
      fl = fl & NeedAddress ? fl & ~NeedPlt : 0;
    }
    for (GotUse use : {GotAddress, GotTlsDesc, GotTlsGd, GotTlsIe})
      if (fl & NeedGot << use)
        s.got[use] = addGot(id, local, use);
    if (fl & NeedPlt) {
      ctx.pltSyms.push(id);
      s.plt = ctx.pltSyms.n;
    }
  };
  for (auto &v : needs)
    for (u32 id : v) {
      u16 fl = ctx.symFlags[id].load(relaxed);
      allocate(id, {}, !(fl & Preempt) && targetOf(ctx, id).ifunc, fl,
               addSlots(ctx, id)); // spares typeOf() a cache miss
    }
  for (LocalNeed &n : ctx.localNeeds)
    allocate(0, n.local, ctx.liveObjs[n.local.file]->syms[n.local.sym].type() == STT_GNU_IFUNC, n.flags, n.slots);
  for (u32 i = 0; i < ctx.ifuncs.n; ++i) {
    Ifunc &f = ctx.ifuncs[i];
    f.plt = ctx.pltSyms.n + i + 1;
    ctx.numResolvers += f.isCanonical;
    Slots &s = f.id ? addSlots(ctx, f.id) : findLocalNeed(ctx, f.local)->slots;
    s.plt = f.plt;
    if (!f.isCanonical)
      s.got[GotAddress] = inGotPlt | f.plt;
  }

  // Indices in .symtab and offsets in .strtab: locals, localized globals, globals.
  u32 index = 1, localized = 0;
  u64 name = 1;
  bool anyFile = false;
  for (ObjFile *f : ctx.liveObjs) {
    f->localStart = index;
    if (name > UINT32_MAX)
      unsupported(ctx, "a string table of 4 GiB or more");
    f->localName = name;
    index += f->numLocals;
    name += f->localNameSize;
    anyFile |= f->hasFile;
  }
  std::vector<u32> sectionFiles;
  for (u32 i = 0; ctx.arg.copyRelocs && i < ctx.outs.size(); ++i)
    if (auto file = fileOfSectionSym(ctx, ctx.outs[i])) {
      ctx.sectionSyms.push_back(ctx.outs[i].cls);
      sectionFiles.push_back(*file);
    }
  index += ctx.sectionSyms.size();
  ctx.firstResolver = index;
  ctx.resolverNames = name;
  index += ctx.numResolvers;
  for (const Ifunc &f : ctx.ifuncs)
    name += f.isCanonical ? nameOfIfunc(ctx, f).size() + 1 : 0;
  for (SymChunk &s : ctx.symChunks)
    localized += s.localized;
  ctx.hasFileSym = localized && anyFile;
  index += ctx.hasFileSym;
  u32 global = index + localized;
  ctx.numLocalSyms = global;
  for (SymChunk &s : ctx.symChunks) {
    SymChunk n = s;
    s = {index, global, name};
    index += n.localized;
    global += n.global;
    name += n.name;
  }
  ctx.numSymtab = global;
  if (name > UINT32_MAX)
    unsupported(ctx, "a string table of 4 GiB or more");
  ctx.strtabSize = name;
  if (!ctx.arg.stripAll && (!ctx.hasFileSym || ctx.numResolvers || ctx.arg.copyRelocs))
    orderLocals(ctx, sectionFiles);
  if (ctx.arg.copyRelocs)
    indexSymbols(ctx);

  u32 lastVersion = ctx.arg.versions.size() - 1;
  std::vector<std::vector<Vernaux>> vernauxs(ctx.dsos.size());
  for (auto &v : dyn)
    for (u32 id : v) {
      ctx.dynSyms.push({id, u32(ctx.dynstr.data.size())});
      ctx.dynstr.data.append(symName(ctx, id));
      ctx.dynstr.data += '\0';
      if (!isOfDso(ctx, id))
        continue;
      DsoFile &d = dsoOf(ctx, id);
      u32 ver = d.versionOf(ctx.symDef[id].sym) & 0x7fff;
      if (ver == VER_NDX_GLOBAL)
        continue;
      auto &x = vernauxs[d.id];
      x.resize(d.verdefs.n);
      if (!x[ver].id)
        x[ver].id = ++lastVersion;
      x[ver].weak &= bool(ctx.symState[id] & Weak);
    }

  // .gnu.version_d: the file, then the named versions
  if (u32 n = ctx.arg.versions.size() - 1; n > 1 && ctx.hasDynsym) {
    ctx.verdef.reserve(verdefSize * n);
    ctx.verdef.n = verdefSize * n;
    for (u32 i = 1; i <= n; ++i) {
      string_view name = i > 1 ? ctx.arg.versions[i].name : ctx.arg.soname.empty() ? ctx.arg.output : ctx.arg.soname;
      u8 *p = ctx.verdef.p + verdefSize * (i - 1);
      write<Elf64_Verdef>(p,
                          {1, u16(i == 1 ? VER_FLG_BASE : 0), u16(i), 1, hashSysV(name), 20, i < n ? verdefSize : 0});
      write<Elf64_Verdaux>(p + 20, {ctx.dynstr.add(str(name)), 0});
    }
  }
  struct Aux {
    u32 hash;
    u16 flags, id;
    u32 name;
  };
  std::vector<std::pair<u32, std::vector<Aux>>> needed;
  for (DsoFile *d : ctx.liveDsos) {
    auto &x = vernauxs[d->id];
    if (x.empty())
      continue;
    auto &[file, auxs] = needed.emplace_back();
    file = ctx.dynstr.add(str(d->soname));
    bool glibc2 = false;
    d->vernaux = alloc<u32>(x.size());
    for (u32 i = 0; i < x.size(); ++i) {
      if (!x[i].id)
        continue;
      d->vernaux[i] = x[i].id;
      glibc2 |= d->soname.starts_with("libc.so.") && string_view(d->verdefs[i]).starts_with("GLIBC_2.");
      auxs.push_back(
          {hashSysV(d->verdefs[i]), u16(x[i].weak ? VER_FLG_WEAK : 0), u16(x[i].id), ctx.dynstr.add(d->verdefs[i])});
    }
    if (glibc2 && ctx.arg.relrGlibc) {
      const char *v = "GLIBC_ABI_DT_RELR";
      auxs.push_back({hashSysV(v), 0, u16(++lastVersion), ctx.dynstr.add(v)});
    }
  }
  u32 total = 0, k = 0;
  for (auto &n : needed)
    total += 16 + 16 * n.second.size();
  ctx.verneed.reserve(total);
  ctx.verneed.n = total;
  u8 *vn = ctx.verneed.p, *va = vn + 16 * needed.size();
  for (auto &[file, auxs] : needed) {
    write<Elf64_Verneed>(vn, {1, u16(auxs.size()), file, u32(va - vn), ++k == needed.size() ? 0u : 16u});
    vn += 16;
    for (u32 i = 0; i < auxs.size(); ++i, va += 16)
      write<Elf64_Vernaux>(va,
                           {auxs[i].hash, auxs[i].flags, auxs[i].id, auxs[i].name, i + 1 == auxs.size() ? 0u : 16u});
  }
  ctx.numVerneed = needed.size();
}

// Also sorts the symbols.
void yauld::buildGnuHash(Ctx &ctx) {
  auto mid = std::stable_partition(ctx.dynSyms.begin(), ctx.dynSyms.end(),
                                   [&](const DynSym &s) { return kindOf(ctx, s.id) != KDefined; });
  u32 numHashed = ctx.dynSyms.end() - mid;
  u32 nb = std::max(numHashed / 4, 1u);
  struct Entry {
    u32 bucket, name, hash, id;
  };
  std::vector<Entry> v;
  for (DynSym *s = mid; s != ctx.dynSyms.end(); ++s) {
    u32 h = 5381;
    for (char c : symName(ctx, s->id))
      h = h * 33 + u8(c);
    v.push_back({h % nb, s->name, h, s->id});
  }
  std::sort(v.begin(), v.end(),
            [](const Entry &a, const Entry &b) { return std::tie(a.bucket, a.name) < std::tie(b.bucket, b.name); });
  for (u32 i = 0; i < v.size(); ++i)
    mid[i] = {v[i].id, v[i].name};

  u32 words = numHashed ? std::bit_floor(numHashed * 12 / 64) * 2 : 1, first = ctx.dynSyms.n + 1 - numHashed;
  words = std::max(words, 1u);
  ctx.gnuHash.reserve(4 + 2 * words + nb + numHashed);
  ctx.gnuHash.n = 4 + 2 * words + nb + numHashed;
  u32 *g = ctx.gnuHash.p, *buckets = g + 4 + 2 * words, *values = buckets + nb;
  g[0] = nb;
  g[1] = first;
  g[2] = words;
  g[3] = 26;
  for (u32 i = 0; i < v.size(); ++i) {
    u32 h = v[i].hash, w = h / 64 & (words - 1);
    u8 *b = (u8 *)(g + 4) + 8 * w;
    write<u64>(b, read<u64>(b) | 1ull << h % 64 | 1ull << (h >> 26) % 64);
    bool last = i + 1 == v.size() || v[i + 1].bucket != v[i].bucket;
    values[i] = last ? h | 1 : h & ~1u;
    if (!buckets[v[i].bucket])
      buckets[v[i].bucket] = first + i;
  }
}

void yauld::buildSysvHash(Ctx &ctx) {
  u32 n = ctx.dynSyms.n + 1;
  ctx.sysvHash.reserve(2 + 2 * n);
  ctx.sysvHash.n = 2 + 2 * n;
  u32 *buckets = ctx.sysvHash.p + 2, *chains = buckets + n;
  ctx.sysvHash[0] = ctx.sysvHash[1] = n;
  for (u32 i = 1; i < n; ++i) {
    u32 &bucket = buckets[hashSysV(symName(ctx, ctx.dynSyms[i - 1].id)) % n];
    chains[i] = bucket;
    bucket = i;
  }
}
