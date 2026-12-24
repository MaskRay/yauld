//===- Layout.cpp - Addresses and the values of symbols -----------------===//

// Runs the phases that make the output sections, and assigns addresses.

#include "Layout.h"
#include "Compress.h"
#include "LinkerScript.h"
#include <algorithm>
#include <utility>

using namespace yauld;

// Symbols that the linker defines

static bool define(Ctx &ctx, string_view name, u32 vis, LinkerSym::Kind kind, int cls = elfHeader) {
  u32 id = findSymbol(ctx, name);
  if (!id || !(ctx.symState[id] & Inserted) || kindOf(ctx, id) == KDefined)
    return false;
  ctx.symState[id] =
      (mergeVisibility(ctx.symState[id], vis) & ~(KindMask | BindingMask | TypeMask)) | KDefined | UsedInObj;
  if (ctx.arg.exportDynamic && !isLocalized(ctx.symState[id]))
    ctx.symState[id] |= Exported;
  ctx.symDef[id] = {0, u32(ctx.linkerSyms.size())};
  ctx.symFlags[id].store(ctx.symFlags[id].load(relaxed) & ~Preempt, relaxed);
  ctx.linkerSyms.push_back({id, kind, cls});
  traceSymbol(ctx, id, ctx.symState[id], 0, "definition of");
  return true;
}

void yauld::addSymbolsOfLinker(Ctx &ctx) {
  if (u32 id = findSymbol(ctx, "_GLOBAL_OFFSET_TABLE_"); id && ctx.symState[id] & Inserted) {
    if (kindOf(ctx, id) == KDefined)
      fatal(ctx, fileOf(ctx, id) + " cannot redefine linker defined symbol '_GLOBAL_OFFSET_TABLE_'");
    bool used = ctx.symState[id] & UsedInObj;
    define(ctx, "_GLOBAL_OFFSET_TABLE_", STV_HIDDEN, LinkerSym::GotPlt);
    if (!used)
      ctx.symState[id] &= ~UsedInObj;
  }
  for (const char *s : {"__ehdr_start", "__executable_start", "__dso_handle"})
    define(ctx, s, STV_HIDDEN, LinkerSym::Header);
  if (ctx.script->hasSections)
    return;
  define(ctx, "__bss_start", STV_DEFAULT, LinkerSym::Bss);
  for (const char *s : {"end", "_end"})
    define(ctx, s, STV_DEFAULT, LinkerSym::End);
  for (const char *s : {"etext", "_etext"})
    define(ctx, s, STV_DEFAULT, LinkerSym::Etext);
  for (const char *s : {"edata", "_edata"})
    define(ctx, s, STV_DEFAULT, LinkerSym::Edata);
}

static void addSymbolsOfSections(Ctx &ctx) {
  auto addRange = [&](const string &start, const string &end, u32 vis, int cls) {
    if (bool a = define(ctx, start, vis, LinkerSym::ClassStart, cls),
        b = define(ctx, end, vis, LinkerSym::ClassEnd, cls);
        a || b)
      ctx.script->usedClasses.insert(cls);
  };
  for (auto [cls, start, end] : {std::tuple(OPreinitArray, "__preinit_array_start", "__preinit_array_end"),
                                 std::tuple(OInitArray, "__init_array_start", "__init_array_end"),
                                 std::tuple(OFiniArray, "__fini_array_start", "__fini_array_end")})
    addRange(start, end, STV_HIDDEN, cls);
  for (OutSec &o : ctx.outs)
    if (o.cls >= numKnownClasses && isCIdentifier(o.name))
      addRange("__start_" + str(o.name), "__stop_" + str(o.name), ctx.arg.startStopVisibility, o.cls);
  if (synSec(ctx, SynDynamic).type) {
    u32 id = insertSymbol(ctx, "_DYNAMIC");
    if (define(ctx, "_DYNAMIC", STV_HIDDEN, LinkerSym::Dynamic))
      ctx.symState[id] |= Weak;
    ctx.symState[id] = mergeVisibility(ctx.symState[id], STV_HIDDEN);
  }
  // Only for IRELATIVE relocations: a position-dependent static executable has no others.
  if (!ctx.arg.pic) {
    define(ctx, "__rela_iplt_start", STV_HIDDEN, LinkerSym::RelaDyn);
    define(ctx, "__rela_iplt_end", STV_HIDDEN, LinkerSym::RelaDynEnd);
  }
  if (u32 id = findSymbol(ctx, "_TLS_MODULE_BASE_"); id && ctx.symState[id] & UsedInObj && kindOf(ctx, id) == KUndef)
    if (define(ctx, "_TLS_MODULE_BASE_", STV_HIDDEN, LinkerSym::TlsBase, absoluteBase))
      ctx.symState[id] = withType(ctx.symState[id], STT_TLS);
}

void yauld::placeSynthetics(Ctx &ctx) {
  for (int s = 0; s < numSynthetics; ++s)
    if (SynPlace &p = ctx.syn[s]; p.out >= 0)
      p.va = ctx.outs[p.out].addr + ctx.synFile->secOff[firstSec + s];
}

// lld: setReservedSymbolSections. As in lld, segments that turn out to be empty count.
static void placeLinkerSyms(Ctx &ctx) {
  int load = elfHeader, readOnly = elfHeader, data = elfHeader, lastOut = -1;
  for (const OutPhdr &p : ctx.phdrs)
    if (p.type == PT_LOAD) {
      load = p.last < 0 ? programHeaders : ctx.outs[p.last].cls;
      lastOut = p.last < 0 ? int(ctx.outs.size()) : p.last;
    }
  for (int i = 0; i < int(ctx.outs.size()); ++i) {
    const OutSec &o = ctx.outs[i];
    if (o.flags & shfLarge)
      continue;
    if (o.load >= 0 && !(ctx.phdrs[o.load].flags & PF_W))
      readOnly = o.cls;
    if (i <= lastOut && o.type != SHT_NOBITS)
      data = o.cls;
  }
  for (LinkerSym &s : ctx.linkerSyms) {
    auto synthetic = [&](Synthetic syn) {
      if (ctx.syn[syn].out >= 0) {
        s.cls = synSec(ctx, syn).osec;
        s.syn = syn;
      }
    };
    switch (s.kind) {
    case LinkerSym::Header:
    case LinkerSym::TlsBase:
    case LinkerSym::Assigned:
      break;
    case LinkerSym::GotPlt:
      synthetic(SynGotPlt);
      break;
    case LinkerSym::Dynamic:
      synthetic(SynDynamic);
      break;
    case LinkerSym::Bss:
      s.cls = ctx.outOfClass[OBss] < 0 ? int(absoluteBase) : OBss;
      break;
    case LinkerSym::End:
    case LinkerSym::Etext:
    case LinkerSym::Edata:
      s.cls = s.kind == LinkerSym::End ? load : s.kind == LinkerSym::Etext ? readOnly : data;
      s.end = true;
      break;
    case LinkerSym::RelaDynEnd:
    case LinkerSym::RelaDyn:
      synthetic(SynRelaDyn);
      s.end = s.syn >= 0 && s.kind == LinkerSym::RelaDynEnd;
      break;
    case LinkerSym::ClassEnd:
    case LinkerSym::ClassStart:
      if (ctx.outOfClass[s.cls] < 0)
        s.cls = elfHeader;
      s.end = s.cls >= 0 && s.kind == LinkerSym::ClassEnd;
      break;
    }
  }
}

u64 yauld::offsetOf(Ctx &ctx, const LinkerSym &s) {
  if (s.syn >= 0)
    return ctx.synFile->secOff[firstSec + s.syn] + (s.end ? synSec(ctx, Synthetic(s.syn)).size : 0);
  return !s.end                    ? s.offset
         : s.cls == programHeaders ? ctx.headerSize
         : s.cls == elfHeader      ? sizeof(Ehdr)
                                   : ctx.outs[ctx.outOfClass[s.cls]].size;
}

u64 yauld::offsetInOutput(Ctx &ctx, const ObjFile &f, const Sec &s, u64 off) {
  if (s.flags & SPieces)
    return mergedOffset(ctx, f, s, off);
  if (s.flags & SEh)
    return ctx.synFile->secOff[firstSec + SynEhFrame] + ehOffset(f, s, off);
  return offsetOf(ctx, s) + off;
}

// lld: Writer::finalizeAddressDependentContent
static void finalizeAddresses(Ctx &ctx) {
  assignAddresses(ctx);
  if (ctx.hasLinkOrder)
    resolveLinkOrder(ctx);
  if (ctx.arg.relocatable) {
    for (OutSec &o : ctx.outs) {
      o.addr = 0;
      const auto &runs = ctx.classRuns[o.cls];
      if (o.type != SHT_GROUP || !runs.n)
        continue;
      const Sec &s = runs[0].file->secs[runs[0].first];
      if (runs.n > 1 || s.type != SHT_GROUP) // ld.lld has them overlap others
        unsupported(ctx, "an output section with a section group and other sections");
      else
        o.size = 4 + 4 * membersInOutput(ctx, *runs[0].file, s).size();
    }
    placeSynthetics(ctx);
    return;
  }
  const bool hasDescriptions = ctx.script->hasDescriptions;
  if (!hasDescriptions)
    orderRelative(ctx);
  int passes = 0;
  bool isMoved = hasDescriptions && ctx.hasLinkOrder; // resolveLinkOrder() has moved sections: no new offsets yet
  do {
    if (hasDescriptions)
      orderRelative(ctx);
    const bool resized = synOut(ctx, SynRelrDyn) && encodeRelr(ctx);
    if (resized)
      resizeSynthetic(ctx, SynRelrDyn, 8 * ctx.relr.n);
    auto [section, symbol] = assignAddresses(ctx);
    if (resized)
      continue;
    if (section < 0 && !symbol) {
      if (std::exchange(isMoved, false))
        continue;
      break;
    }
    if (++passes == 5) {
      if (section >= 0)
        errorOrWarn(ctx, "address (" + hex(ctx.outs[section].addr) + ") of section '" + str(ctx.outs[section].name) +
                             "' does not converge");
      if (symbol)
        errorOrWarn(ctx, "assignment to symbol " + demangleId(ctx, symbol) + " does not converge");
      break;
    }
  } while (!ctx.e.count);
  for (OutSec &o : ctx.outs) {
    if (o.addr % o.align)
      warn(ctx, "address (" + hex(o.addr) + ") of section " + str(o.name) + " is not a multiple of alignment (" +
                    std::to_string(o.align) + ")");
    if (!ctx.script->hasSections && o.flags & SHF_ALLOC && o.addr < ctx.imageBase)
      errorOrWarn(ctx, "section '" + str(o.name) + "' address (" + hex(o.addr) + ") is smaller than image base (" +
                           hex(ctx.imageBase) + "); specify --image-base");
  }
}

// Values of symbols

[[gnu::noinline]] static u64 absolute(Ctx &ctx, const ObjFile &f, const ElfSym &sym) {
  if (addressOf(sym.value) != sym.value)
    unsupported(ctx, f.name() + ": the value " + hex(sym.value) + " of absolute symbol " + (f.strtab + sym.name));
  return (sym.value & vaMask) | pcOnlyVA;
}

static void assignValues(Ctx &ctx) {
  for (auto [s, kept] : ctx.folded)
    ctx.objs[s->file]->secOff[ctx.objs[s->file]->indexOf(s)] = offsetOf(ctx, *kept);
  std::vector<u64> classAddr(ctx.outOfClass.size());
  for (u32 c = 0; c < classAddr.size(); ++c)
    classAddr[c] = ctx.outOfClass[c] < 0 ? 0 : ctx.outs[ctx.outOfClass[c]].addr;
  parallelFor(ctx, ctx.liveObjs.n, [&](size_t pos) {
    ObjFile &f = *ctx.liveObjs[pos];
    u64 *secVA = alloc<u64>(f.numSecs);
    for (u32 s = firstSec; s < f.numSecs; ++s)
      secVA[s] = classAddr[f.secs[s].osec] + f.secOff[s];
    auto value = [&](const ElfSym &sym) -> u64 {
      u32 s = f.secOf(sym);
      if (s < firstSec)
        return s == noSec && sym.shndx != SHN_UNDEF ? absolute(ctx, f, sym) : pcOnlyVA;
      u8 st = f.state[s].load(relaxed);
      if (!(st & Live))
        return pcOnlyVA;
      const Sec &sec = f.secs[s];
      if (unlikely(sec.flags & (SPieces | SEh | STls))) {
        if (sec.flags & SPieces) {
          if (sym.type() == STT_SECTION)
            return slowVA;
          return classAddr[sec.osec] + mergedOffset(ctx, f, sec, sym.value);
        }
        if (sec.flags & SEh)
          return synAddr(ctx, SynEhFrame) + ehOffset(f, sec, sym.value);
        return (secVA[s] + sym.value) | pcOnlyVA;
      }
      return secVA[s] + sym.value;
    };
    for (u32 i = 0; i < f.firstGlobal; ++i)
      f.localVA[i] = value(f.syms[i]);
    for (u32 i = f.firstGlobal; i < f.numSyms; ++i)
      if (f.symInfo[i - f.firstGlobal] & IDefined) {
        u32 id = f.symId[i - f.firstGlobal];
        if (ctx.symDef[id].file == f.id && ctx.symDef[id].sym == i && kindOf(ctx, id) == KDefined)
          ctx.symVA[id] = value(f.syms[i]);
      }
    for (auto [id, real, wrap] : ctx.wrapped) // no file has the symbol unless it refers to __real_
      if (ctx.symDef[id].file == f.id && kindOf(ctx, id) == KDefined)
        ctx.symVA[id] = value(f.syms[ctx.symDef[id].sym]);
  });
  for (u32 i = 0; i < ctx.commonSyms.n; ++i)
    if (kindOf(ctx, ctx.commonSyms[i]) == KDefined)
      ctx.symVA[ctx.commonSyms[i]] =
          classAddr[ctx.liveObjs[0]->secs[firstSec + i].osec] + ctx.liveObjs[0]->secOff[firstSec + i];
  const bool mayPreempt = ctx.arg.shared || ctx.definesShared;
  parallelForSymbols(ctx, [&](u32 id) {
    u32 kind = kindOf(ctx, id);
    if (kind == KShared) // only calls use the address
      ctx.symVA[id] = pcOnlyVA | (ctx.symFlags[id].load(relaxed) & NeedPlt ? pltEntryVA(ctx, slotsOf(ctx, id).plt) : 0);
    else if (kind != KDefined)
      ctx.symVA[id] = pcOnlyVA | slowVA;
    else if (mayPreempt && ctx.symFlags[id].load(relaxed) & Preempt)
      ctx.symVA[id] = slowVA | (isOfDso(ctx, id) ? pltEntryVA(ctx, slotsOf(ctx, id).plt) : ctx.symVA[id]);
  });

  for (const CopiedSym &c : ctx.copiedSyms)
    ctx.symVA[c.id] = slowVA | (classAddr[ctx.symSec[c.id]->osec] + offsetOf(ctx, *ctx.symSec[c.id]));
  for (Ifunc &i : ctx.ifuncs) {
    u64 &va = i.id ? ctx.symVA[i.id] : ctx.liveObjs[i.local.file]->localVA[i.local.sym];
    i.resolver = addressOf(va);
    va = slowVA | (i.isCanonical ? pltEntryVA(ctx, i.plt) : i.resolver);
  }
  for (OutPhdr &p : ctx.phdrs)
    if (p.type == PT_TLS && p.first >= 0) {
      const OutSec &a = ctx.outs[p.first], &b = ctx.outs[p.last];
      u64 size = b.addr + b.size - a.addr;
      ctx.tlsBase = a.addr;
      ctx.threadPointer = ctx.arch->threadPointer(a.addr, size, p.align);
      break;
    }
  // PHDRS may lack PT_TLS, which is an error where a symbol is written. Go on with zeros.
  if (!ctx.threadPointer && !ctx.arg.relocatable &&
      std::any_of(ctx.outs.begin(), ctx.outs.end(), [](auto &o) { return o.flags & SHF_TLS; }))
    for (ObjFile *f : ctx.liveObjs)
      for (u32 i = 1; i < f->numSyms; ++i)
        if (f->syms[i].type() == STT_TLS)
          (i < f->firstGlobal ? f->localVA[i] : ctx.symVA[f->symId[i - f->firstGlobal]]) = 0;
  for (const LinkerSym &s : ctx.linkerSyms) {
    u64 va = offsetOf(ctx, s);
    if (s.kind == LinkerSym::TlsBase)
      va = ctx.arg.shared ? ctx.tlsBase : ctx.threadPointer;
    else if (s.cls >= 0)
      va += classAddr[s.cls];
    else if (s.cls == elfHeader || s.cls == programHeaders)
      va += ctx.imageBase;
    if (addressOf(va) != va)
      unsupported(ctx, "the value " + hex(va) + " of symbol " + demangleId(ctx, s.id));
    ctx.symVA[s.id] = (va & vaMask) | (va > vaMask || typeOf(ctx, s.id) == STT_TLS ? pcOnlyVA : 0) |
                      (ctx.symFlags[s.id].load(relaxed) & Preempt ? slowVA : 0);
  }
}

static void assignEntry(Ctx &ctx) {
  if (u32 id = findSymbol(ctx, ctx.arg.entry); id && ctx.symState[id] & Inserted)
    ctx.entryVA = kindOf(ctx, id) == KDefined ? addressOf(ctx.symVA[id]) : 0;
  else if (u64 v; toInteger(ctx.arg.entry, v))
    ctx.entryVA = v;
  else if (ctx.arg.warnMissingEntry)
    warn(ctx, "cannot find entry symbol " + ctx.arg.entry + "; not setting start address");
}

void yauld::layoutOutput(Ctx &ctx) {
  createSyntheticSections(ctx);
  if (ctx.arg.debugNames)
    mergeDebugNames(ctx);
  if (ctx.arg.gdbIndex)
    createGdbIndex(ctx);
  if (ctx.script->hasDescriptions)
    matchSections(ctx);
  mergeSections(ctx);
  phase(ctx, "merge");
  if (ctx.script->hasDescriptions)
    commitSections(ctx);
  if (ctx.arg.icf)
    foldSections(ctx);
  readCallGraph(ctx);
  if (ctx.arg.branchToBranch)
    redirectBranches(ctx);
  if (!ctx.script->hasDescriptions)
    layoutInputs(ctx);
  phase(ctx, "runs");
  if (!ctx.arg.relocatable)
    addSymbolsOfSections(ctx);
  demoteSymbols(ctx);
  defineSymbols(ctx);
  phase(ctx, "demote");
  scanExact(ctx);
  phase(ctx, "exact scan");

  countSymbols(ctx);
  if (ctx.hasDynsym && ctx.arg.gnuHash)
    buildGnuHash(ctx);
  if (ctx.hasDynsym && ctx.arg.sysvHash)
    buildSysvHash(ctx);
  for (u32 i = 0; i < ctx.dynSyms.n; ++i)
    addSlots(ctx, ctx.dynSyms[i].id).dynsym = i + 1;
  checkSharedReferences(ctx);
  phase(ctx, "symbols");
  u64 ehSize = layoutEhFrame(ctx);
  reportDiags(ctx);
  phase(ctx, "eh_frame");

  bool usesGotSym = ctx.needsGotBase;
  for (LinkerSym &s : ctx.linkerSyms)
    usesGotSym |= s.kind == LinkerSym::GotPlt;
  bool anyEh = synSec(ctx, SynEhFrame).type &&
               std::any_of(ctx.liveObjs.begin(), ctx.liveObjs.end(), [](ObjFile *f) { return f->ehs.n; });
  u64 numGotRels = 0; // not relative
  for (GotEntry &g : ctx.gotEntries) {
    u32 type = gotRelType(ctx, g);
    numGotRels += type && type != ctx.arch->relativeRel;
    if (g.use == GotTlsIe && ctx.arg.shared)
      ctx.arg.dtFlags |= DF_STATIC_TLS;
  }
  u32 numPlt = ctx.pltSyms.n;
  const Arch &arch = *ctx.arch;
  if (ctx.arg.pic)
    collectRelative(ctx);
  u64 numRela = ctx.numRelative + ctx.dynRelocs.n + numGotRels + ctx.ifuncs.n;
  ctx.numGotPlt = numPlt || usesGotSym ? 3 + numPlt : 0;
  for (const CopiedSym &c : ctx.copiedSyms)
    numRela += !c.alias;
  auto add = [&](Synthetic s, u64 size, bool needed = true) {
    Sec &sec = synSec(ctx, s);
    sec.size = checkedSize(ctx, size, ctx.synFile->names[firstSec + s]);
    if (!sec.type) {
      if (ctx.synFile->stateOf(&sec) & Discarded)
        ctx.syn[s].discarded = alloc<u8>(size);
      return;
    }
    appendSection(ctx, *ctx.synFile, firstSec + s, needed);
    if (needed)
      ctx.syn[s].out = 0; // set below
  };
  // Sections of the same rank keep this order. Sizes of 0 are set below.
  const u32 numDyn = ctx.dynSyms.n + 1;
  const Config &c = ctx.arg;
  add(SynInterp, c.interp.size() + 1);
  add(SynBss, 0, false);
  add(SynBssRelRo, 0, false);
  add(SynBuildId, c.buildId ? buildIdOffset + c.buildId->size() : 0);
  add(SynDynsym, 24 * u64(numDyn));
  add(SynVersym, 2 * u64(numDyn), ctx.verdef.n || ctx.verneed.n);
  add(SynVerdef, ctx.verdef.n);
  add(SynVerneed, ctx.verneed.n, ctx.verneed.n);
  add(SynGnuHash, 4 * u64(ctx.gnuHash.n));
  add(SynHash, 4 * u64(ctx.sysvHash.n));
  add(SynDynamic, 0);
  add(SynDynstr, 0);
  add(SynRelaDyn, 24 * numRela, numRela || (c.pic && !c.relrPack && ctx.gotRelaxed));
  add(SynRelrDyn, 0, c.pic && (ctx.hasRelr || ctx.gotRelaxed));
  add(SynEhFrameHdr, 12 + 8 * u64(ctx.numFdes), anyEh);
  add(SynEhFrame, ehSize, anyEh);
  add(SynPackageNote, 16 + alignTo(c.packageMetadata.size() + 1, 4));
  add(SynGot, 8 * u64(ctx.gotEntries.n), ctx.gotEntries.n || ctx.gotRelaxed);
  add(SynGotPlt, 8 * u64(ctx.numGotPlt + ctx.ifuncs.n), ctx.numGotPlt || ctx.ifuncs.n);
  add(SynRelaPlt, 24 * u64(numPlt), numPlt);
  const bool usesHeader = numPlt || (arch.pltSecHeaderSize && ctx.ifuncs.n);
  add(SynPlt, arch.pltHeaderSize + arch.pltEntrySize * u64(numPlt), arch.pltSec ? numPlt : usesHeader);
  add(SynPltSec, arch.pltSecHeaderSize + arch.pltEntrySize * u64(numPlt), usesHeader);
  add(SynIplt, arch.pltEntrySize * u64(ctx.ifuncs.n), ctx.ifuncs.n);
  add(SynGnuProperty, 32);
  add(SynDebugNames, sizeOfDebugNames(ctx), sizeOfDebugNames(ctx));
  add(SynGdbIndex, sizeOfGdbIndex(ctx), sizeOfGdbIndex(ctx));
  add(SynGnuStack, 0);
  add(SynSymtab, 24 * u64(ctx.numSymtab));
  add(SynShstrtab, 0);
  add(SynStrtab, ctx.strtabSize);
  // As in lld, --section-start takes a section out of what the padding is for.
  auto needsRelro = [&](const OutSec &o) {
    return isRelro(ctx, o) && !(o.type == SHT_NOBITS && o.flags & SHF_TLS) && !startOption(ctx, o.name);
  };
  add(SynRelroPadding, 0,
      ctx.script->hasDescriptions ||
          (std::any_of(ctx.outs.begin(), ctx.outs.end(), needsRelro) && !startOption(ctx, ".relro_padding")));

  for (OutSec &o : ctx.outs) {
    if (!ctx.arg.sectionHeader && !(o.flags & SHF_ALLOC))
      o.type = SHT_NOBITS; // is not in the output
    o.startVA = startOption(ctx, o.name);
    o.rank = rankOf(ctx, o);
  }
  if (ctx.script->hasDescriptions)
    orderOutputs(ctx);
  else
    describeOutputs(ctx);
  for (int i = 0; i < int(ctx.outs.size()); ++i) {
    OutSec &o = ctx.outs[i];
    ctx.outOfClass[o.cls] = i;
    o.shName = ctx.shstrtab.add(o.name);
  }
  for (int s = 0; s < numSynthetics; ++s)
    if (SynPlace &p = ctx.syn[s]; p.out >= 0)
      p.out = ctx.outOfClass[ctx.synFile->secs[firstSec + s].osec];
  for (int out : ctx.outOfClass)
    ctx.shndxOfClass.push_back(shndxOf(ctx, out));
  ctx.shndxOfClass[OStripped] = SHN_ABS;
  if (synOut(ctx, SynShstrtab))
    resizeSynthetic(ctx, SynShstrtab, ctx.shstrtab.data.size());
  auto link = [&](Synthetic from, Synthetic to) {
    if (synOut(ctx, from) && synOut(ctx, to))
      synOut(ctx, from)->link = ctx.syn[to].out + 1;
  };
  link(SynDynsym, SynDynstr);
  link(SynVersym, SynDynsym);
  link(SynVerdef, SynDynstr);
  link(SynVerneed, SynDynstr);
  link(SynGnuHash, SynDynsym);
  link(SynHash, SynDynsym);
  link(SynDynamic, SynDynstr);
  if (numRela)
    link(SynRelaDyn, SynDynsym);
  link(SynRelaPlt, SynDynsym);
  link(SynSymtab, SynStrtab);
  linkCopiedSections(ctx);
  if (OutSec *o = synOut(ctx, SynDynsym))
    o->info = 1;
  if (OutSec *o = synOut(ctx, SynVerdef))
    o->info = ctx.verdef.n / verdefSize;
  if (OutSec *o = synOut(ctx, SynVerneed))
    o->info = ctx.numVerneed;
  if (OutSec *o = synOut(ctx, SynSymtab))
    o->info = ctx.numLocalSyms;
  if (OutSec *o = synOut(ctx, SynRelaPlt); o && synOut(ctx, SynGotPlt)) {
    o->info = ctx.syn[SynGotPlt].out + 1;
    o->flags |= SHF_INFO_LINK;
  }

  if (!ctx.arg.relocatable)
    ctx.script->phdrs.empty() ? createPhdrs(ctx) : createDescribedPhdrs(ctx);
  ctx.headerSize = sizeof(Ehdr) + ctx.phdrs.size() * sizeof(Phdr);
  if (ctx.hasDynsym) {
    computeDynamic(ctx);
    resizeSynthetic(ctx, SynDynstr, ctx.dynstr.data.size());
    resizeSynthetic(ctx, SynDynamic, 16 * ctx.dynamicEntries.n);
  }
  placeLinkerSyms(ctx);
  checkCrossRefs(ctx);
  finalizeAddresses(ctx);
  checkScriptConditions(ctx);
  if (ctx.script->hasSections)
    allocateHeaders(ctx);
  removeEmptyLoads(ctx);
  phase(ctx, "addresses");
  assignValues(ctx);
  if (sizeOfDebugNames(ctx))
    relocateDebugNames(ctx);
  if (!ctx.e.count)
    compressSections(ctx);
  assignFileOffsets(ctx);
  writeMapAndCref(ctx);
  if (ctx.arg.printMemoryUsage)
    printMemoryUsage(ctx);
  if (ctx.arg.checkSections)
    checkSections(ctx);
  checkErrors(ctx);
  checkSupported(ctx);
  assignEntry(ctx);
  if (ctx.hasDynsym)
    computeDynamic(ctx);
  phase(ctx, "values");
}
