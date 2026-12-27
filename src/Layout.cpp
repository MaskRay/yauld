//===- Layout.cpp - Places and values of symbols --------------------------===//

// Where sections and symbols are in the output: defines the symbols of the linker, and computes the values of all.

#include "Layout.h"
#include "DynRelocs.h"
#include "LinkerScript.h"
#include "Names.h"
#include "Resolve.h"
#include <algorithm>
#include <utility>

using namespace yauld;

// Symbols that the linker defines

// Defines the symbol if a file refers to it and none defines it. cls: LinkerSym::cls (lld: addOptionalRegular)
static bool define(Ctx &ctx, string_view name, u32 visibility, LinkerSym::Kind kind, int cls = elfHeader) {
  const u32 id = findSymbol(ctx, name);
  if (!id || !(ctx.symState[id] & Inserted) || kindOf(ctx, id) == KDefined)
    return false;
  // The scan has treated it as a symbol of a shared library.
  if (kindOf(ctx, id) == KShared)
    ctx.rescan = true;
  u32 state = mergeVisibility(ctx.symState[id], visibility);
  state = (state & ~(KindMask | BindingMask | TypeMask)) | KDefined | UsedInObj;
  if (ctx.arg.exportDynamic && !isLocalized(state))
    state |= Exported;
  ctx.symState[id] = state;
  ctx.symDef[id] = {0, u32(ctx.linkerSyms.size())};
  ctx.symFlags[id].store(ctx.symFlags[id].load(relaxed) & ~Preempt, relaxed);
  ctx.linkerSyms.push_back({id, kind, cls});
  traceSymbol(ctx, id, state, 0, "definition of");
  return true;
}

// lld: addReservedSymbols
void yauld::addSymbolsOfLinker(Ctx &ctx) {
  const char *gotName = "_GLOBAL_OFFSET_TABLE_";
  const u32 gotSym = findSymbol(ctx, gotName);
  if (gotSym && ctx.symState[gotSym] & Inserted) {
    if (kindOf(ctx, gotSym) == KDefined)
      fatal(ctx, fileOf(ctx, gotSym) + " cannot redefine linker defined symbol '" + gotName + "'");
    // Without a reference from an object, .symtab does not have it.
    const bool isUsed = ctx.symState[gotSym] & UsedInObj;
    define(ctx, gotName, STV_HIDDEN, LinkerSym::GotBase);
    if (!isUsed)
      ctx.symState[gotSym] &= ~UsedInObj;
  }
  for (const char *name : {"__ehdr_start", "__executable_start", "__dso_handle"})
    define(ctx, name, STV_HIDDEN, LinkerSym::Header);
  // SECTIONS is to define the others.
  if (ctx.script->hasSections)
    return;
  define(ctx, "__bss_start", STV_DEFAULT, LinkerSym::Bss);
  for (const char *name : {"end", "_end"})
    define(ctx, name, STV_DEFAULT, LinkerSym::End);
  for (const char *name : {"etext", "_etext"})
    define(ctx, name, STV_DEFAULT, LinkerSym::Etext);
  for (const char *name : {"edata", "_edata"})
    define(ctx, name, STV_DEFAULT, LinkerSym::Edata);
}

// Returns the class of the first output section with the name, or absoluteBase.
static int classOfName(Ctx &ctx, string_view name) {
  auto it = std::find_if(ctx.outs.begin(), ctx.outs.end(), [&](const OutSec &out) { return out.name == name; });
  return it == ctx.outs.end() ? int(absoluteBase) : int(it->cls);
}

// lld: Writer::addStartEndSymbols, addStartStopSymbols, and more of finalizeSections
void yauld::addSymbolsOfSections(Ctx &ctx) {
  auto addRange = [&](const string &start, const string &end, u32 visibility, int cls) {
    const bool definesStart = define(ctx, start, visibility, LinkerSym::ClassStart, cls);
    const bool definesEnd = define(ctx, end, visibility, LinkerSym::ClassEnd, cls);
    if (definesStart || definesEnd)
      ctx.script->usedClasses.insert(cls);
  };
  addRange("__preinit_array_start", "__preinit_array_end", STV_HIDDEN, OPreinitArray);
  addRange("__init_array_start", "__init_array_end", STV_HIDDEN, OInitArray);
  addRange("__fini_array_start", "__fini_array_end", STV_HIDDEN, OFiniArray);
  for (const OutSec &out : ctx.outs)
    if (out.cls >= numKnownClasses && isCIdentifier(out.name))
      addRange("__start_" + str(out.name), "__stop_" + str(out.name), ctx.arg.startStopVisibility, out.cls);

  if (ctx.arch->machine == EM_ARM) {
    // Without descriptions, the section comes later.
    const int exidx = ctx.script->hasDescriptions ? classOfName(ctx, ".ARM.exidx") : synSec(ctx, SynArmExidx).osec;
    if (exidx != absoluteBase)
      addRange("__exidx_start", "__exidx_end", STV_HIDDEN, exidx);
  }
  if (synSec(ctx, SynDynamic).type) {
    const u32 id = insertSymbol(ctx, "_DYNAMIC");
    if (define(ctx, "_DYNAMIC", STV_HIDDEN, LinkerSym::Dynamic))
      ctx.symState[id] |= Weak;
    ctx.symState[id] = mergeVisibility(ctx.symState[id], STV_HIDDEN);
  }
  // Only for IRELATIVE relocations: a position-dependent static executable has no others.
  if (!ctx.arg.pic) {
    const bool isRela = ctx.arg.isRela;
    const bool hasStart =
        define(ctx, isRela ? "__rela_iplt_start" : "__rel_iplt_start", STV_HIDDEN, LinkerSym::RelaDyn);
    // As in lld, the end alone is that of no relocations.
    define(ctx, isRela ? "__rela_iplt_end" : "__rel_iplt_end", STV_HIDDEN,
           hasStart ? LinkerSym::RelaDynEnd : LinkerSym::Header);
  }
  // The global pointer reaches 2 KiB in both directions.
  if (ctx.arch->machine == EM_RISCV && !ctx.arg.shared) {
    const int sdata = classOfName(ctx, ".sdata");
    const bool hasSdata = sdata != absoluteBase;
    if (define(ctx, "__global_pointer$", STV_DEFAULT, hasSdata ? LinkerSym::ClassStart : LinkerSym::Header,
               hasSdata ? sdata : int(elfHeader)))
      ctx.linkerSyms.back().offset = 0x800;
  }
  const char *tlsName = "_TLS_MODULE_BASE_";
  const u32 tlsSym = ctx.arch->machine == EM_X86_64 ? findSymbol(ctx, tlsName) : 0;
  if (tlsSym && ctx.symState[tlsSym] & UsedInObj && kindOf(ctx, tlsSym) == KUndef)
    if (define(ctx, tlsName, STV_HIDDEN, LinkerSym::TlsBase, absoluteBase))
      ctx.symState[tlsSym] = withType(ctx.symState[tlsSym], STT_TLS);
}

// lld: setReservedSymbolSections. As in lld, segments that turn out to be empty count.
void yauld::placeLinkerSyms(Ctx &ctx) {
  // The last class in a PT_LOAD segment, in a read-only one, and with contents
  int lastLoaded = elfHeader;
  int lastReadOnly = elfHeader;
  int lastData = elfHeader;
  int lastOut = -1; // index of the output section of lastLoaded
  for (const OutPhdr &phdr : ctx.phdrs) {
    if (phdr.type != PT_LOAD)
      continue;
    const bool hasSections = phdr.last >= 0;
    lastLoaded = hasSections ? ctx.outs[phdr.last].cls : programHeaders;
    lastOut = hasSections ? phdr.last : ctx.outs.size();
  }
  for (int i = 0; i < int(ctx.outs.size()); ++i) {
    const OutSec &out = ctx.outs[i];
    if (out.flags & SHF_X86_64_LARGE)
      continue;
    if (out.load >= 0 && !(ctx.phdrs[out.load].flags & PF_W))
      lastReadOnly = out.cls;
    if (i <= lastOut && out.type != SHT_NOBITS)
      lastData = out.cls;
  }

  for (LinkerSym &sym : ctx.linkerSyms) {
    auto placeIn = [&](Synthetic syn) {
      if (ctx.syn[syn].out < 0)
        return;
      sym.cls = synSec(ctx, syn).osec;
      sym.syn = syn;
    };
    switch (sym.kind) {
    case LinkerSym::Header:
    case LinkerSym::TlsBase:
    case LinkerSym::Assigned:
      break;
    case LinkerSym::GotBase:
      placeIn(ctx.arch->gotBaseInGotPlt ? SynGotPlt : SynGot);
      break;
    case LinkerSym::Dynamic:
      placeIn(SynDynamic);
      break;
    case LinkerSym::Bss:
      sym.cls = ctx.arch->machine == EM_RISCV ? classOfName(ctx, ".sbss") : int(absoluteBase);
      if (sym.cls == absoluteBase && outOf(ctx, OBss))
        sym.cls = OBss;
      break;
    case LinkerSym::End:
      sym.cls = lastLoaded;
      sym.end = true;
      break;
    case LinkerSym::Etext:
      sym.cls = lastReadOnly;
      sym.end = true;
      break;
    case LinkerSym::Edata:
      sym.cls = lastData;
      sym.end = true;
      break;
    case LinkerSym::RelaDyn:
    case LinkerSym::RelaDynEnd:
      placeIn(sectionOfIrelative(ctx));
      sym.end = sym.syn >= 0 && sym.kind == LinkerSym::RelaDynEnd;
      break;
    case LinkerSym::ClassStart:
    case LinkerSym::ClassEnd:
      if (ctx.outOfClass[sym.cls] < 0)
        sym.cls = elfHeader;
      sym.end = sym.cls >= 0 && sym.kind == LinkerSym::ClassEnd;
      break;
    }
  }
}

// Offsets

u64 yauld::offsetOf(Ctx &ctx, const LinkerSym &sym) {
  if (sym.syn >= 0) {
    const u64 start = ctx.synFile->secOff[firstSec + sym.syn];
    return sym.end ? start + synSec(ctx, Synthetic(sym.syn)).size : start;
  }
  if (!sym.end)
    return sym.offset;
  if (sym.cls == programHeaders)
    return ctx.headerSize;
  if (sym.cls == elfHeader)
    return ctx.arch->elf.ehdr;
  return ctx.outs[ctx.outOfClass[sym.cls]].size;
}

u64 yauld::offsetInOutput(Ctx &ctx, const ObjFile &file, const Sec &sec, u64 off) {
  if (sec.flags & SPieces)
    return mergedOffset(ctx, file, sec, off);
  if (sec.flags & SEh)
    return ctx.synFile->secOff[firstSec + SynEhFrame] + ehOffset(file, sec, off);
  return offsetOf(ctx, sec) + off;
}

void yauld::reportOutside(Ctx &ctx, const ObjFile &file, const Sec &sec, const Rela &rel, u64 off) {
  const u64 relOff = (const u8 *)&rel - file.relBase;
  diag(ctx, {file.pos, relOff}, file.place(&sec) + ": offset " + hex(off) + " is outside the section");
}

// Values of symbols

[[gnu::noinline]] static u64 absoluteValue(Ctx &ctx, const ObjFile &file, const ElfSym &sym) {
  if (addressOf(sym.value) != sym.value)
    unsupported(ctx, file.name() + ": the value " + hex(sym.value) + " of absolute symbol " + (file.strtab + sym.name));
  return symVAOf(sym.value) | pcOnlyVA;
}

u64 yauld::strippedOffset(const ObjFile &file, const Sec &sec, u64 off) {
  const Shdr &shdr = file.shdrs[file.headerOf(&sec)];
  if (!off || !(shdr.flags & SHF_MERGE) || !shdr.entsize || shdr.flags & SHF_COMPRESSED || off > shdr.size)
    return off;
  if (!(shdr.flags & SHF_STRINGS))
    return off % shdr.entsize;
  const u8 *data = file.data + shdr.offset;
  auto isTerminator = [&](u64 at) { return std::all_of(data + at, data + at + shdr.entsize, [](u8 c) { return !c; }); };
  u64 start = off - off % shdr.entsize;
  while (start && !isTerminator(start - shdr.entsize))
    start -= shdr.entsize;
  return off - start;
}

// Returns the value of a symbol in a section that --strip-debug drops. That of a section symbol depends on the addend.
[[gnu::noinline]] static u64 strippedValue(const ObjFile &file, const Sec &sec, const ElfSym &sym) {
  const bool isMerge = file.shdrs[file.headerOf(&sec)].flags & SHF_MERGE;
  return isMerge && sym.type() == STT_SECTION ? slowVA : strippedOffset(file, sec, sym.value);
}

// Sets the values of the symbols that a file defines. classAddr: the addresses of the output sections by class
static void assignFileValues(Ctx &ctx, ObjFile &file, const std::vector<u64> &classAddr) {
  u64 *secAddr = alloc<u64>(file.numSecs);
  for (u32 i = firstSec; i < file.numSecs; ++i)
    secAddr[i] = classAddr[file.secs[i].osec] + file.secOff[i];

  const bool stripDebug = ctx.arg.stripDebug && ctx.arg.optimize;
  // Returns the address with the flag bits of symVA.
  auto valueOf = [&](const ElfSym &sym) -> u64 {
    const u32 secIndex = file.secOf(sym);
    if (secIndex < firstSec) {
      const bool isAbsolute = secIndex == noSec && sym.shndx != SHN_UNDEF;
      return isAbsolute ? absoluteValue(ctx, file, sym) : pcOnlyVA;
    }
    if (!(file.state[secIndex].load(relaxed) & InOutput))
      return pcOnlyVA;
    const Sec &sec = file.secs[secIndex];
    if (unlikely(stripDebug) && sec.osec == OStripped)
      return strippedValue(file, sec, sym);
    if (likely(!(sec.flags & (SPieces | SEh | STls))))
      return secAddr[secIndex] + sym.value;
    if (sec.flags & SPieces) {
      if (sym.type() == STT_SECTION)
        return slowVA;
      return classAddr[sec.osec] + mergedOffset(ctx, file, sec, sym.value);
    }
    if (sec.flags & SEh)
      return symVAOf(synAddr(ctx, SynEhFrame)) + ehOffset(file, sec, sym.value);
    return (secAddr[secIndex] + sym.value) | pcOnlyVA;
  };

  for (u32 i = 0; i < file.firstGlobal; ++i)
    file.localVA[i] = valueOf(file.syms[i]);
  for (u32 i = file.firstGlobal; i < file.numSyms; ++i) {
    if (!(file.symInfo[i - file.firstGlobal] & IDefined))
      continue;
    const u32 id = file.symId[i - file.firstGlobal];
    if (ctx.symDef[id].file == file.id && ctx.symDef[id].sym == i && kindOf(ctx, id) == KDefined)
      ctx.symVA[id] = valueOf(file.syms[i]);
  }
  // No file has the symbol in its table unless it refers to __real_.
  for (const Ctx::Wrapped &wrapped : ctx.wrapped) {
    const SymDef &def = ctx.symDef[wrapped.sym];
    if (def.file == file.id && kindOf(ctx, wrapped.sym) == KDefined)
      ctx.symVA[wrapped.sym] = valueOf(file.syms[def.sym]);
  }
}

// Sets the flag bits of symbols that have no definition or may be preempted, and the address of their PLT entries.
static void assignPreemptibleValues(Ctx &ctx) {
  const bool mayPreempt = ctx.arg.shared || ctx.definesShared;
  parallelForSymbols(ctx, [&](u32 id) {
    // The flags are read only where they matter, as they are another cache miss.
    auto hasFlag = [&](u16 flag) { return ctx.symFlags[id].load(relaxed) & flag; };
    const u32 kind = kindOf(ctx, id);
    if (kind == KShared) {
      // Only calls use the address.
      ctx.symVA[id] = pcOnlyVA;
      if (hasFlag(NeedPlt))
        ctx.symVA[id] |= pltEntryVA(ctx, slotsOf(ctx, id).plt);
    } else if (kind != KDefined) {
      ctx.symVA[id] = pcOnlyVA | slowVA;
    } else if (mayPreempt && hasFlag(Preempt)) {
      if (isOfDso(ctx, id))
        ctx.symVA[id] = pltEntryVA(ctx, slotsOf(ctx, id).plt);
      ctx.symVA[id] |= slowVA;
    }
  });
}

static void assignIfuncValues(Ctx &ctx) {
  for (Ifunc &ifunc : ctx.ifuncs) {
    u64 &va = ifunc.id ? ctx.symVA[ifunc.id] : ctx.liveObjs[ifunc.local.file]->localVA[ifunc.local.sym];
    ifunc.resolver = addressOf(va);
    va = slowVA | (ifunc.isCanonical ? pltEntryVA(ctx, ifunc.plt) : ifunc.resolver);
  }
}

// Sets the base of TLS offsets and the thread pointer, which are relative to PT_TLS.
static void computeTlsBase(Ctx &ctx) {
  const auto tls = std::find_if(ctx.phdrs.begin(), ctx.phdrs.end(),
                                [](const OutPhdr &phdr) { return phdr.type == PT_TLS && phdr.first >= 0; });
  if (tls != ctx.phdrs.end()) {
    const OutSec &first = ctx.outs[tls->first];
    const OutSec &last = ctx.outs[tls->last];
    ctx.tlsBase = first.addr;
    ctx.hasTlsSegment = true;
    ctx.threadPointer = ctx.arch->threadPointer(first.addr, last.addr + last.size - first.addr, tls->align);
  }

  // PHDRS may lack PT_TLS, which is an error where a symbol is written. Go on with zeros.
  if (ctx.hasTlsSegment || ctx.arg.relocatable)
    return;
  if (std::none_of(ctx.outs.begin(), ctx.outs.end(), [](const OutSec &out) { return out.flags & SHF_TLS; }))
    return;
  for (ObjFile *file : ctx.liveObjs)
    for (u32 i = 1; i < file->numSyms; ++i) {
      if (file->syms[i].type() != STT_TLS)
        continue;
      if (i < file->firstGlobal)
        file->localVA[i] = 0;
      else
        ctx.symVA[file->symId[i - file->firstGlobal]] = 0;
    }
}

// Sets the values of the symbols that the linker defines. classAddr: addresses of output sections by class
static void assignLinkerValues(Ctx &ctx, const std::vector<u64> &classAddr) {
  for (const LinkerSym &sym : ctx.linkerSyms) {
    u64 va = offsetOf(ctx, sym);
    if (sym.kind == LinkerSym::TlsBase)
      va = ctx.arg.shared ? ctx.tlsBase : ctx.threadPointer;
    else if (sym.cls >= 0)
      va += addressOf(classAddr[sym.cls]);
    else if (sym.cls == elfHeader || sym.cls == programHeaders)
      va += ctx.imageBase;
    if (addressOf(va) != va)
      unsupported(ctx, "the value " + hex(va) + " of symbol " + demangleId(ctx, sym.id));

    u64 flagBits = 0;
    if (typeOf(ctx, sym.id) == STT_TLS)
      flagBits |= pcOnlyVA;
    if (ctx.symFlags[sym.id].load(relaxed) & Preempt)
      flagBits |= slowVA;
    ctx.symVA[sym.id] = symVAOf(va) | flagBits;
  }
}

// Sets symVA and localVA of all symbols, once output sections have their addresses.
void yauld::assignValues(Ctx &ctx) {
  ctx.hasOldValues = false;
  auto placeFolded = [&](size_t i) {
    const auto &[sec, kept] = ctx.folded[i];
    ObjFile &file = *ctx.objs[sec->file];
    file.secOff[file.indexOf(sec)] = offsetOf(ctx, *kept);
  };
  parallelFor(ctx, ctx.folded.size, placeFolded, /*grain=*/256);
  std::vector<u64> classAddr(ctx.outOfClass.size());
  for (u32 cls = 0; cls < classAddr.size(); ++cls)
    if (const OutSec *out = outOf(ctx, cls))
      classAddr[cls] = symVAOf(out->addr);
  parallelFor(ctx, ctx.liveObjs.size, [&](size_t pos) { assignFileValues(ctx, *ctx.liveObjs[pos], classAddr); });

  for (u32 i = 0; i < ctx.commonSyms.size; ++i) {
    const u32 id = ctx.commonSyms[i];
    const ObjFile &file = *ctx.liveObjs[0];
    if (kindOf(ctx, id) == KDefined)
      ctx.symVA[id] = classAddr[file.secs[firstSec + i].osec] + file.secOff[firstSec + i];
  }
  assignPreemptibleValues(ctx);
  for (const CopiedSym &copied : ctx.copiedSyms) {
    const Sec &sec = *ctx.symSec[copied.id];
    ctx.symVA[copied.id] = slowVA | (classAddr[sec.osec] + offsetOf(ctx, sec));
  }
  assignIfuncValues(ctx);
  computeTlsBase(ctx);
  assignLinkerValues(ctx, classAddr);
}

// The entry is a symbol or a number. (lld: getEntryAddr)
void yauld::assignEntry(Ctx &ctx) {
  const string &entry = ctx.arg.entry;
  const u32 id = findSymbol(ctx, entry);
  u64 value;
  if (id && ctx.symState[id] & Inserted) {
    if (kindOf(ctx, id) != KDefined)
      return;
    // As in lld, a TLS symbol has its offset in the TLS segment.
    const u64 base = typeOf(ctx, id) == STT_TLS ? ctx.tlsBase : 0;
    ctx.entryVA = addressOf(ctx.symVA[id]) - base;
  } else if (toInteger(entry, value)) {
    ctx.entryVA = value;
  } else if (ctx.arg.warnMissingEntry) {
    warn(ctx, "cannot find entry symbol " + entry + "; not setting start address");
  }
}
