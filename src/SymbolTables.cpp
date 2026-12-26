//===- SymbolTables.cpp - Symbol tables and what symbols need -------------===//

// Decides which symbols .symtab and .dynsym have, and gives symbols GOT and PLT entries and copy relocations. .symtab
// has the local symbols of the files, those of output sections and resolvers, localized symbols, and global symbols.
// Writes the entries.

#include "SymbolTables.h"
#include "Arch.h"
#include "Digest.h"
#include "DynamicSections.h"
#include "InputFiles.h"
#include "Layout.h"
#include "LinkerScript.h"
#include "Names.h"
#include "OutputSections.h"
#include "Relocations.h"
#include "Resolve.h"
#include <algorithm>
#include <numeric>
#include <span>

using namespace yauld;

void yauld::readRetainedSymbols(Ctx &ctx) {
  if (ctx.arg.retainSymbolsFile.empty())
    return;
  ctx.retainedSymbols.emplace();
  for (string_view name : readLines(ctx, ctx.arg.retainSymbolsFile))
    ctx.retainedSymbols->insert(name);
}

bool yauld::isListedOrUsed(Ctx &ctx, u32 id) {
  // lld forgets the use of a symbol of a shared library when it defines the symbol for a copy relocation.
  const bool isReplaced = isOfDso(ctx, id) && kindOf(ctx, id) == KDefined;
  const bool isUsed = ctx.arg.copyRelocs && ctx.symFlags[id].load(relaxed) & Marked && !isReplaced;
  return isUsed || ctx.retainedSymbols->contains(nameInSymtab(ctx, id));
}

// Makes a symbol of a shared library that is not needed undefined. Returns its state.
[[gnu::noinline]] static u32 demoteShared(Ctx &ctx, u32 id) {
  // The dynamic linker resolves an ifunc of a shared library; here it is a function.
  u32 type = typeOf(ctx, id);
  if (type == STT_GNU_IFUNC)
    type = STT_FUNC;
  const u32 state = ctx.symState[id];
  ctx.symDef[id] = {};
  // The scan has not seen that a reference to foo@v is now an error, or that the symbol is no longer preemptible.
  if (state & UsedInObj && (state & Versioned || !ctx.dynamicUndefined))
    setFlag(ctx.rescan);
  return withType((state & ~(KindMask | BindingMask)) | KUndef | Weak, type);
}

// lld: demoteSymbolsAndComputeIsPreemptible. Symbols in dropped sections, unused definitions of archives and symbols of
// shared libraries that are not needed become undefined.
static void demoteSymbol(Ctx &ctx, u32 id) {
  u32 state = ctx.symState[id];
  const u32 oldKind = state & KindMask;
  if (oldKind == KDefined) {
    const Sec *sec = ctx.symSec[id];
    if (sec && !(ctx.objs[sec->file]->stateOf(sec) & InOutput)) {
      state = (state & ~(KindMask | UsedInObj)) | KUndef;
      if (state & Weak)
        state &= ~BindingMask;
      ctx.symSec[id] = nullptr;
      ctx.symFlags[id].store(ctx.symFlags[id].load(relaxed) & ~Plain, relaxed);
    }
  } else if (oldKind == KLazy) {
    state = (state & ~(KindMask | VersionLocal)) | KUndef;
    ctx.symDef[id] = {};
  } else if (oldKind == KShared && !dsoOf(ctx, id).needed.load(relaxed)) {
    state = demoteShared(ctx, id);
  }
  ctx.symState[id] = state;
  const u32 kind = state & KindMask;
  if (kind == KUndef && oldKind != KUndef)
    traceSymbol(ctx, id, state, ctx.symDef[id].file, "reference to");

  // lld: isPreemptible, also for undefined symbols that are not weak
  if (kind == KDefined || state & VisMask)
    return;
  const bool isPreemptible = kind == KShared || ctx.dynamicUndefined;
  const bool wasPreemptible = ctx.symFlags[id].load(relaxed) & Preempt;
  if (isPreemptible && !wasPreemptible)
    ctx.symFlags[id].fetch_or(Preempt, relaxed);
  else if (!isPreemptible && wasPreemptible) // It was a symbol of a shared library that is not needed.
    ctx.symFlags[id].fetch_and(~Preempt, relaxed);
}

void yauld::demoteSymbols(Ctx &ctx) {
  parallelForSymbols(ctx, [&](u32 id) { demoteSymbol(ctx, id); });
}

static bool localInSymtab(const ObjFile &file, u32 symIndex) {
  if (file.localLen[symIndex] == noName)
    return false;
  const ElfSym &sym = file.syms[symIndex];
  const u32 secIndex = file.secOf(sym);
  if (secIndex < firstSec)
    return secIndex == noSec;
  // This excludes InExidx: a mapping symbol may be in an entry that the output does not have.
  if (!(file.state[secIndex].load(relaxed) & Live))
    return false;
  const Sec &sec = file.secs[secIndex];
  if (!(sec.flags & SPieces))
    return true;
  return isPieceLive(file.merges[sec.relOff], sym.value);
}

// Copy relocations and canonical PLT entries

// lld: SharedFile::isReadOnly. Whether the address in the shared library is read-only at run time
static bool isReadOnly(const DsoFile &dso, u64 va) {
  for (const Phdr &phdr : phdrsOf(dso)) {
    const bool isMapped = phdr.type == PT_LOAD || phdr.type == PT_GNU_RELRO;
    if (isMapped && !(phdr.flags & PF_W) && va - phdr.vaddr < phdr.memsz)
      return true;
  }
  return false;
}

// lld: SharedSymbol::getAlignment. The alignment is not known, but the value and the section limit it.
static u64 alignmentOf(const DsoFile &dso, const ElfSym &sym) {
  u64 align = sym.value ? sym.value & -sym.value : 1ull << 63;
  if (sym.shndx && sym.shndx < dso.numShdrs)
    align = std::min<u64>(align, dso.shdrs[sym.shndx].addralign);
  return align;
}

namespace {
// The place of a symbol with a copy relocation
struct CopySection {
  Sec sec;
  u64 size;
  string_view name;
};
} // namespace

// lld: replaceWithDefined
static void becomeDefined(Ctx &ctx, u32 id) {
  traceSymbol(ctx, id, ctx.symState[id], ctx.symDef[id].file, "definition of");
  ctx.symState[id] = (ctx.symState[id] & ~KindMask) | KDefined;
}

// Defines a symbol of a shared library in the section that has been added last.
static void defineCopied(Ctx &ctx, u32 id, u32 numSections, bool isAlias) {
  becomeDefined(ctx, id);
  ctx.symState[id] |= UsedInObj;
  if (ctx.symFlags[id].load(relaxed) & NeedPlt)
    unsupported(ctx, "a call to " + str(symName(ctx, id)) + ", which has a copy relocation");
  ctx.copiedSyms.push({id, firstSec + numSections - 1, isAlias});
}

// lld: addCopyRelSymbol
static void copySymbol(Ctx &ctx, u32 id, Vec<CopySection> &sections) {
  const DsoFile &dso = dsoOf(ctx, id);
  const ElfSym &sym = elfSym(ctx, id);
  const u64 align = alignmentOf(dso, sym);
  if (!sym.size || !align || align > UINT32_MAX) {
    const string message = "cannot create a copy relocation for symbol " + demangleId(ctx, id);
    if (sym.size)
      fatal(ctx, withoutRecovery(ctx, message));
    diag(ctx, {ctx.copiedSyms.size}, message);
  }

  const Synthetic place = isReadOnly(dso, sym.value) ? SynBssRelRo : SynBss;
  Sec sec{};
  sec.osec = synSec(ctx, place).osec;
  sec.flags = SAlloc | SWrite | SNobits;
  sec.p2align = __builtin_ctzll(align | 1ull << 32);
  sec.type = SHT_NOBITS;
  sections.push({sec, sym.size, place == SynBss ? ".bss" : ".bss.rel.ro"});
  defineCopied(ctx, id, sections.size, /*isAlias=*/false);

  // Other symbols with the same address move, too.
  for (u32 i = dso.firstGlobal; i < dso.numSyms; ++i) {
    const ElfSym &other = dso.syms[i];
    if (other.value != sym.value || other.shndx == SHN_UNDEF || other.shndx == SHN_ABS || other.type() == STT_TLS)
      continue;
    u32 alias = dso.symId[i - dso.firstGlobal];
    if (!alias)
      alias = findSymbol(ctx, dso.strtab + other.name);
    if (alias && kindOf(ctx, alias) == KShared)
      defineCopied(ctx, alias, sections.size, /*isAlias=*/true);
  }
}

// Defines the symbols of shared libraries that the code of an executable refers to as if it had them.
static void defineSharedSymbols(Ctx &ctx) {
  Vec<CopySection> sections;
  for (u32 id : ctx.symVector) {
    const u16 flags = ctx.symFlags[id].load(relaxed);
    if (!(flags & (NeedCopy | NeedAddress)) || kindOf(ctx, id) != KShared)
      continue;
    if (flags & NeedCopy)
      copySymbol(ctx, id, sections);
    else
      becomeDefined(ctx, id);
  }

  ctx.copyFile = addInternalObj(ctx, sections.size);
  ObjFile &file = *ctx.copyFile;
  for (u32 i = 0; i < sections.size; ++i) {
    const u32 secIndex = firstSec + i;
    Sec &sec = file.secs[secIndex];
    sec = sections[i].sec;
    sec.file = file.id;
    setSize(ctx, sec, sections[i].size);
    file.names[secIndex] = sections[i].name;
    appendSection(ctx, file, secIndex);
  }
  for (const CopiedSym &copied : ctx.copiedSyms)
    ctx.symSec[copied.id] = &file.secs[copied.sec];
}

// Counting

static u32 sizeInStrtab(string_view name) { return name.empty() ? 0 : name.size() + 1; }

static void countLocals(Ctx &ctx, ObjFile &file) {
  file.numLocals = 0;
  file.localNameSize = 0;
  for (u32 i = 1; i < file.firstGlobal; ++i) {
    if (!localInSymtab(file, i))
      continue;
    ++file.numLocals;
    if (file.localLen[i])
      file.localNameSize += file.localLen[i] + 1;
  }
  // lld: with -r, a file with local symbols needs an STT_FILE symbol.
  if (ctx.arg.relocatable && file.numLocals && !file.hasFile && ctx.arg.discard != Config::DiscardAll) {
    file.fileSym = file.member.empty() ? file.path : file.member;
    file.fileSym.remove_prefix(file.fileSym.rfind('/') + 1);
    ++file.numLocals;
    file.localNameSize += file.fileSym.size() + 1;
  }
}

// Sets the element of symChunks to the sizes of the chunk. layoutSymtab() turns them into positions.
static void countChunk(Ctx &ctx, u32 chunkIndex, FoundSymbols &found) {
  SymChunk sizes{};
  const size_t begin = size_t(chunkIndex) * symChunkSize;
  const size_t end = std::min<size_t>(ctx.symVector.size, begin + symChunkSize);
  for (size_t i = begin; i < end; ++i) {
    const u32 id = ctx.symVector[i];
    const u16 flags = ctx.symFlags[id].load(relaxed);
    if (flags & NeedMask)
      found.needy[chunkIndex].push(id);
    const SymtabPart part = unfilteredPart(ctx, id);
    if (part == NotInSymtab)
      continue;
    if (ctx.hasDynsym && part == Global && (ctx.symState[id] & Exported || flags & Preempt)) {
      found.dynamic[chunkIndex].push(id);
      found.dynamicNames[chunkIndex] += symName(ctx, id).size() + 1;
      found.numHashed[chunkIndex] += isInGnuHash(ctx, id);
      if (isOfDso(ctx, id))
        found.shared[chunkIndex].push(id);
    }
    if (!isRetained(ctx, id))
      continue;
    ++(part == Global ? sizes.global : sizes.localized);
    sizes.name += sizeInStrtab(nameInSymtab(ctx, id));
  }
  ctx.symChunks[chunkIndex] = sizes;
}

static FoundSymbols countSymbols(Ctx &ctx) {
  const u32 numChunks = divCeil(ctx.symVector.size, symChunkSize);
  ctx.symChunks.reserve(numChunks);
  ctx.symChunks.size = numChunks;
  FoundSymbols found(numChunks);
  parallelFor(ctx, numChunks + ctx.liveObjs.size, [&](size_t i) {
    if (i < numChunks)
      countChunk(ctx, i, found);
    else
      countLocals(ctx, *ctx.liveObjs[i - numChunks]);
  });
  return found;
}

// GOT and PLT entries

LocalNeed *yauld::findLocalNeed(Ctx &ctx, LocalSym local) {
  auto it = std::lower_bound(ctx.localNeeds.begin(), ctx.localNeeds.end(), local,
                             [](const LocalNeed &need, LocalSym local) { return need.local < local; });
  return it != ctx.localNeeds.end() && it->local == local ? &*it : nullptr;
}

bool yauld::isCanonical(Ctx &ctx, const ObjFile &file, u32 symIndex) {
  if (file.syms[symIndex].type() != STT_GNU_IFUNC)
    return false;
  if (symIndex >= file.firstGlobal)
    return ctx.symFlags[file.symId[symIndex - file.firstGlobal]].load(relaxed) & NeedAddress;
  const LocalNeed *need = findLocalNeed(ctx, {file.pos, symIndex});
  return need && need->flags & NeedAddress;
}

u64 yauld::sizeOf(Ctx &ctx, const ObjFile &file, u32 symIndex) {
  if (symIndex < file.firstGlobal)
    return isCanonical(ctx, file, symIndex) ? 0 : file.syms[symIndex].size;
  const u32 id = file.symId[symIndex - file.firstGlobal];
  return ctx.symFlags[id].load(relaxed) & NeedAddress ? 0 : elfSym(ctx, id).size;
}

Slots &yauld::addSlots(Ctx &ctx, u32 id) {
  u32 &index = ctx.slotsOfSym[id];
  if (!index) {
    index = ctx.slots.size;
    ctx.slots.push({});
  }
  return ctx.slots[index];
}

u32 yauld::addGot(Ctx &ctx, u32 id, LocalSym local, GotUse use) {
  ctx.gotEntries.push({id, local, use, false});
  const u32 slot = ctx.gotEntries.size;
  if (use != GotAddress && use != GotTlsIe)
    ctx.gotEntries.push({id, local, use, true});
  return slot;
}

// flags: Need*
static void allocateSlots(Ctx &ctx, u32 id, LocalSym local, bool isIfunc, u16 flags, Slots &slots) {
  if (isIfunc) {
    // If the address of the ifunc is its PLT entry, the GOT entry is like that of a function. Otherwise its entry in
    // .got.plt serves both.
    const bool isCanonical = flags & NeedAddress;
    ctx.ifuncs.push({id, local, isCanonical, 0});
    flags = isCanonical ? flags & ~NeedPlt : 0;
  }
  for (GotUse use : {GotAddress, GotTlsDesc, GotTlsGd, GotTlsIe})
    if (flags & NeedGot << use)
      slots.got[use] = addGot(ctx, id, local, use);
  if (flags & NeedPlt) {
    ctx.pltSyms.push(id);
    slots.plt = ctx.pltSyms.size;
  }
}

// Gives the symbols that the scan has found entries in the GOT and the PLT.
static void allocateGotAndPlt(Ctx &ctx, const FoundSymbols &found) {
  // This has to be the first entry.
  if (ctx.needsTlsLd)
    addGot(ctx, 0, {}, GotTlsLd);
  ctx.slotsOfSym = allocBound<u32>(ctx.symBound);
  ctx.slots.push({});
  for (const Vec<u32> &ids : found.needy)
    for (u32 id : ids) {
      const u16 flags = ctx.symFlags[id].load(relaxed);
      // The first test spares a cache miss.
      const bool isIfunc = !(flags & Preempt) && targetOf(ctx, id).ifunc;
      allocateSlots(ctx, id, {}, isIfunc, flags, addSlots(ctx, id));
    }
  for (LocalNeed &need : ctx.localNeeds) {
    const ElfSym &sym = ctx.liveObjs[need.local.file]->syms[need.local.sym];
    allocateSlots(ctx, 0, need.local, sym.type() == STT_GNU_IFUNC, need.flags, need.slots);
  }

  // The PLT entries of ifuncs follow the others.
  for (u32 i = 0; i < ctx.ifuncs.size; ++i) {
    Ifunc &ifunc = ctx.ifuncs[i];
    ifunc.plt = ctx.pltSyms.size + i + 1;
    if (ifunc.isCanonical)
      ++ctx.numResolvers;
    Slots &slots = ifunc.id ? addSlots(ctx, ifunc.id) : findLocalNeed(ctx, ifunc.local)->slots;
    slots.plt = ifunc.plt;
    if (!ifunc.isCanonical)
      slots.got[GotAddress] = inGotPlt | ifunc.plt;
  }
}

// .symtab

// lld: addSectionSymbols. Returns the id of the file of the section symbol: that of the first section of the last
// description with one, or 0, the linker, for .interp and merged sections. An output section with other synthetic
// sections only has no symbol.
static std::optional<u32> fileOfSectionSym(Ctx &ctx, const OutSec &out) {
  std::optional<u32> result;
  forEachOf<InputDesc>(out.desc->commands, [&](InputDesc &in) {
    for (const RunRef &run : in.sections) {
      const ObjFile &file = *run.file;
      const Sec &sec = file.secs[run.first];
      const bool isMerged = sec.flags & SPieces;
      // .interp is not live yet, but it will be.
      const bool isInterp = &sec == &synSec(ctx, SynInterp);
      const bool isSynthetic = (!file.shdrs && !isMerged) || &sec == ctx.attributes;
      const bool counts = !sec.isRelocs() && hasPlace(ctx, file, run.first) && !isSynthetic;
      if (isInterp || counts) {
        result = isInterp || isMerged ? 0 : file.id;
        break;
      }
    }
  });
  return result;
}

static void addSectionSyms(Ctx &ctx) {
  if (!ctx.arg.copyRelocs)
    return;
  for (const OutSec &out : ctx.outs)
    if (const std::optional<u32> file = fileOfSectionSym(ctx, out)) {
      ctx.sectionSyms.push_back(out.cls);
      ctx.sectionSymFiles.push_back(*file);
    }
}

// Calls fn with the section, the offset and the name of each mapping symbol of the PLT.
static void forEachPltSymbol(Ctx &ctx, auto fn) {
  const Arch &arch = *ctx.arch;
  if (arch.pltEntrySymbols.empty())
    return;
  if (ctx.pltSyms.size)
    for (const Arch::MappingSymbol &sym : arch.pltHeaderSymbols)
      fn(SynPlt, sym.offset, sym.name);
  for (u32 i = 0; i < ctx.pltSyms.size; ++i)
    for (const Arch::MappingSymbol &sym : arch.pltEntrySymbols)
      fn(SynPlt, arch.pltHeaderSize + arch.pltEntrySize * u64(i) + sym.offset, sym.name);
  for (u32 i = 0; i < ctx.ifuncs.size; ++i)
    for (const Arch::MappingSymbol &sym : arch.pltEntrySymbols)
      fn(SynIplt, arch.pltEntrySize * u64(i) + sym.offset, sym.name);
}

// Gives all symbols indices in .symtab, and their names offsets in .strtab.
static void layoutSymtab(Ctx &ctx) {
  u32 index = 1;
  u64 namePos = 1;
  bool hasFile = false; // some STT_FILE symbol
  for (ObjFile *file : ctx.liveObjs) {
    file->localStart = index;
    if (namePos > UINT32_MAX)
      unsupported(ctx, "a string table of 4 GiB or more");
    file->localName = namePos;
    index += file->numLocals;
    namePos += file->localNameSize;
    hasFile |= file->hasFile;
  }
  addSectionSyms(ctx);
  index += ctx.sectionSyms.size();
  ctx.firstResolver = index;
  ctx.resolverNames = namePos;
  index += ctx.numResolvers;
  for (const Ifunc &ifunc : ctx.ifuncs)
    if (ifunc.isCanonical)
      namePos += nameOfIfunc(ctx, ifunc).size() + 1;
  forEachPltSymbol(ctx, [&](Synthetic, u64, string_view name) {
    ++ctx.numPltSymbols;
    namePos += name.size() + 1;
  });
  index += ctx.numPltSymbols;

  u32 numLocalized = 0;
  for (const SymChunk &chunk : ctx.symChunks)
    numLocalized += chunk.localized;
  // Localized symbols follow an STT_FILE symbol without a name, or they would seem to belong to the last file.
  ctx.hasFileSym = numLocalized && hasFile;
  if (ctx.hasFileSym)
    ++index;
  u32 globalIndex = index + numLocalized;
  ctx.numLocalSyms = globalIndex;
  for (SymChunk &chunk : ctx.symChunks) {
    const SymChunk sizes = chunk;
    chunk = {index, globalIndex, namePos};
    index += sizes.localized;
    globalIndex += sizes.global;
    namePos += sizes.name;
  }
  ctx.numSymtab = globalIndex;
  if (namePos > UINT32_MAX)
    unsupported(ctx, "a string table of 4 GiB or more");
  ctx.strtabSize = namePos;
}

// lld: sortSymTabSymbols. The symbols of sections and resolvers follow the other local symbols of their file, as do
// localized ones without an STT_FILE symbol.
static void orderLocals(Ctx &ctx) {
  std::vector<std::vector<u32>> groups; // old indices of the symbols of one file
  DenseMap<u32, u32> groupOf;           // by the id of the file
  u32 nextIndex = 1;
  auto add = [&](u32 file, u32 numSyms) {
    const auto [it, isNew] = groupOf.try_emplace(file, groups.size());
    if (isNew)
      groups.emplace_back();
    for (u32 i = 0; i < numSyms; ++i)
      groups[it->second].push_back(nextIndex++);
  };
  for (const ObjFile *file : ctx.liveObjs)
    if (file->numLocals && file != ctx.thunkFile)
      add(file->id, file->numLocals);
  if (nextIndex == ctx.numLocalSyms)
    return;
  for (u32 file : ctx.sectionSymFiles)
    add(file, 1);
  for (const Ifunc &ifunc : ctx.ifuncs)
    if (ifunc.isCanonical)
      add(fileOfIfunc(ctx, ifunc).id, 1);
  if (ctx.numPltSymbols)
    add(0, ctx.numPltSymbols);
  if (!ctx.hasFileSym)
    for (u32 id : ctx.symVector) {
      if (symtabPart(ctx, id) != Localized)
        continue;
      // In lld, each symbol that a script or --defsym assigns has a file of its own.
      const SymDef def = ctx.symDef[id];
      const bool isAssigned = !def.file && ctx.linkerSyms[def.sym].kind == LinkerSym::Assigned;
      add(isAssigned ? ~id : def.file, 1);
    }
  if (!ctx.hasFileSym)
    for (u32 file : ctx.thunkSymFiles)
      add(file, 1);

  ctx.localOrder.resize(ctx.numLocalSyms);
  std::iota(ctx.localOrder.begin(), ctx.localOrder.end(), 0);
  u32 newIndex = 1;
  for (const std::vector<u32> &group : groups)
    for (u32 oldIndex : group)
      ctx.localOrder[oldIndex] = newIndex++;
}

// Fills in symIndex and ObjFile::localIndex for relocations in the output.
static void indexSymbols(Ctx &ctx) {
  auto finalIndex = [&](u32 index) { return index < ctx.localOrder.size() ? ctx.localOrder[index] : index; };
  ctx.symIndex = allocBound<u32>(ctx.symBound);
  parallelFor(ctx, ctx.symChunks.size, [&](size_t chunkIndex) {
    SymChunk pos = ctx.symChunks[chunkIndex];
    const size_t begin = chunkIndex * symChunkSize;
    const size_t end = std::min<size_t>(ctx.symVector.size, begin + symChunkSize);
    for (size_t i = begin; i < end; ++i) {
      const u32 id = ctx.symVector[i];
      const SymtabPart part = symtabPart(ctx, id);
      if (part != NotInSymtab)
        ctx.symIndex[id] = finalIndex(part == Global ? pos.global++ : pos.localized++);
    }
  });

  std::vector<u32> sectionSymOf(numClasses(ctx)); // by class
  const u32 firstSectionSym = ctx.firstResolver - ctx.sectionSyms.size();
  for (u32 i = 0; i < ctx.sectionSyms.size(); ++i)
    sectionSymOf[ctx.sectionSyms[i]] = finalIndex(firstSectionSym + i);
  parallelFor(ctx, ctx.liveObjs.size, [&](size_t pos) {
    ObjFile &file = *ctx.liveObjs[pos];
    file.localIndex = alloc<u32>(file.firstGlobal);
    u32 index = file.localStart;
    if (!file.fileSym.empty())
      ++index;
    for (u32 i = 1; i < file.firstGlobal; ++i) {
      if (localInSymtab(file, i)) {
        file.localIndex[i] = finalIndex(index++);
        continue;
      }
      // The symbol of the output section stands for those of its input sections.
      const u32 secIndex = file.secOf(file.syms[i]);
      if (file.syms[i].type() == STT_SECTION && file.state[secIndex].load(relaxed) & Live)
        file.localIndex[i] = sectionSymOf[file.secs[secIndex].osec];
    }
  });
}

void yauld::finishLocalSymbols(Ctx &ctx) {
  if (!ctx.arg.stripAll && (!ctx.hasFileSym || ctx.numResolvers || ctx.numPltSymbols || ctx.arg.copyRelocs))
    orderLocals(ctx);
  if (ctx.arg.copyRelocs)
    indexSymbols(ctx);
}

void yauld::layoutSymbolTables(Ctx &ctx) {
  if (ctx.definesShared)
    defineSharedSymbols(ctx);
  const FoundSymbols found = countSymbols(ctx);
  allocateGotAndPlt(ctx, found);

  layoutSymtab(ctx);
  // There are no thunks, and the headers of section groups need the indices.
  if (ctx.arg.relocatable)
    finishLocalSymbols(ctx);

  layoutDynamicSymbols(ctx, found);
}

// Writing the entries

// Returns the address that the value of a TLS symbol is relative to.
static u64 tlsBaseFor(Ctx &ctx, const ObjFile &file) {
  if (!ctx.hasTlsSegment && !ctx.arg.relocatable)
    diag(ctx, {file.pos}, file.name() + " has an STT_TLS symbol but doesn't have a PT_TLS segment");
  return ctx.tlsBase;
}

// Sets st_shndx for a section index or reservedShndx(). Returns whether it can hold that.
template <class Entry> static inline bool setShndx(Entry &sym, u32 shndx) {
  sym.shndx = shndx;
  if (likely(shndx < SHN_LORESERVE || shndx >= reservedShndx(SHN_LORESERVE)))
    return true;
  sym.shndx = SHN_XINDEX;
  return false;
}

// Calls fn with a null pointer to the type of the entries of .symtab and .dynsym, so that loops are compiled for each.
static void withEntryType(Ctx &ctx, auto fn) {
  if (ctx.arch->elf.elfClass == ELFCLASS64)
    fn((ElfSym *)nullptr);
  else
    fn((ElfSym32 *)nullptr);
}

// Does the same as setShndx() for an entry of .symtab.
template <class Entry> static inline void setSymtabShndx(Ctx &ctx, Entry &sym, u32 shndx) {
  if (!setShndx(sym, shndx) && !ctx.symtabShndx.empty())
    ctx.symtabShndx[&sym - (Entry *)synAt(ctx, SynSymtab)] = shndx;
}

// The address of the ifunc is its PLT entry. The dynamic linker must not call that as a resolver.
// Returns the section index.
template <class Entry> static u32 setCanonical(Ctx &ctx, Entry &sym) {
  sym.info = (sym.info & 0xf0) | STT_FUNC;
  sym.size = 0;
  return ctx.syn[SynIplt].out + 1;
}

// Appends a name to .strtab at `pos` and returns its offset, 0 for an empty one.
static u32 addName(char *strtab, auto &pos, string_view name) {
  if (name.empty())
    return 0;
  const u32 off = pos;
  memcpy(strtab + off, name.data(), name.size());
  strtab[off + name.size()] = 0;
  pos += name.size() + 1;
  return off;
}

template <class Entry> static void writeLocals(Ctx &ctx, const ObjFile &file) {
  Entry *at = (Entry *)synAt(ctx, SynSymtab) + file.localStart;
  char *strtab = (char *)synAt(ctx, SynStrtab);
  u32 namePos = file.localName;
  ctx.out.prepare((u8 *)at - ctx.out.buf, file.numLocals * sizeof(Entry));
  ctx.out.prepare((u8 *)strtab + namePos - ctx.out.buf, file.localNameSize);
  if (!file.fileSym.empty())
    *at++ = ElfSym{addName(strtab, namePos, file.fileSym), STT_FILE, 0, SHN_ABS, 0, 0};

  for (u32 i = 1; i < file.firstGlobal; ++i) {
    if (!localInSymtab(file, i))
      continue;
    ElfSym sym = file.syms[i];
    u32 shndx = reservedShndx(SHN_ABS);
    sym.name = addName(strtab, namePos, {file.strtab + sym.name, file.localLen[i]});
    const u32 secIndex = file.secOf(file.syms[i]);
    if (secIndex != noSec) {
      if (secIndex >= firstSec)
        shndx = ctx.shndxOfClass[file.secs[secIndex].osec];
      sym.value = addressOf(file.localVA[i]);
      if (sym.type() == STT_TLS)
        sym.value -= tlsBaseFor(ctx, file);
      if (isCanonical(ctx, file, i))
        shndx = setCanonical(ctx, sym);
    }
    *at = sym;
    setSymtabShndx(ctx, *at++, shndx);
  }
}

// Writes the local symbols of a file to .symtab and their names to .strtab.
void yauld::writeLocals(Ctx &ctx, const ObjFile &file) {
  withEntryType(ctx, [&]<class Entry>(Entry *) { ::writeLocals<Entry>(ctx, file); });
}

static u32 bindingOf(Ctx &ctx, u32 id, bool isLocal) {
  const u32 state = ctx.symState[id];
  if (isLocal)
    return STB_LOCAL;
  if (state & Weak)
    return STB_WEAK;
  return state & Unique && ctx.arg.gnuUnique ? STB_GNU_UNIQUE : STB_GLOBAL;
}

// The next two functions fill all of an entry but st_shndx, and return the section index or reservedShndx().

// The symbol is one that the linker defines or that only options and scripts refer to.
template <class Entry> static u32 fillLinkerSymbol(Ctx &ctx, u32 id, Entry &entry) {
  const u32 type = typeOf(ctx, id);
  entry.info |= type;
  if (kindOf(ctx, id) != KDefined)
    return SHN_UNDEF;
  const LinkerSym &sym = ctx.linkerSyms[ctx.symDef[id].sym];
  if (sym.kind != LinkerSym::TlsBase) {
    entry.value = addressOf(ctx.symVA[id]);
    if (type == STT_TLS)
      entry.value -= ctx.tlsBase;
  }
  return shndxOfBase(ctx, sym.cls);
}

// The symbol is a global one in .symtab or .dynsym.
template <class Entry> static u32 fillSymbol(Ctx &ctx, u32 id, u32 name, bool isLocal, Entry &entry) {
  entry = ElfSym{name, u8(bindingOf(ctx, id, isLocal) << 4), u8(visOf(ctx, id)), 0, 0, 0};
  const u32 defFile = ctx.symDef[id].file;
  if (!defFile)
    return fillLinkerSymbol(ctx, id, entry);

  const ElfSym &def = elfSym(ctx, id);
  const bool isInDso = defFile & dsoBit;
  // The dynamic linker resolves an ifunc of a shared library; here it is a function.
  entry.info |= isInDso && def.type() == STT_GNU_IFUNC ? STT_FUNC : def.type();
  entry.other |= otherBits(ctx, id);
  if (kindOf(ctx, id) != KDefined)
    return SHN_UNDEF;

  const Sec *sec = ctx.symSec[id];
  if (isOfDso(ctx, id)) {
    // The dynamic linker takes an undefined function with a value for the address of the function.
    entry.value = addressOf(ctx.symVA[id]);
    const bool isCopied = !slotsOf(ctx, id).plt;
    if (!isCopied)
      return SHN_UNDEF;
    entry.size = def.size;
    return ctx.shndxOfClass[sec->osec];
  }

  entry.size = def.size;
  if (ctx.arg.relocatable && sec && ctx.objs[sec->file] == ctx.commonFile) {
    entry.value = 1ull << sec->p2align;
    return reservedShndx(SHN_COMMON);
  }
  entry.value = addressOf(ctx.symVA[id]);
  if (def.type() == STT_TLS && sec)
    entry.value -= tlsBaseFor(ctx, *ctx.objs[sec->file]);
  if (def.type() == STT_GNU_IFUNC && ctx.symFlags[id].load(relaxed) & NeedAddress)
    return setCanonical(ctx, entry);
  return sec ? ctx.shndxOfClass[sec->osec] : reservedShndx(SHN_ABS);
}

template <class Entry> static void writeGlobals(Ctx &ctx, u32 chunkIndex) {
  Entry *symtab = (Entry *)synAt(ctx, SynSymtab);
  char *strtab = (char *)synAt(ctx, SynStrtab);
  SymChunk pos = ctx.symChunks[chunkIndex];
  SymChunk end{ctx.numLocalSyms, ctx.numSymtab, synSec(ctx, SynStrtab).size};
  // The symbols of thunks come last among the local ones, and their names after all others.
  if (ctx.thunkFile) {
    end.localized = ctx.thunkFile->localStart;
    end.name = ctx.thunkFile->localName;
  }
  if (chunkIndex + 1 < ctx.symChunks.size)
    end = ctx.symChunks[chunkIndex + 1];
  ctx.out.prepare((u8 *)(symtab + pos.localized) - ctx.out.buf, (end.localized - pos.localized) * sizeof(Entry));
  ctx.out.prepare((u8 *)(symtab + pos.global) - ctx.out.buf, (end.global - pos.global) * sizeof(Entry));
  ctx.out.prepare((u8 *)strtab + pos.name - ctx.out.buf, end.name - pos.name);

  const size_t first = size_t(chunkIndex) * symChunkSize;
  const size_t last = std::min<size_t>(ctx.symVector.size, first + symChunkSize);
  for (size_t i = first; i < last; ++i) {
    const u32 id = ctx.symVector[i];
    const SymtabPart part = symtabPart(ctx, id);
    if (part == NotInSymtab)
      continue;
    const u32 name = addName(strtab, pos.name, nameInSymtab(ctx, id));
    auto &index = part == Global ? pos.global : pos.localized;
    Entry &entry = symtab[index++];
    setSymtabShndx(ctx, entry, fillSymbol(ctx, id, name, /*isLocal=*/part == Localized, entry));
  }
}

// Writes the global symbols of a chunk to .symtab and their names to .strtab. Those that a version script or their
// visibility makes local are among the local ones.
void yauld::writeGlobals(Ctx &ctx, u32 chunkIndex) {
  withEntryType(ctx, [&]<class Entry>(Entry *) { ::writeGlobals<Entry>(ctx, chunkIndex); });
}

template <class Entry> static void writePltSymbols(Ctx &ctx) {
  Entry *entry = (Entry *)synAt(ctx, SynSymtab) + ctx.firstResolver;
  char *strtab = (char *)synAt(ctx, SynStrtab);
  u32 namePos = ctx.resolverNames;
  for (const Ifunc &ifunc : ctx.ifuncs) {
    if (!ifunc.isCanonical)
      continue;
    const ObjFile &file = fileOfIfunc(ctx, ifunc);
    const ElfSym &def = ifunc.id ? elfSym(ctx, ifunc.id) : file.syms[ifunc.local.sym];
    const u32 shndx = ctx.shndxOfClass[file.secs[file.secOf(def)].osec];
    const string_view name = nameOfIfunc(ctx, ifunc);
    ctx.out.prepare((u8 *)entry - ctx.out.buf, sizeof(Entry));
    ctx.out.prepare((u8 *)strtab + namePos - ctx.out.buf, name.size() + 1);
    *entry = ElfSym{namePos, STT_GNU_IFUNC, 0, 0, ifunc.resolver, def.size};
    setSymtabShndx(ctx, *entry++, shndx);
    memcpy(strtab + namePos, name.data(), name.size());
    strtab[namePos + name.size()] = 0;
    namePos += name.size() + 1;
  }
  forEachPltSymbol(ctx, [&](Synthetic syn, u64 offset, string_view name) {
    ctx.out.prepare((u8 *)entry - ctx.out.buf, sizeof(Entry));
    ctx.out.prepare((u8 *)strtab + namePos - ctx.out.buf, name.size() + 1);
    const u32 nameOff = addName(strtab, namePos, name);
    *entry = ElfSym{nameOff, STT_NOTYPE, 0, 0, synAddr(ctx, syn) + offset, 0};
    setSymtabShndx(ctx, *entry++, ctx.syn[syn].out + 1);
  });
}

// Writes the second symbols of ifuncs whose symbols have the addresses of PLT entries, those of the resolvers, and the
// mapping symbols of the PLT.
void yauld::writePltSymbols(Ctx &ctx) {
  if (synOut(ctx, SynSymtab))
    withEntryType(ctx, [&]<class Entry>(Entry *) { ::writePltSymbols<Entry>(ctx); });
}

template <class Entry> static void writeSpecialSymbols(Ctx &ctx) {
  const u64 symtabOff = ctx.syn[SynSymtab].off;
  Entry *symtab = (Entry *)synAt(ctx, SynSymtab);
  u32 index = ctx.firstResolver - ctx.sectionSyms.size();
  ctx.out.prepare(symtabOff + index * sizeof(Entry), ctx.sectionSyms.size() * sizeof(Entry));
  for (u32 cls : ctx.sectionSyms) {
    symtab[index] = ElfSym{0, STT_SECTION, 0, 0, ctx.outs[ctx.outOfClass[cls]].addr, 0};
    setSymtabShndx(ctx, symtab[index++], ctx.shndxOfClass[cls]);
  }

  if (ctx.hasFileSym) {
    const u32 fileIndex = ctx.symChunks[0].localized - 1;
    ctx.out.prepare(symtabOff + fileIndex * sizeof(Entry), sizeof(Entry));
    symtab[fileIndex] = ElfSym{0, STT_FILE, 0, SHN_ABS, 0, 0};
  }
}

// Writes the section symbols for --emit-relocs and -r, and the STT_FILE symbol before localized symbols.
void yauld::writeSpecialSymbols(Ctx &ctx) {
  if (synOut(ctx, SynSymtab))
    withEntryType(ctx, [&]<class Entry>(Entry *) { ::writeSpecialSymbols<Entry>(ctx); });
}

// Writes the names of dynNames[index] to .dynstr.
void yauld::writeDynamicNames(Ctx &ctx, u32 index) {
  char *dynstr = (char *)synAt(ctx, SynDynstr);
  const DynNames &names = ctx.dynNames[index];
  ctx.out.prepare(ctx.syn[SynDynstr].off + names.off, names.size);
  u32 pos = names.off;
  for (u32 id : names.ids)
    addName(dynstr, pos, symName(ctx, id));
}

template <class Entry> static void writeDynamicSymbols(Ctx &ctx, u32 begin, u32 end) {
  Entry *dynsym = (Entry *)synAt(ctx, SynDynsym);
  u8 *versym = synAt(ctx, SynVersym);
  ctx.out.prepare(ctx.syn[SynDynsym].off + (begin + 1) * sizeof(Entry), (end - begin) * sizeof(Entry));
  if (versym)
    ctx.out.prepare(ctx.syn[SynVersym].off + (begin + 1) * sizeof(u16), (end - begin) * sizeof(u16));
  for (u32 i = begin; i < end; ++i) {
    const u32 id = ctx.dynSyms[i].id;
    setShndx(dynsym[i + 1], fillSymbol(ctx, id, ctx.dynSyms[i].name, /*isLocal=*/false, dynsym[i + 1]));
    if (!versym)
      continue;

    u32 version = std::max<u32>(ctx.symVersion[id], VER_NDX_GLOBAL);
    if (isOfDso(ctx, id)) {
      constexpr u32 hiddenBit = 0x8000;
      const DsoFile &dso = dsoOf(ctx, id);
      const u32 dsoVersion = dso.versionOf(ctx.symDef[id].sym) & ~hiddenBit;
      version = dsoVersion == VER_NDX_GLOBAL ? dsoVersion : dso.vernaux[dsoVersion];
    } else if (kindOf(ctx, id) != KDefined) {
      version = VER_NDX_LOCAL;
    }
    write<u16>(ctx, versym + 2 * (i + 1), version);
  }
}

// Writes the entries of dynSyms[begin, end) to .dynsym and .gnu.version.
void yauld::writeDynamicSymbols(Ctx &ctx, u32 begin, u32 end) {
  withEntryType(ctx, [&]<class Entry>(Entry *) { ::writeDynamicSymbols<Entry>(ctx, begin, end); });
}

// Gives .symtab or .dynsym the byte order of the target, at the end because some fields are set in several steps.
void yauld::swapSymbols(Ctx &ctx, Synthetic synthetic) {
  if (likely(!ctx.arch->elf.isBigEndian) || !synOut(ctx, synthetic))
    return;
  withEntryType(ctx, [&]<class Entry>(Entry *) {
    const std::span entries((Entry *)synAt(ctx, synthetic), synSec(ctx, synthetic).size / sizeof(Entry));
    parallelFor(ctx, entries.size(), [&](size_t i) { swapBytes(entries[i]); }, symChunkSize);
  });
}

// Moves local symbols to where the order of lld has them.
void yauld::reorderLocals(Ctx &ctx) {
  if (ctx.localOrder.empty() || !synOut(ctx, SynSymtab))
    return;
  auto reorder = [&](auto *entries) {
    const std::vector old(entries, entries + ctx.localOrder.size());
    for (u32 i = 0; i < old.size(); ++i)
      entries[ctx.localOrder[i]] = old[i];
  };
  withEntryType(ctx, [&]<class Entry>(Entry *) { reorder((Entry *)synAt(ctx, SynSymtab)); });
  if (!ctx.symtabShndx.empty())
    reorder(ctx.symtabShndx.data());
}
