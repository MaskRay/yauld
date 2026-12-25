//===- SymbolTables.cpp - Symbol tables and what symbols need -------------===//

// Decides which symbols .symtab and .dynsym have, and gives symbols GOT and PLT entries and copy relocations. .symtab
// has the local symbols of the files, those of output sections and resolvers, localized symbols, and global symbols.

#include "InputFiles.h"
#include "Layout.h"
#include "LinkerScript.h"
#include <algorithm>
#include <numeric>
#include <span>
#include <unordered_map>

using namespace yauld;

void yauld::readRetainedSymbols(Ctx &ctx) {
  if (ctx.arg.retainSymbolsFile.empty())
    return;
  const std::vector<string_view> names = readLines(ctx, ctx.arg.retainSymbolsFile);
  ctx.retainedSymbols.emplace(names.begin(), names.end());
}

bool yauld::isListedOrUsed(Ctx &ctx, u32 id) {
  // lld forgets the use of a symbol of a shared library when it defines the symbol for a copy relocation.
  const bool isReplaced = isOfDso(ctx, id) && kindOf(ctx, id) == KDefined;
  const bool isUsed = ctx.arg.copyRelocs && ctx.symFlags[id].load(relaxed) & Marked && !isReplaced;
  return isUsed || ctx.retainedSymbols->contains(nameInSymtab(ctx, id));
}

// lld: demoteSymbolsAndComputeIsPreemptible. Symbols in dropped sections, unused definitions of archives and symbols of
// shared libraries that are not needed become undefined.
static void demoteSymbol(Ctx &ctx, u32 id) {
  u32 state = ctx.symState[id];
  const u32 oldKind = state & KindMask;
  if (oldKind == KDefined) {
    const Sec *sec = ctx.symSec[id];
    if (sec && !(ctx.objs[sec->file]->stateOf(sec) & Live)) {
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
    // The dynamic linker resolves an ifunc of a shared library; here it is a function.
    u32 type = typeOf(ctx, id);
    if (type == STT_GNU_IFUNC)
      type = STT_FUNC;
    state = withType((state & ~(KindMask | BindingMask)) | KUndef | Weak, type);
    ctx.symDef[id] = {};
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

bool yauld::localInSymtab(const ObjFile &file, u32 symIndex) {
  if (file.localLen[symIndex] == noName)
    return false;
  const ElfSym &sym = file.syms[symIndex];
  const u32 secIndex = file.secOf(sym);
  if (secIndex < firstSec)
    return secIndex == noSec;
  if (!(file.state[secIndex].load(relaxed) & Live))
    return false;
  const Sec &sec = file.secs[secIndex];
  if (!(sec.flags & SPieces))
    return true;
  const Merge &merge = file.merges[sec.relOff];
  return merge.hash[pieceAt(merge, sym.value)].load(relaxed) & 1;
}

// Copy relocations and canonical PLT entries

// lld: SharedFile::isReadOnly. Whether the address in the shared library is read-only at run time
static bool isReadOnly(const DsoFile &dso, u64 va) {
  const Ehdr &header = *(const Ehdr *)dso.data;
  for (const Phdr &phdr : std::span((const Phdr *)(dso.data + header.phoff), header.phnum)) {
    const bool isMapped = phdr.type == PT_LOAD || phdr.type == PT_GNU_RELRO;
    if (isMapped && !(phdr.flags & PF_W) && va - phdr.vaddr < phdr.memsz)
      return true;
  }
  return false;
}

// lld: SharedSymbol::getAlignment. The alignment is not known, but the value and the section limit it.
static u64 alignmentOf(const DsoFile &dso, const ElfSym &sym) {
  u64 align = sym.value ? sym.value & -sym.value : 1ull << 63;
  const Ehdr &header = *(const Ehdr *)dso.data;
  if (sym.shndx && sym.shndx < header.shnum) {
    const Shdr *shdrs = (const Shdr *)(dso.data + header.shoff);
    align = std::min<u64>(align, shdrs[sym.shndx].addralign);
  }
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

namespace {
// What a pass over symVector finds. Each has one element for each chunk of symVector.
struct FoundSymbols {
  explicit FoundSymbols(u32 numChunks)
      : dynamic(numChunks), dynamicNames(numChunks), shared(numChunks), needy(numChunks) {}

  std::vector<Vec<u32>> dynamic; // ids of the symbols for .dynsym
  std::vector<u64> dynamicNames; // the size of their names in .dynstr
  std::vector<Vec<u32>> shared;  // ids of those that a shared library defines
  std::vector<Vec<u32>> needy;   // ids of the symbols with one of the flags Need*
};
} // namespace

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

  // lld has a .got.plt for them that is not merged with the other one, nor RELRO with -z now.
  if (ctx.arg.unique && ctx.ifuncs.size && (ctx.pltSyms.size || ctx.arg.zNow))
    unsupported(ctx, "--unique with ifuncs and other symbols in .got.plt, or -z now");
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
  std::unordered_map<u32, u32> groupOf; // by the id of the file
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

// .dynsym and versions

namespace {
// A version that the output needs of a shared library
struct NeededVersion {
  u32 id = 0;         // in the output, or 0: it does not
  bool isWeak = true; // all references are
};
// By DsoFile::id and version index
using NeededVersions = std::vector<std::vector<NeededVersion>>;

// An entry of .gnu.version_r
struct Vernaux {
  u32 hash;
  u16 flags;
  u16 id;
  u32 name;
};
struct Verneed {
  u32 file; // offset in .dynstr
  std::vector<Vernaux> versions;
};
} // namespace

static u32 hashSysV(string_view s) {
  u32 hash = 0;
  for (char c : s) {
    hash = (hash << 4) + u8(c);
    hash ^= hash >> 24 & 0xf0;
  }
  return hash & 0x0fffffff;
}

// Fills dynSyms, and adds the names to .dynstr in the same order.
static void addDynamicSymbols(Ctx &ctx, const FoundSymbols &found) {
  const u32 numChunks = found.dynamic.size();
  std::vector<std::pair<u32, u64>> starts(numChunks); // in dynSyms and in .dynstr
  u32 numSyms = 0;
  u64 nameEnd = ctx.dynstr.data.size();
  for (u32 i = 0; i < numChunks; ++i) {
    starts[i] = {numSyms, nameEnd};
    numSyms += found.dynamic[i].size;
    nameEnd += found.dynamicNames[i];
  }
  ctx.dynSyms.reserve(numSyms);
  ctx.dynSyms.size = numSyms;
  ctx.dynstr.data.resize(nameEnd);
  parallelFor(ctx, numChunks, [&](size_t i) {
    auto [symIndex, nameOff] = starts[i];
    for (u32 id : found.dynamic[i]) {
      const string_view name = symName(ctx, id);
      ctx.dynSyms[symIndex++] = {id, u32(nameOff)};
      memcpy(ctx.dynstr.data.data() + nameOff, name.data(), name.size());
      nameOff += name.size() + 1;
    }
  });
}

// Finds the versions of the symbols of shared libraries. lastVersion: the last identifier of a version so far
static NeededVersions findNeededVersions(Ctx &ctx, const FoundSymbols &found, u32 &lastVersion) {
  NeededVersions needed(ctx.dsos.size());
  for (const Vec<u32> &ids : found.shared)
    for (u32 id : ids) {
      const DsoFile &dso = dsoOf(ctx, id);
      const u32 versionIndex = dso.versionOf(ctx.symDef[id].sym) & versionMask;
      if (versionIndex == VER_NDX_GLOBAL)
        continue;
      needed[dso.id].resize(dso.verdefs.size);
      NeededVersion &version = needed[dso.id][versionIndex];
      if (!version.id)
        version.id = ++lastVersion;
      if (!(ctx.symState[id] & Weak))
        version.isWeak = false;
    }
  return needed;
}

// .gnu.version_d has the output itself and the versions with a name. (lld: VersionDefinitionSection)
static void createVerdef(Ctx &ctx) {
  const u32 numVersions = ctx.arg.versions.size() - 1;
  if (numVersions < 2 || !ctx.hasDynsym)
    return;
  ctx.verdef.reserve(verdefSize * numVersions);
  ctx.verdef.size = verdefSize * numVersions;
  for (u32 id = 1; id <= numVersions; ++id) {
    const bool isOutput = id == 1;
    string_view name = ctx.arg.versions[id].name;
    if (isOutput)
      name = ctx.arg.soname.empty() ? ctx.arg.output : ctx.arg.soname;
    Elf64_Verdef verdef{};
    verdef.vd_version = VER_DEF_CURRENT;
    verdef.vd_flags = isOutput ? VER_FLG_BASE : 0;
    verdef.vd_ndx = id;
    verdef.vd_cnt = 1;
    verdef.vd_hash = hashSysV(name);
    verdef.vd_aux = sizeof(Elf64_Verdef);
    verdef.vd_next = id < numVersions ? verdefSize : 0;
    u8 *entry = ctx.verdef.data + verdefSize * (id - 1);
    write<Elf64_Verdef>(entry, verdef);
    write<Elf64_Verdaux>(entry + sizeof(Elf64_Verdef), {ctx.dynstr.add(str(name)), 0});
  }
}

// Collects the versions of each shared library, and adds their names to .dynstr.
static std::vector<Verneed> collectVerneeds(Ctx &ctx, const NeededVersions &needed, u32 &lastVersion) {
  constexpr const char *relrVersion = "GLIBC_ABI_DT_RELR";
  std::vector<Verneed> verneeds;
  for (DsoFile *dso : ctx.liveDsos) {
    const std::vector<NeededVersion> &versions = needed[dso->id];
    if (versions.empty())
      continue;
    Verneed &verneed = verneeds.emplace_back();
    verneed.file = ctx.dynstr.add(str(dso->soname));
    const bool isLibc = dso->soname.starts_with("libc.so.");
    bool isGlibc2 = false;
    dso->vernaux = alloc<u32>(versions.size());
    for (u32 i = 0; i < versions.size(); ++i) {
      const auto [id, isWeak] = versions[i];
      if (!id)
        continue;
      const string_view name = dso->verdefs[i];
      dso->vernaux[i] = id;
      isGlibc2 |= isLibc && name.starts_with("GLIBC_2.");
      verneed.versions.push_back({hashSysV(name), u16(isWeak ? VER_FLG_WEAK : 0), u16(id), ctx.dynstr.add(name)});
    }
    // An older glibc, which does not know DT_RELR, is to reject the output.
    if (isGlibc2 && ctx.arg.relrGlibc) {
      const u16 id = ++lastVersion;
      verneed.versions.push_back({hashSysV(relrVersion), 0, id, ctx.dynstr.add(relrVersion)});
    }
  }
  return verneeds;
}

// .gnu.version_r has an Elf64_Verneed for each shared library, and then an Elf64_Vernaux for each version.
static void createVerneed(Ctx &ctx, const NeededVersions &needed, u32 &lastVersion) {
  const std::vector<Verneed> verneeds = collectVerneeds(ctx, needed, lastVersion);
  u32 size = 0;
  for (const Verneed &verneed : verneeds)
    size += sizeof(Elf64_Verneed) + sizeof(Elf64_Vernaux) * verneed.versions.size();
  ctx.verneed.reserve(size);
  ctx.verneed.size = size;
  ctx.numVerneed = verneeds.size();

  u8 *entry = ctx.verneed.data;
  u8 *auxEntry = entry + sizeof(Elf64_Verneed) * verneeds.size();
  for (const Verneed &verneed : verneeds) {
    Elf64_Verneed header{};
    header.vn_version = VER_NEED_CURRENT;
    header.vn_cnt = verneed.versions.size();
    header.vn_file = verneed.file;
    header.vn_aux = auxEntry - entry;
    header.vn_next = &verneed == &verneeds.back() ? 0 : sizeof(Elf64_Verneed);
    write<Elf64_Verneed>(entry, header);
    entry += sizeof(Elf64_Verneed);
    for (const Vernaux &version : verneed.versions) {
      const u32 next = &version == &verneed.versions.back() ? 0 : sizeof(Elf64_Vernaux);
      write<Elf64_Vernaux>(auxEntry, {version.hash, version.flags, version.id, version.name, next});
      auxEntry += sizeof(Elf64_Vernaux);
    }
  }
}

// Hash tables

// Whether a linker script discards .dynsym. The other dynamic sections stay.
static bool hasNoDynsym(Ctx &ctx) { return ctx.synFile->stateOf(&synSec(ctx, SynDynsym)) & Discarded; }

// lld: GnuHashTableSection. Symbols that are defined are sorted by bucket and follow the others in .dynsym. The table
// has a header, a Bloom filter, the index of the first symbol of each bucket, and the hashes, where the lowest bit
// marks the last one of a bucket.
static void buildGnuHash(Ctx &ctx) {
  constexpr u32 headerWords = 4;
  constexpr u32 bloomShift = 26;
  DynSym *hashed = std::stable_partition(ctx.dynSyms.begin(), ctx.dynSyms.end(),
                                         [&](const DynSym &sym) { return kindOf(ctx, sym.id) != KDefined; });
  // As in lld, the table is empty if a script discards .dynsym.
  const bool isDiscarded = hasNoDynsym(ctx);
  const u32 numHashed = isDiscarded ? 0 : ctx.dynSyms.end() - hashed;
  const u32 numBuckets = isDiscarded ? 0 : std::max(numHashed / 4, 1u);
  const std::vector<DynSym> unsorted(hashed, hashed + numHashed);
  std::vector<u32> symHashes(numHashed);
  parallelFor(
      ctx, numHashed,
      [&](size_t i) {
        u32 hash = 5381;
        for (char c : symName(ctx, unsorted[i].id))
          hash = hash * 33 + u8(c);
        symHashes[i] = hash;
      },
      symChunkSize);

  // The size of the filter, in words of 64 bits, is the next power of 2 from which each symbol has 12 bits.
  const u32 bloomSize = std::bit_ceil(numHashed * 12 / 64 + 1);
  const u32 firstHashed = ctx.dynSyms.size + 1 - numHashed;
  const u32 numWords = headerWords + 2 * bloomSize + numBuckets + numHashed;
  ctx.gnuHash.reserve(numWords);
  ctx.gnuHash.size = numWords;
  u32 *header = ctx.gnuHash.data;
  u8 *bloom = (u8 *)(header + headerWords);
  u32 *buckets = header + headerWords + 2 * bloomSize;
  u32 *hashes = buckets + numBuckets;
  header[0] = numBuckets;
  header[1] = firstHashed;
  header[2] = bloomSize;
  header[3] = bloomShift;

  // Sort by bucket. Within one, the symbols stay in their order.
  std::vector<u32> bucketEnds(numBuckets);
  for (u32 hash : symHashes)
    ++bucketEnds[hash % numBuckets];
  u32 end = 0;
  for (u32 bucket = 0; bucket < numBuckets; ++bucket) {
    const u32 numInBucket = bucketEnds[bucket];
    buckets[bucket] = numInBucket ? firstHashed + end : 0;
    bucketEnds[bucket] = end;
    end += numInBucket;
  }
  for (u32 i = 0; i < numHashed; ++i) {
    const u32 hash = symHashes[i];
    const u32 pos = bucketEnds[hash % numBuckets]++;
    hashed[pos] = unsorted[i];
    hashes[pos] = hash & ~1u;
    u8 *word = bloom + 8 * (hash / 64 & (bloomSize - 1));
    write<u64>(word, read<u64>(word) | 1ull << hash % 64 | 1ull << (hash >> bloomShift) % 64);
  }
  for (u32 bucket = 0; bucket < numBuckets; ++bucket)
    if (buckets[bucket])
      hashes[bucketEnds[bucket] - 1] |= 1;
}

// .hash has the numbers of buckets and symbols, the first symbol of each bucket, and the next one for each symbol.
static void buildSysvHash(Ctx &ctx) {
  const u32 numSyms = ctx.dynSyms.size + 1;
  ctx.sysvHash.reserve(2 + 2 * numSyms);
  ctx.sysvHash.size = 2 + 2 * numSyms;
  ctx.sysvHash[0] = numSyms;
  ctx.sysvHash[1] = numSyms;
  u32 *buckets = ctx.sysvHash.data + 2;
  u32 *chains = buckets + numSyms;
  if (hasNoDynsym(ctx))
    return;
  for (u32 i = 1; i < numSyms; ++i) {
    u32 &bucket = buckets[hashSysV(symName(ctx, ctx.dynSyms[i - 1].id)) % numSyms];
    chains[i] = bucket;
    bucket = i;
  }
}

void yauld::finishLocalSymbols(Ctx &ctx) {
  if (!ctx.arg.stripAll && (!ctx.hasFileSym || ctx.numResolvers || ctx.arg.copyRelocs))
    orderLocals(ctx);
  if (ctx.arg.copyRelocs)
    indexSymbols(ctx);
}

// Sets Slots::dynsym. The order of dynSyms is final now.
static void indexDynamicSymbols(Ctx &ctx) {
  // Without .dynsym, relocations have no symbols.
  if (hasNoDynsym(ctx))
    return;
  const u32 numSyms = ctx.dynSyms.size;
  const u32 firstNew = ctx.slots.size;
  ctx.slots.reserve(firstNew + numSyms);
  ctx.slots.size = firstNew + numSyms;
  parallelFor(
      ctx, numSyms,
      [&](size_t i) {
        u32 &index = ctx.slotsOfSym[ctx.dynSyms[i].id];
        ctx.slots[firstNew + i] = {};
        if (!index)
          index = firstNew + i;
        ctx.slots[index].dynsym = i + 1;
      },
      symChunkSize);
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

  u32 lastVersion = ctx.arg.versions.size() - 1;
  addDynamicSymbols(ctx, found);
  const NeededVersions needed = findNeededVersions(ctx, found, lastVersion);
  createVerdef(ctx);
  createVerneed(ctx, needed, lastVersion);
  if (ctx.hasDynsym && ctx.arg.gnuHash)
    buildGnuHash(ctx);
  if (ctx.hasDynsym && ctx.arg.sysvHash)
    buildSysvHash(ctx);
  indexDynamicSymbols(ctx);
}
