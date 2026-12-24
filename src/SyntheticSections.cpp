//===- SyntheticSections.cpp - Sections of the linker ---------------------===//

// Creates the sections that have no input, gives them sizes and places in the output, and computes .dynamic.

#include "Layout.h"
#include "LinkerScript.h"
#include <algorithm>
#include <tuple>

using namespace yauld;

constexpr u32 symSize = sizeof(ElfSym);
constexpr u32 dynamicEntrySize = 16;

// As in lld, these depend on the options only. That a section is not needed turns out later.
void yauld::createSyntheticSections(Ctx &ctx) {
  ctx.synFile = addInternalObj(ctx, numSynthetics);
  ObjFile &file = *ctx.synFile;
  auto create = [&](bool condition, Synthetic syn, string_view name, u32 type, u16 flags, u8 p2align, u8 entsize) {
    Sec &sec = synSec(ctx, syn);
    file.names[firstSec + syn] = name;
    sec.osec = internClass(ctx, name);
    sec.file = file.id;
    sec.type = condition ? u8(type) : 0;
    sec.flags = flags;
    sec.p2align = p2align;
    sec.entsizeCode = entsize;
  };
  constexpr u16 A = SAlloc;
  constexpr u16 AW = SAlloc | SWrite;
  // The code of the linker has no data.
  const u16 AX = SAlloc | SExec | (ctx.arch->machineFlagIsCommon ? SMachine : 0);
  const Config &config = ctx.arg;
  const LinkerScript &script = *ctx.script;
  const bool isDynamic = ctx.hasDynsym;
  const bool phdrsHaveInterp = std::any_of(script.phdrs.begin(), script.phdrs.end(),
                                           [](const PhdrDesc &phdr) { return phdr.type == PT_INTERP; });
  const bool needsInterp = !config.shared && !config.interp.empty() && (script.phdrs.empty() || phdrsHaveInterp);
  const bool isDefaultLayout = !script.hasSections && script.phdrs.empty();
  const bool needsPadding = config.zRelro && (isDefaultLayout || script.seenRelroEnd);

  create(needsInterp, SynInterp, ".interp", SHT_PROGBITS, A, 0, 0);
  create(true, SynBss, ".bss", SHT_NOBITS, AW, 0, 0);
  create(true, SynBssRelRo, ".bss.rel.ro", SHT_NOBITS, AW, 0, 0);
  create(config.buildId.has_value(), SynBuildId, ".note.gnu.build-id", SHT_NOTE, A, 2, 0);
  create(hasMemtag(ctx) && config.androidMemtagNote && !config.relocatable, SynMemtagNote, ".note.android.memtag",
         SHT_NOTE, A, 2, 0);
  create(hasMemtag(ctx), SynMemtagGlobals, ".memtag.globals.dynamic", secTypeCode(SHT_AARCH64_MEMTAG_GLOBALS_DYNAMIC),
         A, 2, 0);
  create(isDynamic, SynDynsym, ".dynsym", SHT_DYNSYM, A, 3, symSize);
  create(isDynamic, SynVersym, ".gnu.version", SHT_GNU_versym, A, 1, 2);
  create(isDynamic && config.versions.size() > 2, SynVerdef, ".gnu.version_d", SHT_GNU_verdef, A, 2, 0);
  create(isDynamic, SynVerneed, ".gnu.version_r", SHT_GNU_verneed, A, 2, 0);
  create(isDynamic && config.gnuHash, SynGnuHash, ".gnu.hash", SHT_GNU_HASH, A, 3, 0);
  create(isDynamic && config.sysvHash, SynHash, ".hash", SHT_HASH, A, 2, 4);
  create(isDynamic, SynDynamic, ".dynamic", SHT_DYNAMIC, config.zRodynamic ? A : AW, 3, dynamicEntrySize);
  create(isDynamic, SynDynstr, ".dynstr", SHT_STRTAB, A, 0, 0);
  const u32 packedType = config.isRela ? androidRelaCode : androidRelCode;
  const u32 relType = config.isRela ? SHT_RELA : SHT_REL;
  create(!config.relocatable, SynRelaDyn, config.isRela ? ".rela.dyn" : ".rel.dyn",
         config.androidPack ? packedType : relType, A, 3, config.androidPack ? 1 : dynRelSize(ctx));
  create(config.relrPack, SynRelrDyn, ".relr.dyn", config.androidRelrTags ? androidRelrCode : SHT_RELR, A, 3, 8);
  create(config.ehFrameHdr, SynEhFrameHdr, ".eh_frame_hdr", SHT_PROGBITS, A, 2, 0);
  create(!config.relocatable, SynEhFrame, ".eh_frame", SHT_PROGBITS, A, 0, 0);
  create(!config.packageMetadata.empty(), SynPackageNote, ".note.package", SHT_NOTE, A, 2, 0);
  create(true, SynGot, ".got", SHT_PROGBITS, AW, 3, 0);
  create(true, SynGotPlt, ".got.plt", SHT_PROGBITS, AW, 3, 0);
  create(needsPadding, SynRelroPadding, ".relro_padding", SHT_NOBITS, AW, 0, 0);
  create(true, SynRelaPlt, config.isRela ? ".rela.plt" : ".rel.plt", relType, A, 3, dynRelSize(ctx));
  create(true, SynPlt, ".plt", SHT_PROGBITS, AX, 4, 0);
  create(ctx.arch->pltSec, SynPltSec, ".plt.sec", SHT_PROGBITS, AX, 4, 0);
  create(true, SynIplt, ".iplt", SHT_PROGBITS, AX, 4, 0);
  create(ctx.features, SynGnuProperty, ".note.gnu.property", SHT_NOTE, A, 3, 0);
  create(config.debugNames, SynDebugNames, ".debug_names", SHT_PROGBITS, 0, 2, 0);
  create(config.gdbIndex, SynGdbIndex, ".gdb_index", SHT_PROGBITS, 0, 0, 0);
  create(config.relocatable, SynGnuStack, ".note.GNU-stack", SHT_PROGBITS, 0, 0, 0);
  create(!config.stripAll, SynSymtab, ".symtab", SHT_SYMTAB, 0, 3, symSize);
  create(!config.stripAll, SynSymtabShndx, ".symtab_shndx", SHT_SYMTAB_SHNDX, 0, 2, 4);
  create(config.sectionHeader, SynShstrtab, ".shstrtab", SHT_STRTAB, 0, 0, 0);
  create(!config.stripAll, SynStrtab, ".strtab", SHT_STRTAB, 0, 0, 0);

  // If SECTIONS describes .data.rel.ro, the section is to be next to it.
  if (script.hasSections && script.describedClasses.contains(ODataRelRo))
    file.names[firstSec + SynBssRelRo] = ".data.rel.ro.bss";
}

// Returns the number of relocations in .rela.dyn.
static u64 countDynRelocs(Ctx &ctx) {
  u64 count = ctx.numRelative + ctx.dynRelocs.size;
  for (const GotEntry &entry : ctx.gotEntries) {
    const u32 type = gotRelType(ctx, entry);
    if (type && type != ctx.arch->relativeRel)
      ++count;
  }
  for (const CopiedSym &copied : ctx.copiedSyms)
    if (!copied.alias)
      ++count;
  return sectionOfIrelative(ctx) == SynRelaDyn ? count + ctx.ifuncs.size : count;
}

static bool refersToGotBase(Ctx &ctx) {
  if (ctx.needsGotBase)
    return true;
  return std::any_of(ctx.linkerSyms.begin(), ctx.linkerSyms.end(),
                     [](const LinkerSym &sym) { return sym.kind == LinkerSym::GotBase; });
}

// Whether .got.plt has the entries of the dynamic linker. What refers to _GLOBAL_OFFSET_TABLE_ needs them, too.
static bool needsGotPltHeader(Ctx &ctx) {
  return ctx.pltSyms.size || (ctx.arch->gotBaseInGotPlt && refersToGotBase(ctx));
}

// lld: SymtabShndxSection::isNeeded. Whether there are many output sections before those that turn out to be empty are
// removed.
static bool needsSymtabShndx(Ctx &ctx) {
  size_t numOuts = ctx.outs.size();
  // SECTIONS has given the sections of the linker their places already.
  if (!ctx.script->hasDescriptions)
    for (u32 i = 0; i < numSynthetics; ++i)
      numOuts += synSec(ctx, Synthetic(i)).type && ctx.outOfClass[synSec(ctx, Synthetic(i)).osec] < 0;
  return numOuts >= SHN_LORESERVE;
}

// .relro_padding fills the last page of the sections that are read-only after relocation.
static bool needsRelroPadding(Ctx &ctx) {
  if (ctx.script->hasDescriptions)
    return true;
  // As in lld, --section-start takes a section out of what the padding is for.
  if (startOption(ctx, ".relro_padding"))
    return false;
  return std::any_of(ctx.outs.begin(), ctx.outs.end(), [&](const OutSec &out) {
    const bool isTbss = out.type == SHT_NOBITS && out.flags & SHF_TLS;
    return isRelro(ctx, out) && !isTbss && !startOption(ctx, out.name);
  });
}

void yauld::addSyntheticSections(Ctx &ctx, u64 ehFrameSize) {
  const Config &config = ctx.arg;
  const Arch &arch = *ctx.arch;
  const bool hasEhFrame = synSec(ctx, SynEhFrame).type &&
                          std::any_of(ctx.liveObjs.begin(), ctx.liveObjs.end(), [](ObjFile *f) { return f->ehs.size; });
  const u64 numDynsym = ctx.dynSyms.size + 1;
  const u64 numIfuncs = ctx.ifuncs.size;
  const u64 numPlt = ctx.pltSyms.size;
  ctx.numGotPlt = needsGotPltHeader(ctx) ? arch.gotPltHeaderEntries + numPlt : 0;
  if (config.shared && std::any_of(ctx.gotEntries.begin(), ctx.gotEntries.end(),
                                   [](const GotEntry &entry) { return entry.use == GotTlsIe; }))
    ctx.arg.dtFlags |= DF_STATIC_TLS;
  if (config.pic)
    collectRelative(ctx);
  const u64 numDynRelocs = countDynRelocs(ctx);
  const u64 numPltRelocs = numPlt + (sectionOfIrelative(ctx) == SynRelaPlt ? numIfuncs : 0);
  const bool needsShndx = needsSymtabShndx(ctx);

  auto add = [&](Synthetic syn, u64 size, bool needed = true) {
    Sec &sec = synSec(ctx, syn);
    SynPlace &place = ctx.syn[syn];
    sec.size = checkedSize(ctx, size, ctx.synFile->names[firstSec + syn]);
    if (!sec.type) {
      if (ctx.synFile->stateOf(&sec) & Discarded)
        place.discarded = alloc<u8>(size);
      return;
    }
    appendSection(ctx, *ctx.synFile, firstSec + syn, needed);
    // sortOutputs() sets the index.
    if (needed)
      place.out = 0;
  };
  // Sections of the same rank keep this order. The sizes that are 0 become known later.
  add(SynInterp, config.interp.size() + 1);
  add(SynBss, 0, /*needed=*/false);
  add(SynBssRelRo, 0, /*needed=*/false);
  add(SynBuildId, config.buildId ? buildIdOffset + config.buildId->size() : 0);
  add(SynMemtagNote, memtagNoteSize);
  add(SynMemtagGlobals, 0, !ctx.taggedGlobals.empty());
  add(SynDynsym, symSize * numDynsym);
  add(SynVersym, 2 * numDynsym, ctx.verdef.size || ctx.verneed.size);
  add(SynVerdef, ctx.verdef.size);
  add(SynVerneed, ctx.verneed.size, ctx.verneed.size);
  add(SynGnuHash, 4 * u64(ctx.gnuHash.size));
  add(SynHash, 4 * u64(ctx.sysvHash.size));
  add(SynDynamic, 0);
  add(SynDynstr, 0);
  // encodeAndroidRelocs() finds the size of packed relocations.
  add(SynRelaDyn, config.androidPack ? 0 : dynRelSize(ctx) * numDynRelocs,
      numDynRelocs || (config.pic && !config.relrPack && ctx.gotRelaxed));
  add(SynRelrDyn, 0, config.pic && (ctx.hasRelr || ctx.gotRelaxed));
  add(SynEhFrameHdr, 12 + 8 * u64(ctx.numFdes), hasEhFrame);
  add(SynEhFrame, ehFrameSize, hasEhFrame);
  add(SynPackageNote, 16 + alignTo(config.packageMetadata.size() + 1, 4));
  const bool hasGotBase = !arch.gotBaseInGotPlt && refersToGotBase(ctx);
  add(SynGot, 8 * u64(arch.gotHeaderEntries + ctx.gotEntries.size),
      ctx.gotEntries.size || ctx.gotRelaxed || hasGotBase);
  add(SynGotPlt, 8 * (ctx.numGotPlt + numIfuncs), ctx.numGotPlt || numIfuncs);
  add(SynRelaPlt, dynRelSize(ctx) * numPltRelocs, numPltRelocs);
  // The header of .plt or, with .plt.sec, that of the latter
  const bool usesHeader = numPlt || (config.zRetpolineplt && numIfuncs);
  add(SynPlt, arch.pltHeaderSize + arch.pltEntrySize * numPlt, arch.pltSec ? numPlt : usesHeader);
  add(SynPltSec, arch.pltSecHeaderSize + arch.pltEntrySize * numPlt, usesHeader);
  add(SynIplt, arch.pltEntrySize * numIfuncs, numIfuncs);
  add(SynGnuProperty, 32);
  add(SynDebugNames, sizeOfDebugNames(ctx), sizeOfDebugNames(ctx));
  add(SynGdbIndex, sizeOfGdbIndex(ctx), sizeOfGdbIndex(ctx));
  add(SynGnuStack, 0);
  add(SynSymtab, symSize * u64(ctx.numSymtab));
  add(SynSymtabShndx, sizeof(u32) * u64(ctx.numSymtab), needsShndx);
  add(SynShstrtab, 0);
  add(SynStrtab, ctx.strtabSize);
  add(SynRelroPadding, 0, needsRelroPadding(ctx));
}

void yauld::linkSyntheticSections(Ctx &ctx) {
  auto link = [&](Synthetic from, Synthetic to) {
    if (synOut(ctx, from) && synOut(ctx, to))
      synOut(ctx, from)->link = ctx.syn[to].out + 1;
  };
  auto setInfo = [&](Synthetic syn, u32 info) {
    if (OutSec *out = synOut(ctx, syn))
      out->info = info;
  };
  link(SynDynsym, SynDynstr);
  link(SynVersym, SynDynsym);
  link(SynVerdef, SynDynstr);
  link(SynVerneed, SynDynstr);
  link(SynGnuHash, SynDynsym);
  link(SynHash, SynDynsym);
  link(SynDynamic, SynDynstr);
  if (countDynRelocs(ctx))
    link(SynRelaDyn, SynDynsym);
  link(SynRelaPlt, SynDynsym);
  link(SynSymtab, SynStrtab);
  link(SynSymtabShndx, SynSymtab);
  linkCopiedSections(ctx);

  setInfo(SynDynsym, 1);
  setInfo(SynVerdef, ctx.verdef.size / verdefSize);
  setInfo(SynVerneed, ctx.numVerneed);
  setInfo(SynSymtab, ctx.numLocalSyms);
  OutSec *relaPlt = synOut(ctx, SynRelaPlt);
  if (relaPlt && synOut(ctx, SynGotPlt)) {
    relaPlt->info = ctx.syn[SynGotPlt].out + 1;
    relaPlt->flags |= SHF_INFO_LINK;
  }
}

// lld: DynamicSection::computeContents
void yauld::computeDynamic(Ctx &ctx) {
  const Config &config = ctx.arg;
  ctx.dynamicEntries.size = 0;
  auto add = [&](i64 tag, u64 value) { ctx.dynamicEntries.push({tag, value}); };
  auto addString = [&](i64 tag, string_view s) { add(tag, ctx.dynstr.add(s)); };
  for (const string &name : config.filters)
    addString(DT_FILTER, name);
  for (const string &name : config.auxiliaries)
    addString(DT_AUXILIARY, name);
  if (!config.rpath.empty())
    addString(config.newDtags ? DT_RUNPATH : DT_RPATH, config.rpath);
  for (const DsoFile *dso : ctx.liveDsos)
    if (dso->needed.load(relaxed))
      addString(DT_NEEDED, dso->soname);
  if (!config.soname.empty())
    addString(DT_SONAME, config.soname);

  u32 flags = config.dtFlags;
  u32 flags1 = config.dtFlags1;
  if (config.symbolic == Config::All)
    flags |= DF_SYMBOLIC;
  if (config.zNow) {
    flags |= DF_BIND_NOW;
    flags1 |= DF_1_NOW;
  }
  if (!config.zText)
    flags |= DF_TEXTREL;
  if (config.pie)
    flags1 |= DF_1_PIE;
  if (flags)
    add(DT_FLAGS, flags);
  if (flags1)
    add(DT_FLAGS_1, flags1);
  // The dynamic linker writes DT_DEBUG.
  if (!config.shared && !config.zRodynamic)
    add(DT_DEBUG, 0);

  const bool isAArch64 = ctx.arch->machine == EM_AARCH64;
  const bool isRISCV = ctx.arch->machine == EM_RISCV;
  // Relocations. Returns false if there is no such section. One that SECTIONS discards counts.
  auto addRange = [&](Synthetic syn, i64 tag, i64 sizeTag, u64 extraSize) {
    const bool exists = synOut(ctx, syn) || ctx.syn[syn].discarded;
    // The size of packed relocations is not known at first, and is not 0 without any.
    const bool isPacked = syn == SynRelaDyn && config.androidPack;
    const bool isEmpty = isPacked ? !countDynRelocs(ctx) : !synSec(ctx, syn).size;
    if (!exists || isEmpty)
      return false;
    add(tag, synAddr(ctx, syn));
    add(sizeTag, synSec(ctx, syn).size + extraSize);
    return true;
  };
  const OutSec *relaDyn = synOut(ctx, SynRelaDyn);
  const bool sharesOutput = relaDyn && relaDyn == synOut(ctx, SynRelaPlt);
  const bool isRela = config.isRela;
  const i64 packedTag = isRela ? DT_ANDROID_RELA : DT_ANDROID_REL;
  const i64 packedSizeTag = isRela ? DT_ANDROID_RELASZ : DT_ANDROID_RELSZ;
  const i64 tag = isRela ? DT_RELA : DT_REL;
  const i64 sizeTag = isRela ? DT_RELASZ : DT_RELSZ;
  if (addRange(SynRelaDyn, config.androidPack ? packedTag : tag, config.androidPack ? packedSizeTag : sizeTag,
               sharesOutput ? synSec(ctx, SynRelaPlt).size : 0)) {
    add(isRela ? DT_RELAENT : DT_RELENT, dynRelSize(ctx));
    if (config.zCombreloc && ctx.relaCount && relaDyn && !config.androidPack)
      add(isRela ? DT_RELACOUNT : DT_RELCOUNT, ctx.relaCount);
  }
  if (ctx.hasRelr && synOut(ctx, SynRelrDyn)) {
    add(config.androidRelrTags ? DT_ANDROID_RELR : DT_RELR, synAddr(ctx, SynRelrDyn));
    add(config.androidRelrTags ? DT_ANDROID_RELRSZ : DT_RELRSZ, synSec(ctx, SynRelrDyn).size);
    add(config.androidRelrTags ? DT_ANDROID_RELRENT : DT_RELRENT, 8);
  }
  if (addRange(SynRelaPlt, DT_JMPREL, DT_PLTRELSZ, 0)) {
    static_assert(int(STO_RISCV_VARIANT_CC) == int(STO_AARCH64_VARIANT_PCS));
    auto isVariantPcs = [&](u32 id) { return otherBits(ctx, id) & STO_AARCH64_VARIANT_PCS; };
    if ((isAArch64 || isRISCV) && std::any_of(ctx.pltSyms.begin(), ctx.pltSyms.end(), isVariantPcs))
      add(isRISCV ? DT_RISCV_VARIANT_CC : DT_AARCH64_VARIANT_PCS, 0);
    add(DT_PLTGOT, synAddr(ctx, SynGotPlt));
    add(DT_PLTREL, tag);
  }
  if (config.zMarkPlt && addRange(ctx.arch->pltSec ? SynPltSec : SynPlt, DT_X86_64_PLT, DT_X86_64_PLTSZ, 0))
    add(DT_X86_64_PLTENT, ctx.arch->pltEntrySize);
  if (isAArch64 && ctx.features & GNU_PROPERTY_AARCH64_FEATURE_1_BTI)
    add(DT_AARCH64_BTI_PLT, 0);
  if (config.zPacPlt)
    add(DT_AARCH64_PAC_PLT, 0);
  if (hasMemtag(ctx)) {
    add(DT_AARCH64_MEMTAG_MODE, config.memtagMode == NT_MEMTAG_LEVEL_ASYNC);
    add(DT_AARCH64_MEMTAG_HEAP, config.memtagHeap);
    add(DT_AARCH64_MEMTAG_STACK, config.memtagStack);
    addRange(SynMemtagGlobals, DT_AARCH64_MEMTAG_GLOBALS, DT_AARCH64_MEMTAG_GLOBALSSZ, 0);
  }

  add(DT_SYMTAB, synAddr(ctx, SynDynsym));
  add(DT_SYMENT, symSize);
  add(DT_STRTAB, synAddr(ctx, SynDynstr));
  add(DT_STRSZ, synSec(ctx, SynDynstr).size);
  if (!config.zText)
    add(DT_TEXTREL, 0);
  if (synOut(ctx, SynGnuHash))
    add(DT_GNU_HASH, synAddr(ctx, SynGnuHash));
  if (synOut(ctx, SynHash))
    add(DT_HASH, synAddr(ctx, SynHash));

  auto addArray = [&](u32 cls, i64 tag, i64 sizeTag) {
    const OutSec *out = outOf(ctx, cls);
    // As in lld, an output section that SECTIONS describes counts even if it is removed.
    if (!out && !ctx.script->describedClasses.contains(cls))
      return;
    add(tag, out ? out->addr : 0);
    add(sizeTag, out ? out->size : 0);
  };
  addArray(OPreinitArray, DT_PREINIT_ARRAY, DT_PREINIT_ARRAYSZ);
  addArray(OInitArray, DT_INIT_ARRAY, DT_INIT_ARRAYSZ);
  addArray(OFiniArray, DT_FINI_ARRAY, DT_FINI_ARRAYSZ);
  auto addFunction = [&](const string &name, i64 tag) {
    const u32 id = findSymbol(ctx, name);
    if (id && kindOf(ctx, id) == KDefined)
      add(tag, addressOf(ctx.symVA[id]));
  };
  addFunction(config.init, DT_INIT);
  addFunction(config.fini, DT_FINI);

  if (synOut(ctx, SynVersym))
    add(DT_VERSYM, synAddr(ctx, SynVersym));
  if (const OutSec *verdef = synOut(ctx, SynVerdef)) {
    add(DT_VERDEF, synAddr(ctx, SynVerdef));
    add(DT_VERDEFNUM, verdef->info);
  }
  if (const OutSec *verneed = synOut(ctx, SynVerneed)) {
    add(DT_VERNEED, synAddr(ctx, SynVerneed));
    add(DT_VERNEEDNUM, verneed->info);
  }
  add(DT_NULL, 0);
}
