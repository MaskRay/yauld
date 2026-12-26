//===- SyntheticSections.cpp - Sections of the linker ---------------------===//

// Creates the sections that have no input, gives them sizes and places in the output, and computes .dynamic.

#include "SyntheticSections.h"
#include "Arch.h"
#include "ArmExidx.h"
#include "BuildId.h"
#include "DebugNames.h"
#include "DynRelocs.h"
#include "DynamicSections.h"
#include "GdbIndex.h"
#include "Layout.h"
#include "LinkerScript.h"
#include "Memtag.h"
#include "Names.h"
#include "OutputSections.h"
#include "Relocatable.h"
#include "Resolve.h"
#include "Segments.h"
#include <algorithm>
#include <tuple>

using namespace yauld;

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
  // PLT entries have no data on AArch64.
  const u16 AX = SAlloc | SExec | (ctx.arch->machine == EM_AARCH64 ? SMachine : 0);
  const ElfFormat &elf = ctx.arch->elf;
  const u8 wordAlign = elf.word == 8 ? 3 : 2;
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
  create(isDynamic, SynDynsym, ".dynsym", SHT_DYNSYM, A, wordAlign, elf.sym);
  create(isDynamic, SynVersym, ".gnu.version", SHT_GNU_versym, A, 1, 2);
  create(isDynamic && config.versions.size() > 2, SynVerdef, ".gnu.version_d", SHT_GNU_verdef, A, 2, 0);
  create(isDynamic, SynVerneed, ".gnu.version_r", SHT_GNU_verneed, A, 2, 0);
  create(isDynamic && config.gnuHash, SynGnuHash, ".gnu.hash", SHT_GNU_HASH, A, wordAlign, 0);
  create(isDynamic && config.sysvHash, SynHash, ".hash", SHT_HASH, A, 2, 4);
  create(isDynamic, SynDynamic, ".dynamic", SHT_DYNAMIC, config.zRodynamic ? A : AW, wordAlign, 2 * elf.word);
  create(isDynamic, SynDynstr, ".dynstr", SHT_STRTAB, A, 0, 0);
  const u32 packedType = config.isRela ? androidRelaCode : androidRelCode;
  const u32 relType = config.isRela ? SHT_RELA : SHT_REL;
  create(!config.relocatable, SynRelaDyn, config.isRela ? ".rela.dyn" : ".rel.dyn",
         config.androidPack ? packedType : relType, A, wordAlign, config.androidPack ? 1 : dynRelSize(ctx));
  create(config.relrPack, SynRelrDyn, ".relr.dyn", config.androidRelrTags ? androidRelrCode : SHT_RELR, A, wordAlign,
         elf.word);
  create(config.ehFrameHdr, SynEhFrameHdr, ".eh_frame_hdr", SHT_PROGBITS, A, 2, 0);
  create(!config.relocatable, SynEhFrame, ".eh_frame", SHT_PROGBITS, A, 0, 0);
  create(ctx.arch->machine == EM_ARM && !config.relocatable, SynArmExidx, ".ARM.exidx", secTypeCode(SHT_ARM_EXIDX),
         A | SLinkOrder, 2, 0);
  create(!config.packageMetadata.empty(), SynPackageNote, ".note.package", SHT_NOTE, A, 2, 0);
  create(true, SynGot, ".got", SHT_PROGBITS, AW, wordAlign, 0);
  create(true, SynGotPlt, ".got.plt", SHT_PROGBITS, AW, wordAlign, 0);
  create(true, SynIgotPlt, ctx.arch->machine == EM_ARM ? ".got" : ".got.plt", SHT_PROGBITS, AW, wordAlign, 0);
  create(needsPadding, SynRelroPadding, ".relro_padding", SHT_NOBITS, AW, 0, 0);
  create(true, SynRelaPlt, config.isRela ? ".rela.plt" : ".rel.plt", relType, A, wordAlign, dynRelSize(ctx));
  create(true, SynPlt, ".plt", SHT_PROGBITS, AX, 4, 0);
  create(ctx.arch->pltSec, SynPltSec, ".plt.sec", SHT_PROGBITS, AX, 4, 0);
  create(true, SynIplt, ".iplt", SHT_PROGBITS, AX, 4, 0);
  create(ctx.features, SynGnuProperty, ".note.gnu.property", SHT_NOTE, A, 3, 0);
  create(config.debugNames, SynDebugNames, ".debug_names", SHT_PROGBITS, 0, 2, 0);
  create(config.gdbIndex, SynGdbIndex, ".gdb_index", SHT_PROGBITS, 0, 0, 0);
  create(config.relocatable, SynGnuStack, ".note.GNU-stack", SHT_PROGBITS, 0, 0, 0);
  create(!config.stripAll, SynSymtab, ".symtab", SHT_SYMTAB, 0, wordAlign, elf.sym);
  create(!config.stripAll, SynSymtabShndx, ".symtab_shndx", SHT_SYMTAB_SHNDX, 0, 2, 4);
  create(config.sectionHeader, SynShstrtab, ".shstrtab", SHT_STRTAB, 0, 0, 0);
  create(!config.stripAll, SynStrtab, ".strtab", SHT_STRTAB, 0, 0, 0);

  // If SECTIONS describes .data.rel.ro, the section is to be next to it.
  if (script.hasSections && script.describedClasses.contains(ODataRelRo))
    file.names[firstSec + SynBssRelRo] = ".data.rel.ro.bss";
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
  add(SynDynsym, arch.elf.sym * numDynsym);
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
  const u64 exidxSize = estimateArmExidx(ctx);
  add(SynArmExidx, exidxSize, exidxSize);
  add(SynPackageNote, 16 + alignTo(config.packageMetadata.size() + 1, 4));
  const bool hasGotBase = !arch.gotBaseInGotPlt && refersToGotBase(ctx);
  add(SynGot, arch.elf.word * u64(arch.gotHeaderEntries + ctx.gotEntries.size),
      ctx.gotEntries.size || ctx.gotRelaxed || hasGotBase);
  add(SynGotPlt, arch.elf.word * ctx.numGotPlt, ctx.numGotPlt);
  add(SynIgotPlt, arch.elf.word * numIfuncs, numIfuncs);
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
  add(SynSymtab, arch.elf.sym * u64(ctx.numSymtab));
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
  const OutSec *gotPlt = outOf(ctx, synSec(ctx, SynGotPlt).osec);
  if (relaPlt && gotPlt) {
    relaPlt->info = gotPlt - ctx.outs.data() + 1;
    relaPlt->flags |= SHF_INFO_LINK;
  }
}
