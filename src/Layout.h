//===- Layout.h - Places in the output --------------------------*- C++ -*-===//

#pragma once
#include "MarkLive.h"
#include <algorithm>
#include <span>

namespace yauld {
// Output sections

// Returns the output section of a class, or null.
inline OutSec *outOf(Ctx &ctx, u32 cls) {
  if (cls >= ctx.outOfClass.size() || ctx.outOfClass[cls] < 0)
    return nullptr;
  return &ctx.outs[ctx.outOfClass[cls]];
}
inline u64 loadAddress(Ctx &ctx, const OutSec &out) {
  return out.addr + (out.load < 0 ? 0 : ctx.phdrs[out.load].lmaOffset);
}
// Returns what stands for one of the reserved values of st_shndx where section indices can be as large.
constexpr u32 reservedShndx(u16 shndx) { return 0xffff0000 | shndx; }
// Returns the section index for an index in Ctx::outs. As in lld, what -z nosectionheader leaves out has none.
inline u32 shndxOf(Ctx &ctx, int out) {
  const bool isLeftOut = !ctx.arg.sectionHeader && out >= 0 && !(ctx.outs[out].flags & SHF_ALLOC);
  return isLeftOut ? reservedShndx(SHN_XINDEX) : out + 1;
}
// base: a class or a Base
inline u32 shndxOfBase(Ctx &ctx, int base) {
  if (base == absoluteBase)
    return reservedShndx(SHN_ABS);
  if (base == elfHeader || base == betweenSections)
    return 1;
  const u32 shndx = base < 0 ? 0 : ctx.shndxOfClass[base];
  // As in lld if there is no section
  return shndx ? shndx : reservedShndx(SHN_XINDEX);
}

// Sections of the linker

inline Sec &synSec(Ctx &ctx, Synthetic syn) { return ctx.synFile->secs[firstSec + syn]; }
inline OutSec *synOut(Ctx &ctx, Synthetic syn) {
  const int out = ctx.syn[syn].out;
  return out < 0 ? nullptr : &ctx.outs[out];
}
// Before Android 15, relocations in .relr.dyn are applied after packed ones, so that resolvers among the latter would
// run too early. (lld: getIRelativeSection)
inline Synthetic sectionOfIrelative(Ctx &ctx) { return ctx.arg.androidPack ? SynRelaPlt : SynRelaDyn; }
// Returns the size of a dynamic relocation.
inline u32 dynRelSize(Ctx &ctx) { return ctx.arg.isRela ? sizeof(Rela) : sizeof(Elf64_Rel); }
inline u64 synAddr(Ctx &ctx, Synthetic syn) { return ctx.syn[syn].va; }
// Returns where to write the section.
inline u8 *synAt(Ctx &ctx, Synthetic syn) {
  const SynPlace &place = ctx.syn[syn];
  return place.out < 0 ? place.discarded : ctx.out.buf + place.off;
}
constexpr u32 buildIdOffset = 16; // of the ID in .note.gnu.build-id

// GOT and PLT. A slot is an index + 1. PLT slots after those of pltSyms are for ifuncs.

inline u64 pltEntryVA(Ctx &ctx, u32 slot) {
  const Arch &arch = *ctx.arch;
  if (unlikely(slot > ctx.pltSyms.size))
    return synAddr(ctx, SynIplt) + arch.pltEntrySize * u64(slot - 1 - ctx.pltSyms.size);
  const u64 off = arch.pltEntrySize * u64(slot - 1);
  if (arch.pltSec)
    return synAddr(ctx, SynPltSec) + arch.pltSecHeaderSize + off;
  return synAddr(ctx, SynPlt) + arch.pltHeaderSize + off;
}
// slot: that of the PLT entry
inline u64 gotPltEntryVA(Ctx &ctx, u32 slot) {
  const u32 headerEntries = ctx.numGotPlt - ctx.pltSyms.size;
  return synAddr(ctx, SynGotPlt) + sizeof(u64) * (headerEntries + u64(slot - 1));
}
// A flag of a GOT slot: it is a PLT slot, whose .got.plt entry serves as the GOT entry.
constexpr u32 inGotPlt = 1u << 31;
inline u64 gotEntryVA(Ctx &ctx, u32 slot) {
  if (slot & inGotPlt)
    return gotPltEntryVA(ctx, slot & ~inGotPlt);
  return synAddr(ctx, SynGot) + sizeof(u64) * u64(ctx.arch->gotHeaderEntries + slot - 1);
}

// Returns null if there is none.
LocalNeed *findLocalNeed(Ctx &ctx, LocalSym local);
inline const Slots &slotsOf(Ctx &ctx, u32 id) { return ctx.slots[ctx.slotsOfSym[id]]; }
inline const Slots &slotsOf(Ctx &ctx, const ObjFile &file, u32 symIndex) {
  if (symIndex >= file.firstGlobal)
    return slotsOf(ctx, file.symId[symIndex - file.firstGlobal]);
  const LocalNeed *need = findLocalNeed(ctx, {file.pos, symIndex});
  return need ? need->slots : ctx.slots[0];
}
// Returns the type of the dynamic relocation of a GOT entry, or 0.
u32 gotRelType(Ctx &ctx, const GotEntry &entry);

inline const ObjFile &fileOfIfunc(Ctx &ctx, const Ifunc &ifunc) {
  return ifunc.id ? *ctx.objs[ctx.symDef[ifunc.id].file] : *ctx.liveObjs[ifunc.local.file];
}
inline string_view nameOfIfunc(Ctx &ctx, const Ifunc &ifunc) {
  return ifunc.id ? symName(ctx, ifunc.id) : rawName(ctx, fileOfIfunc(ctx, ifunc), ifunc.local.sym);
}
// Whether the address of an ifunc is its PLT entry
bool isCanonical(Ctx &ctx, const ObjFile &file, u32 symIndex);

// .eh_frame

// Returns the size of a pointer with a DW_EH_PE_* encoding, or 0 if it is unknown.
inline u32 ehPointerSize(u8 encoding) {
  switch (encoding & 15) {
  case 0x0: // DW_EH_PE_absptr
  case 0x4: // DW_EH_PE_udata8
  case 0x8: // DW_EH_PE_signed
  case 0xc: // DW_EH_PE_sdata8
    return 8;
  case 0x3: // DW_EH_PE_udata4
  case 0xb: // DW_EH_PE_sdata4
    return 4;
  case 0x2: // DW_EH_PE_udata2
  case 0xa: // DW_EH_PE_sdata2
    return 2;
  default:
    return 0;
  }
}

// Places of input sections

// sec: a section with SPieces
inline const Merged &mergedOf(Ctx &ctx, const ObjFile &file, const Sec &sec) {
  return *ctx.mergedSecs[file.merges[sec.relOff].parent];
}
// Whether a section has a place of its own in its output section
inline bool hasPlace(Ctx &ctx, const ObjFile &file, u32 secIndex) {
  const Sec &sec = file.secs[secIndex];
  const u8 state = file.state[secIndex].load(relaxed);
  if ((state & (Live | Folded)) != Live || sec.flags & SEh)
    return false;
  return !(sec.flags & SPieces) || mergedOf(ctx, file, sec).leader == &sec;
}
// The size and alignment of the place
inline u64 placedSize(Ctx &ctx, const ObjFile &file, const Sec &sec) {
  if (unlikely(sec.size == UINT32_MAX))
    return ctx.largeSizes.find(&sec)->second;
  return sec.flags & SPieces ? mergedOf(ctx, file, sec).size : sec.size;
}
inline u8 placedAlign(Ctx &ctx, const ObjFile &file, const Sec &sec) {
  return sec.flags & SPieces ? mergedOf(ctx, file, sec).p2align : sec.p2align;
}
// Returns the section whose place this one has: itself, unless it is folded.
inline Sec *keptOf(Ctx &ctx, Sec *sec) {
  const u8 state = ctx.objs[sec->file]->stateOf(sec);
  const bool isFolded = (state & (Live | Folded)) == (Live | Folded);
  return unlikely(isFolded) ? ctx.folded[sec->relOff].kept : sec;
}

// Returns the relocations that replace some of a section.
inline std::span<const Redirect> redirectsOf(const ObjFile &file, u32 secIndex) {
  const auto isBefore = [](const Redirect &redirect, u32 sec) { return redirect.sec < sec; };
  Redirect *first = std::lower_bound(file.redirects.begin(), file.redirects.end(), secIndex, isBefore);
  return {first, std::lower_bound(first, file.redirects.end(), secIndex + 1, isBefore)};
}

// Offsets in the output section

inline u64 offsetOf(Ctx &ctx, const Sec &sec) {
  const Sec *kept = keptOf(ctx, (Sec *)&sec);
  const ObjFile &file = *ctx.objs[kept->file];
  return file.secOff[file.indexOf(kept)];
}
u64 offsetOf(Ctx &ctx, const LinkerSym &sym);
// off: that in a section with SPieces
u64 mergedOffset(Ctx &ctx, const ObjFile &file, const Sec &sec, u64 off);
// off: that in a section of any kind
u64 offsetInOutput(Ctx &ctx, const ObjFile &file, const Sec &sec, u64 off);
// Returns the offset of a merged section in the file.
inline u64 fileOffset(Ctx &ctx, const Merged &merged) {
  return ctx.outs[ctx.outOfClass[merged.leader->osec]].off + offsetOf(ctx, *merged.leader);
}

// Values for relocations

// Returns the offset of a symbol in a section that --strip-debug drops. In lld, a merge section still has pieces then,
// and that is the offset in one.
u64 strippedOffset(const ObjFile &file, const Sec &sec, u64 off);
// Reports a relocation for an offset past the end of a merge section.
void reportOutside(Ctx &ctx, const ObjFile &file, const Sec &sec, const Rela &rel, u64 off);
// Returns the value of a symbol in the symbol table of a file as the functions below take it: that in Ctx::symVA or
// ObjFile::localVA.
inline u64 symbolVA(Ctx &ctx, const ObjFile &file, u32 symIndex) {
  return symIndex < file.firstGlobal ? file.localVA[symIndex] : ctx.symVA[file.symId[symIndex - file.firstGlobal]];
}
// Returns S + A. symVA: the value of the symbol from symbolVA()
inline u64 targetVA(Ctx &ctx, const ObjFile &file, const Rela &rel, u64 symVA) {
  if (!(symVA & slowVA))
    return addressOf(symVA) + rel.addend;
  const ElfSym &sym = file.syms[rel.sym];
  if (rel.sym >= file.firstGlobal || sym.type() == STT_GNU_IFUNC) {
    const u32 slot = ctx.arch->usesPlt(rel.type) ? slotsOf(ctx, file, rel.sym).plt : 0;
    return (slot ? pltEntryVA(ctx, slot) : addressOf(symVA)) + rel.addend;
  }
  // The section symbol of a merge section
  const Sec &sec = file.secs[file.secOf(sym)];
  const u64 off = sym.value + rel.addend;
  if (sec.osec == OStripped)
    return strippedOffset(file, sec, off);
  if (off < sec.size)
    return ctx.outs[ctx.outOfClass[sec.osec]].addr + mergedOffset(ctx, file, sec, off);
  if (off > sec.size)
    reportOutside(ctx, file, sec, rel, off);
  // As in lld
  return rel.addend;
}
inline u64 gotVA(Ctx &ctx, const ObjFile &file, u32 symIndex, GotUse use) {
  const u32 slot = slotsOf(ctx, file, symIndex).got[use];
  if (unlikely(!slot))
    fatal(ctx, file.name() + ": the scan has missed a GOT entry for " + symbolName(ctx, file, symIndex));
  return gotEntryVA(ctx, slot);
}
// Returns the bits of st_other that are not for the visibility.
inline u8 otherBits(Ctx &ctx, u32 id) { return ctx.symDef[id].file ? elfSym(ctx, id).other & ~3 : 0; }
// Returns the size of a symbol, or 0 if its address is a PLT entry.
u64 sizeOf(Ctx &ctx, const ObjFile &file, u32 symIndex);
// Reports a value that is not in [min, max]. loc: the place of the relocation in the output
[[gnu::cold]] void rangeError(Ctx &ctx, const ObjFile &file, const Sec &sec, const Rela &rel, const u8 *loc, i64 value,
                              i64 min, u64 max, u32 numErrors = 0);
// Reports a value that is not a multiple of align.
[[gnu::cold]] void alignmentError(Ctx &ctx, const ObjFile &file, const Sec &sec, const Rela &rel, const u8 *loc,
                                  u64 value, u32 align, u32 numErrors);

// Stores the difference of a CUlebSet and a CUlebSub relocation.
void storeUleb128(Ctx &ctx, const ObjFile &file, const Sec &sec, const Rela &rel, u8 *loc, u64 value);
void reportUnpaired(Ctx &ctx, const ObjFile &file, const Sec &sec, const Rela &rel, const u8 *loc);

// .symtab

enum SymtabPart { NotInSymtab, Localized, Global };
bool localInSymtab(const ObjFile &file, u32 symIndex);
// With -r, names have their versions.
inline string_view nameInSymtab(Ctx &ctx, u32 id) { return ctx.arg.relocatable ? fullName(ctx, id) : symName(ctx, id); }
// lld: retainKeepsInSymtab. Whether --retain-symbols-file leaves a global symbol in .symtab
bool isListedOrUsed(Ctx &ctx, u32 id);
inline bool isRetained(Ctx &ctx, u32 id) { return likely(!ctx.retainedSymbols) || isListedOrUsed(ctx, id); }
// Returns where a global symbol is in .symtab, unless --retain-symbols-file removes it.
[[gnu::always_inline]] inline SymtabPart unfilteredPart(Ctx &ctx, u32 id) {
  const u32 state = ctx.symState[id];
  if (!(state & UsedInObj))
    return NotInSymtab;
  if ((state & KindMask) == KDefined) {
    const Sec *sec = ctx.symSec[id];
    if (sec && sec->flags & SPieces) {
      const Merge &merge = ctx.objs[sec->file]->merges[sec->relOff];
      const u32 piece = pieceAt(merge, elfSym(ctx, id).value);
      const bool isLive = merge.hash[piece].load(relaxed) & 1;
      if (!isLive)
        return NotInSymtab;
    }
  } else if (ctx.arg.gcSections && !(ctx.symFlags[id].load(relaxed) & Marked)) {
    return NotInSymtab;
  }
  return isLocalized(state) && !ctx.arg.relocatable ? Localized : Global;
}
// Returns where a global symbol is in .symtab.
[[gnu::always_inline]] inline SymtabPart symtabPart(Ctx &ctx, u32 id) {
  const SymtabPart part = unfilteredPart(ctx, id);
  return part != NotInSymtab && isRetained(ctx, id) ? part : NotInSymtab;
}
// Returns the index of a symbol in .symtab. This needs copyRelocs.
inline u32 symtabIndex(Ctx &ctx, const ObjFile &file, u32 symIndex) {
  return symIndex < file.firstGlobal ? file.localIndex[symIndex]
                                     : ctx.symIndex[file.symId[symIndex - file.firstGlobal]];
}
// Returns the section header indices of the members of a section group that are in the output.
std::vector<u32> membersInOutput(Ctx &ctx, const ObjFile &file, const Sec &group);

// What ScriptSections.cpp shares with the layout without a script

// Returns the priority in a name like .init_array.123. (lld: getPriority)
int priority(string_view name);
// Returns a key for the order of .ctors and .dtors. (lld: compCtors)
i64 ctorsPriority(const ObjFile &file, string_view name);
u32 rankOf(Ctx &ctx, OutSec &out);
// Whether a section comes before another one because of its rank
bool precedes(const OutSec &a, const OutSec &b);
// Returns the PF_* for an output section.
u32 phdrFlags(const OutSec &out);
// Adds the output section to the end of a segment.
void extend(Ctx &ctx, OutPhdr &phdr, int out);
u64 loadStart(Ctx &ctx, const OutPhdr &load, u64 dot);
// Sets the addresses of the sections of the linker.
void placeSynthetics(Ctx &ctx);
// Returns the merge sections in the order of input section descriptions.
std::vector<Merge *> mergesInOrder(Ctx &ctx);

// MergeSections.cpp
void mergeSections(Ctx &ctx);

// Layout.cpp

// Sets symVA and localVA of all symbols, once output sections have their addresses.
void assignValues(Ctx &ctx);

// OutputSections.cpp

// Gives the sections of an output section with thunks offsets, and returns its size. Not with descriptions
u64 placeMoved(Ctx &ctx, const OutSec &out);

// Finds the output sections, and gives the input sections offsets. Not with descriptions
void layoutInputs(Ctx &ctx);
// Adds a section of synFile or copyFile to the end of its output section. As in lld, one that is not needed still has a
// say in the attributes of the output section.
void appendSection(Ctx &ctx, ObjFile &file, u32 secIndex, bool needed = true);
// Changes the size of the only or last section of an output section.
void resizeSynthetic(Ctx &ctx, Synthetic syn, u64 size);
// Returns the size of a section, which has to be less than 4 GiB.
u32 checkedSize(Ctx &ctx, u64 size, string_view name);
// Orders sections with SHF_LINK_ORDER as those that they are linked to. (lld: Writer::resolveShfLinkOrder)
void resolveLinkOrder(Ctx &ctx);
// Sets sh_link and sh_info of relocation sections and groups. (lld: OutputSection::finalize)
void linkCopiedSections(Ctx &ctx);

// SymbolTables.cpp
void demoteSymbols(Ctx &ctx);
// Gives symbols places in the symbol tables, the GOT and the PLT.
void layoutSymbolTables(Ctx &ctx);
// What a pass over symVector finds. Each has one element for each chunk of symVector.
struct FoundSymbols {
  explicit FoundSymbols(u32 numChunks)
      : dynamic(numChunks), dynamicNames(numChunks), shared(numChunks), needy(numChunks) {}

  std::vector<Vec<u32>> dynamic; // ids of the symbols for .dynsym
  std::vector<u64> dynamicNames; // the size of their names in .dynstr
  std::vector<Vec<u32>> shared;  // ids of those that a shared library defines
  std::vector<Vec<u32>> needy;   // ids of the symbols with one of the flags Need*
};
// Orders .dynsym, and creates the sections with versions and hash tables.
void layoutDynamicSymbols(Ctx &ctx, const FoundSymbols &found);
// Orders the local symbols, and finds the final indices of all for relocations in the output. This is after the last
// symbols have been added, those of thunks.
void finishLocalSymbols(Ctx &ctx);
Slots &addSlots(Ctx &ctx, u32 id);
// Adds what a GOT entry is for, and returns its slot. All but two kinds take two entries.
u32 addGot(Ctx &ctx, u32 id, LocalSym local, GotUse use);
constexpr u32 verdefSize = sizeof(Elf64_Verdef) + sizeof(Elf64_Verdaux); // of an entry of .gnu.version_d

// GotRelax.cpp

// Adds GOT entries for relaxed relocations whose symbols are too far away. Returns whether there are new ones.
// (lld: X86_64::relaxOnce)
bool restoreGotLoads(Ctx &ctx);
// Whether all addresses are within 2 GiB, from 0 if the output is not position-independent
bool isSmallImage(Ctx &ctx);

// EhFrame.cpp

// Merges equal CIEs of all files. EhPiece::out of all but the first one stays `dead`.
void layoutCies(Ctx &ctx);
// Returns the size of .eh_frame.
u64 layoutEhFrame(Ctx &ctx);
// Returns the offset in .eh_frame of an offset in an input section.
u64 ehOffset(const ObjFile &file, const Sec &sec, u64 off);

// Segments.cpp

// Returns the address of the output section in --section-start, or null.
const u64 *startOption(Ctx &ctx, string_view name);
bool isRelro(Ctx &ctx, const OutSec &out);
// Creates the segments without PHDRS.
void createPhdrs(Ctx &ctx);
void addAttributesPhdr(Ctx &ctx);
// PT_PHDR and the addresses keep the space for the program headers.
void removeEmptyLoads(Ctx &ctx);
void assignFileOffsets(Ctx &ctx);
// Leaves the sections without SHF_ALLOC out of the file, for --oformat=binary.
void dropUnallocated(Ctx &ctx);
// Reports output sections that overlap, and refuses to write those that do in the file.
void checkSections(Ctx &ctx);
// Stops if addresses are too large for this linker.
void checkSupported(Ctx &ctx);

// RelativeRelocs.cpp

// Memtag.cpp

constexpr u32 memtagNoteSize = 24;
// Whether the program tags memory
bool hasMemtag(Ctx &ctx);
// Fills in Ctx::taggedSyms and taggedGlobals.
void findTaggedSymbols(Ctx &ctx);
// Whether all accesses to the symbol of a file expect that its memory has a tag
bool isTagged(Ctx &ctx, const ObjFile &file, u32 symIndex);
bool isTagged(Ctx &ctx, const GotEntry &entry);
// Finds the size of .memtag.globals.dynamic. Returns whether it has changed.
bool layoutTaggedGlobals(Ctx &ctx);
void writeTaggedGlobals(Ctx &ctx);

// Finds all relative relocations.
void collectRelative(Ctx &ctx);
// Finds those of the GOT entries from an index on.
void addRelativeGot(Ctx &ctx, u32 first);
// Puts them in the order of the addresses.
void orderRelative(Ctx &ctx);
// Computes .relr.dyn. Returns whether its size has changed.
bool encodeRelr(Ctx &ctx);

// Writer.cpp

// Writes a section without SHF_ALLOC.
void relocateNonAlloc(Ctx &ctx, const ObjFile &file, const Sec &sec, u8 *at);
// Writes a relocation section for -r and --emit-relocs.
void copyRelocs(Ctx &ctx, const ObjFile &file, const Sec &relSec, u8 *at);
// Writes the CIEs and FDEs of a file, and its entries for .eh_frame_hdr to Ctx::fdeEntries. pos: in Ctx::liveObjs
void writeEhFrame(Ctx &ctx, u32 pos);
// Writes .eh_frame_hdr, after all of .eh_frame.
void writeEhFrameHdr(Ctx &ctx);
// Returns the number of relocations in .rela.dyn.
u64 countDynRelocs(Ctx &ctx);
// Writes the R_*_RELATIVE relocations of one section, and the other ones.
void writeRelative(Ctx &ctx, const RelativeWords &words);
void writeDynRelocs(Ctx &ctx);
void writeRelaPlt(Ctx &ctx);
void writeGot(Ctx &ctx);
// Writes the local symbols of a file, and the global ones in Ctx::symChunks[chunkIndex].
void writeLocals(Ctx &ctx, const ObjFile &file);
void writeGlobals(Ctx &ctx, u32 chunkIndex);
void writeResolverSymbols(Ctx &ctx);
void writeSpecialSymbols(Ctx &ctx);
void writeDynamicSymbols(Ctx &ctx);
void reorderLocals(Ctx &ctx);
// Computes the R_*_RELATIVE relocations in .rela.dyn for the words of one section.
void computeRelative(Ctx &ctx, const RelativeWords &words, Rela *out);
// Returns the other relocations of .rela.dyn, but not those of ifuncs. They have no order.
Vec<Rela> computeOtherDynRelocs(Ctx &ctx);
// Widens the fields of .eh_frame_hdr if an address is too far away. Returns whether its size has changed.
// (lld: EhFrameHeader::updateAllocSize)
bool updateEhFrameHdr(Ctx &ctx);

// AndroidRelocs.cpp

// Computes .rela.dyn for --pack-dyn-relocs=android. Returns whether its size has changed.
bool encodeAndroidRelocs(Ctx &ctx);

// SyntheticSections.cpp
void createSyntheticSections(Ctx &ctx);
// Adds those that are needed to the output sections.
void addSyntheticSections(Ctx &ctx, u64 ehFrameSize);
// Sets sh_link and sh_info.
void linkSyntheticSections(Ctx &ctx);
void computeDynamic(Ctx &ctx);
// Computes .dynamic and sets its size.
void layoutDynamic(Ctx &ctx);
} // namespace yauld
