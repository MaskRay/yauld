//===- Layout.h - Places in the output --------------------------*- C++ -*-===//

#pragma once
#include "Arch.h"
#include "EhFrame.h"
#include "MergeSections.h"
#include "SymbolTables.h"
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
inline u64 synAddr(Ctx &ctx, Synthetic syn) { return ctx.syn[syn].va; }
// Returns where to write the section.
inline u8 *synAt(Ctx &ctx, Synthetic syn) {
  const SynPlace &place = ctx.syn[syn];
  return place.out < 0 ? place.discarded : ctx.out.buf + place.off;
}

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
  const u32 wordSize = ctx.arch->elf.word;
  if (unlikely(slot > ctx.pltSyms.size))
    return synAddr(ctx, SynIgotPlt) + wordSize * u64(slot - 1 - ctx.pltSyms.size);
  return synAddr(ctx, SynGotPlt) + wordSize * u64(ctx.arch->gotPltHeaderEntries + slot - 1);
}
// A flag of a GOT slot: it is a PLT slot, whose .got.plt entry serves as the GOT entry.
constexpr u32 inGotPlt = 1u << 31;
inline u64 gotEntryVA(Ctx &ctx, u32 slot) {
  if (slot & inGotPlt)
    return gotPltEntryVA(ctx, slot & ~inGotPlt);
  return synAddr(ctx, SynGot) + ctx.arch->elf.word * u64(ctx.arch->gotHeaderEntries + slot - 1);
}

inline const Slots &slotsOf(Ctx &ctx, u32 id) { return ctx.slots[ctx.slotsOfSym[id]]; }
inline const Slots &slotsOf(Ctx &ctx, const ObjFile &file, u32 symIndex) {
  if (symIndex >= file.firstGlobal)
    return slotsOf(ctx, file.symId[symIndex - file.firstGlobal]);
  const LocalNeed *need = findLocalNeed(ctx, {file.pos, symIndex});
  return need ? need->slots : ctx.slots[0];
}

inline const ObjFile &fileOfIfunc(Ctx &ctx, const Ifunc &ifunc) {
  return ifunc.id ? *ctx.objs[ctx.symDef[ifunc.id].file] : *ctx.liveObjs[ifunc.local.file];
}
inline string_view nameOfIfunc(Ctx &ctx, const Ifunc &ifunc) {
  return ifunc.id ? symName(ctx, ifunc.id) : rawName(ctx, fileOfIfunc(ctx, ifunc), ifunc.local.sym);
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

// Phases

// The symbols that the linker defines: those that need no section, those of sections, and where all of them are.
void addSymbolsOfLinker(Ctx &ctx);
void addSymbolsOfSections(Ctx &ctx);
void placeLinkerSyms(Ctx &ctx);
// Sets symVA and localVA of all symbols, once output sections have their addresses.
void assignValues(Ctx &ctx);
void assignEntry(Ctx &ctx);
} // namespace yauld
