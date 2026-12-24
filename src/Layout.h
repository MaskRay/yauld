#pragma once
#include "MarkLive.h"

namespace yauld {
inline Sec &synSec(Ctx &ctx, Synthetic s) { return ctx.synFile->secs[firstSec + s]; }
inline OutSec *outOf(Ctx &ctx, u32 cls) { // or null
  return cls >= ctx.outOfClass.size() || ctx.outOfClass[cls] < 0 ? nullptr : &ctx.outs[ctx.outOfClass[cls]];
}
inline u64 loadAddress(Ctx &ctx, const OutSec &o) { return o.addr + (o.load < 0 ? 0 : ctx.phdrs[o.load].lmaOffset); }
inline OutSec *synOut(Ctx &ctx, Synthetic s) { return ctx.syn[s].out < 0 ? nullptr : &ctx.outs[ctx.syn[s].out]; }
inline u64 synAddr(Ctx &ctx, Synthetic s) { return ctx.syn[s].va; }
constexpr u32 buildIdOffset = 16; // of the ID in .note.gnu.build-id
inline u8 *synAt(Ctx &ctx, Synthetic s) {
  return ctx.syn[s].out < 0 ? ctx.syn[s].discarded : ctx.out.buf + ctx.syn[s].off;
}
// As in lld, what -z nosectionheader leaves out has no section index.
inline u32 shndxOf(Ctx &ctx, int out) {
  return !ctx.arg.sectionHeader && out >= 0 && !(ctx.outs[out].flags & SHF_ALLOC) ? u32(SHN_XINDEX) : out + 1;
}
inline u32 shndxOfBase(Ctx &ctx, int base) {
  if (base == absoluteBase)
    return SHN_ABS;
  if (base == elfHeader || base == betweenSections)
    return 1;
  const u32 i = base < 0 ? 0 : ctx.shndxOfClass[base];
  return i ? i : SHN_XINDEX; // as in lld if there is no section
}
// Slots after those of pltSyms are for ifuncs.
inline u64 pltEntryVA(Ctx &ctx, u32 slot) {
  if (unlikely(slot > ctx.pltSyms.n))
    return synAddr(ctx, SynIplt) + ctx.arch->pltEntrySize * u64(slot - 1 - ctx.pltSyms.n);
  u64 off = ctx.arch->pltEntrySize * u64(slot - 1);
  return ctx.arch->pltSec ? synAddr(ctx, SynPltSec) + ctx.arch->pltSecHeaderSize + off
                          : synAddr(ctx, SynPlt) + ctx.arch->pltHeaderSize + off;
}
inline u64 gotPltEntryVA(Ctx &ctx, u32 slot) {
  return synAddr(ctx, SynGotPlt) + 8 * (ctx.numGotPlt - ctx.pltSyms.n + u64(slot - 1));
}
constexpr u32 inGotPlt = 1u << 31; // a flag of a GOT slot: it is a PLT slot
inline u64 gotEntryVA(Ctx &ctx, u32 slot) {
  return slot & inGotPlt ? gotPltEntryVA(ctx, slot & ~inGotPlt) : synAddr(ctx, SynGot) + 8 * u64(slot - 1);
}
enum SymtabPart { NotInSymtab, Localized, Global };
u64 mergedOffset(Ctx &ctx, const ObjFile &f, const Sec &s, u64 off); // in the output section
bool localInSymtab(const ObjFile &f, u32 i);
u64 offsetInOutput(Ctx &ctx, const ObjFile &f, const Sec &s, u64 off); // the same for sections of all kinds
// The size of a pointer with a DW_EH_PE_* encoding, 0 if it is unknown.
inline u32 ehPointerSize(u8 enc) {
  u8 e = enc & 15;
  return e == 0 || e == 8 || e == 4 || e == 12 ? 8 : e == 3 || e == 11 ? 4 : e == 2 || e == 10 ? 2 : 0;
}

// Whether the section has a place of its own in its output section, and what it is.
inline const Merged &mergedOf(Ctx &ctx, const ObjFile &f, const Sec &s) {
  return *ctx.mergedSecs[f.merges[s.relOff].parent];
}
inline bool hasPlace(Ctx &ctx, const ObjFile &f, u32 i) {
  const Sec &s = f.secs[i];
  if ((f.state[i].load(relaxed) & (Live | Folded)) != Live || s.flags & SEh)
    return false;
  return !(s.flags & SPieces) || mergedOf(ctx, f, s).leader == &s;
}
inline u64 placedSize(Ctx &ctx, const ObjFile &f, const Sec &s) {
  if (unlikely(s.size == UINT32_MAX))
    return ctx.largeSizes.find(&s)->second;
  return s.flags & SPieces ? mergedOf(ctx, f, s).size : s.size;
}
inline Sec *keptOf(Ctx &ctx, Sec *s) {
  return unlikely((ctx.objs[s->file]->stateOf(s) & (Live | Folded)) == (Live | Folded)) ? ctx.folded[s->relOff].kept
                                                                                        : s;
}
inline u64 offsetOf(Ctx &ctx, const Sec &sec) {
  const Sec *s = keptOf(ctx, (Sec *)&sec);
  return ctx.objs[s->file]->secOff[ctx.objs[s->file]->indexOf(s)];
}
u64 offsetOf(Ctx &ctx, const LinkerSym &s);
inline u64 fileOffset(Ctx &ctx, const Merged &m) {
  return ctx.outs[ctx.outOfClass[m.leader->osec]].off + offsetOf(ctx, *m.leader);
}

inline const ObjFile &fileOfIfunc(Ctx &ctx, const Ifunc &i) {
  return i.id ? *ctx.objs[ctx.symDef[i.id].file] : *ctx.liveObjs[i.local.file];
}
inline string_view nameOfIfunc(Ctx &ctx, const Ifunc &i) {
  return i.id ? symName(ctx, i.id) : rawName(ctx, fileOfIfunc(ctx, i), i.local.sym);
}

inline const Slots &slotsOf(Ctx &ctx, u32 id) { return ctx.slots[ctx.slotsOfSym[id]]; }
LocalNeed *findLocalNeed(Ctx &ctx, LocalSym local); // or null
inline const Slots &slotsOf(Ctx &ctx, const ObjFile &f, u32 sym) {
  if (sym >= f.firstGlobal)
    return slotsOf(ctx, f.symId[sym - f.firstGlobal]);
  LocalNeed *need = findLocalNeed(ctx, {f.pos, sym});
  return need ? need->slots : ctx.slots[0];
}
u64 sizeOf(Ctx &ctx, const ObjFile &f, u32 sym); // 0 if the address is a PLT entry
u32 gotRelType(Ctx &ctx, const GotEntry &g);     // of its dynamic relocation, or 0

// S + A for the value sva of its symbol in symVA or localVA.
inline u64 targetVA(Ctx &ctx, const ObjFile &f, const Rela &r, u64 sva) {
  if (sva & slowVA) {
    if (r.sym >= f.firstGlobal || f.syms[r.sym].type() == STT_GNU_IFUNC) {
      u32 slot = ctx.arch->usesPlt(r.type) ? slotsOf(ctx, f, r.sym).plt : 0;
      return (slot ? pltEntryVA(ctx, slot) : addressOf(sva)) + r.addend;
    }
    const Sec &s = f.secs[f.secOf(f.syms[r.sym])];
    u64 off = f.syms[r.sym].value + r.addend;
    if (off < s.size)
      return ctx.outs[ctx.outOfClass[s.osec]].addr + mergedOffset(ctx, f, s, off);
    if (off > s.size)
      diag(ctx, {f.pos, u64((const u8 *)&r - f.data)},
           f.place(&s) + ": offset " + hex(off) + " is outside the section");
    return r.addend; // as lld
  }
  return addressOf(sva) + r.addend;
}
inline u64 gotVA(Ctx &ctx, const ObjFile &f, u32 sym, GotUse use) {
  u32 slot = slotsOf(ctx, f, sym).got[use];
  if (unlikely(!slot))
    fatal(ctx, f.name() + ": the scan has missed a GOT entry for " + symbolName(ctx, f, sym));
  return gotEntryVA(ctx, slot);
}
// loc: the place of the relocation in the output
[[gnu::cold]] void rangeError(Ctx &ctx, const ObjFile &f, const Sec &s, const Rela &r, const u8 *loc, i64 v, i64 min,
                              u64 max);
inline u32 symtabIndex(Ctx &ctx, const ObjFile &f, u32 sym) { // with copyRelocs
  return sym < f.firstGlobal ? f.localIndex[sym] : ctx.symIndex[f.symId[sym - f.firstGlobal]];
}
inline string_view nameInSymtab(Ctx &ctx, u32 id) { // with -r, foo@v remains
  return ctx.arg.relocatable ? fullName(ctx, id) : symName(ctx, id);
}
std::vector<u32> membersInOutput(Ctx &ctx, const ObjFile &f, const Sec &group); // section header indices
[[gnu::always_inline]] inline SymtabPart symtabPart(Ctx &ctx, u32 id) {
  u32 st = ctx.symState[id];
  if (!(st & UsedInObj))
    return NotInSymtab;
  if ((st & KindMask) == KDefined) {
    if (Sec *s = ctx.symSec[id]; s && s->flags & SPieces) {
      const ObjFile &f = *ctx.objs[s->file];
      const Merge &m = f.merges[s->relOff];
      if (!(m.hash[pieceAt(m, elfSym(ctx, id).value)].load(relaxed) & 1))
        return NotInSymtab;
    }
  } else if (ctx.arg.gcSections && !(ctx.symFlags[id].load(relaxed) & Marked))
    return NotInSymtab;
  return isLocalized(st) && !ctx.arg.relocatable ? Localized : Global;
}

// For ScriptSections.cpp
int priority(string_view name);
i64 ctorsPriority(const ObjFile &f, string_view name);
u32 rankOf(Ctx &ctx, OutSec &o);
bool precedes(const OutSec &a, const OutSec &b); // by rank
u32 phdrFlags(const OutSec &o);                  // PF_*
void extend(Ctx &ctx, OutPhdr &p, int out);      // by an output section
u64 loadStart(Ctx &ctx, const OutPhdr &load, u64 dot);
void placeSynthetics(Ctx &ctx);               // sets their addresses
std::vector<Merge *> mergesInOrder(Ctx &ctx); // with descriptions

bool isCanonical(Ctx &ctx, const ObjFile &f, u32 sym); // the address of an ifunc is its PLT entry
inline u8 placedAlign(Ctx &ctx, const ObjFile &f, const Sec &s) {
  return s.flags & SPieces ? mergedOf(ctx, f, s).p2align : s.p2align;
}

// MergeSections.cpp
void mergeSections(Ctx &ctx);

// OutputSections.cpp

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
Slots &addSlots(Ctx &ctx, u32 id);
constexpr u32 verdefSize = sizeof(Elf64_Verdef) + sizeof(Elf64_Verdaux); // of an entry of .gnu.version_d

// EhFrame.cpp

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
// PT_PHDR and the addresses keep the space for the program headers.
void removeEmptyLoads(Ctx &ctx);
void assignFileOffsets(Ctx &ctx);
// Reports output sections that overlap.
void checkSections(Ctx &ctx);
// Stops if addresses are too large for this linker.
void checkSupported(Ctx &ctx);

// RelativeRelocs.cpp

// Finds all relative relocations.
void collectRelative(Ctx &ctx);
// Puts them in the order of the addresses.
void orderRelative(Ctx &ctx);
// Computes .relr.dyn. Returns whether its size has changed.
bool encodeRelr(Ctx &ctx);

// SyntheticSections.cpp
void createSyntheticSections(Ctx &ctx);
// Adds those that are needed to the output sections.
void addSyntheticSections(Ctx &ctx, u64 ehFrameSize);
// Sets sh_link and sh_info.
void linkSyntheticSections(Ctx &ctx);
void computeDynamic(Ctx &ctx);
} // namespace yauld
