//===- AArch64ErrataFix.cpp - Workaround for a Cortex-A53 erratum ---------===//

// --fix-cortex-a53-843419. A Cortex-A53 may compute a wrong address for these instructions if the adrp is at the offset
// 0xff8 or 0xffc of a 4 KiB page:
//   adrp xN, ...
//   a load or store that does not write to xN
//   optionally an instruction that is not a branch
//   ldr/str ..., [xN, #imm]
// The last one moves to a patch, and a branch to the patch takes its place. A patch is a section of its own among those
// of the thunks. (lld: AArch64ErrataFix.cpp)

#include "Arch.h"
#include "Layout.h"
#include "LinkerScript.h"
#include "Relocations.h"
#include "Thunks.h"
#include <algorithm>

using namespace yauld;

// Instructions, by the encodings of Armv8.0. The bits of opcodes are those of the Arm ARM, C4.1.

static bool matches(u32 insn, u32 mask, u32 bits) { return (insn & mask) == bits; }
// The register that a load writes to and a store reads
static u32 dataRegister(u32 insn) { return insn & 0x1f; }
static u32 baseRegister(u32 insn) { return insn >> 5 & 0x1f; }

static string upperHex(u64 value) {
  char digits[17];
  snprintf(digits, sizeof digits, "%lX", value);
  return digits;
}

static bool isAdrp(u32 insn) { return matches(insn, 0x9f000000, 0x90000000); }

static bool isBranch(u32 insn) {
  return matches(insn, 0xfe000000, 0xd6000000) || // to a register
         matches(insn, 0xfe000000, 0x54000000) || // conditional
         matches(insn, 0x7c000000, 0x14000000) || // b, bl
         matches(insn, 0x7c000000, 0x34000000);   // cbz, tbz
}

// st1 of several registers, or of one element
static bool isSt1Multiple(u32 insn) {
  const u32 opcode = insn & 0xf000;
  return opcode == 0x2000 || opcode == 0x6000 || opcode == 0x7000 || opcode == 0xa000;
}
static bool isSt1Single(u32 insn) {
  const u32 opcode = insn & 0x40e000;
  return opcode == 0 || opcode == 0x4000 || opcode == 0x8000;
}
static bool isSt1PostIndexed(u32 insn) {
  return (matches(insn, 0xbfe00000, 0x0c800000) && isSt1Multiple(insn)) ||
         (matches(insn, 0xbfe00000, 0x0d800000) && isSt1Single(insn));
}
static bool isSt1(u32 insn) {
  return (matches(insn, 0xbfff0000, 0x0c000000) && isSt1Multiple(insn)) ||
         (matches(insn, 0xbfff0000, 0x0d000000) && isSt1Single(insn)) || isSt1PostIndexed(insn);
}

static bool isExclusive(u32 insn) { return matches(insn, 0x3f000000, 0x08000000); }
static bool isExclusiveLoad(u32 insn) { return matches(insn, 0x3f400000, 0x08400000); }
static bool isLoadLiteral(u32 insn) { return matches(insn, 0x3b000000, 0x18000000); }

// Stores of a pair of registers
static bool isStnp(u32 insn) { return matches(insn, 0x3bc00000, 0x28000000); }
static bool isStpPostIndexed(u32 insn) { return matches(insn, 0x3bc00000, 0x28800000); }
static bool isStpOffset(u32 insn) { return matches(insn, 0x3bc00000, 0x29000000); }
static bool isStpPreIndexed(u32 insn) { return matches(insn, 0x3bc00000, 0x29800000); }

// Loads and stores of one register, by the kind of the offset
static bool isPostIndexed(u32 insn) { return matches(insn, 0x3b200c00, 0x38000400); }
static bool isPreIndexed(u32 insn) { return matches(insn, 0x3b200c00, 0x38000c00); }
static bool isUnsignedOffset(u32 insn) { return matches(insn, 0x3b000000, 0x39000000); }
static bool isSingleRegister(u32 insn) {
  return matches(insn, 0x3b000c00, 0x38000000) || // unscaled immediate
         matches(insn, 0x3b200c00, 0x38000800) || // unprivileged
         matches(insn, 0x3b200c00, 0x38200800) || // register
         isPostIndexed(insn) || isPreIndexed(insn) || isUnsignedOffset(insn);
}

static bool isLoad(u32 insn) {
  if (isExclusiveLoad(insn) || isLoadLiteral(insn))
    return true;
  if (!isSingleRegister(insn))
    return false;
  const u32 size = insn >> 30;
  const bool isVector = insn >> 26 & 1;
  const u32 opc = insn >> 22 & 3;
  const bool isStoreOfQ = size == 0 && isVector && opc == 2;
  const bool isPrefetch = size == 3 && !isVector && opc == 2;
  return opc != 0 && !isStoreOfQ && !isPrefetch;
}

static bool writesTo(u32 insn, u32 reg) {
  const bool hasWriteback = isPreIndexed(insn) || isPostIndexed(insn) || isStpPreIndexed(insn) ||
                            isStpPostIndexed(insn) || isSt1PostIndexed(insn);
  return (isLoad(insn) && dataRegister(insn) == reg) || (hasWriteback && baseRegister(insn) == reg);
}

// lld: is843419ErratumSequence
static bool isErratumSequence(u32 adrp, u32 second, u32 last) {
  if (!isAdrp(adrp))
    return false;
  const u32 reg = dataRegister(adrp);
  const bool isLoadOrStore = isExclusive(second) || isLoadLiteral(second) || isSingleRegister(second) ||
                             isStpPostIndexed(second) || isStpOffset(second) || isStpPreIndexed(second) ||
                             isStnp(second) || isSt1(second);
  return isLoadOrStore && !writesTo(second, reg) && isUnsignedOffset(last) && baseRegister(last) == reg;
}

// Looks at the next place at or after `offset` for an adrp, in the code of a section that starts at `va`, and moves
// `offset` past it. Returns the offset of the instruction to patch, or 0. (lld: scanCortexA53Errata843419)
static u64 findErratum(const u8 *contents, u64 va, u64 &offset, u64 end) {
  constexpr u64 pageSize = 4096;
  constexpr u64 firstPageOffset = pageSize - 8;
  const u64 pageOffset = (va + offset) % pageSize;
  if (pageOffset < firstPageOffset)
    offset += firstPageOffset - pageOffset;
  if (offset >= end || end - offset < 12) {
    offset = end;
    return 0;
  }

  const u64 adrpOffset = offset;
  auto insnAt = [&](u32 index) { return read<u32>(contents + adrpOffset + index * 4); };
  const bool hasFourth = end - adrpOffset > 12;
  offset += (va + adrpOffset) % pageSize == firstPageOffset ? 4 : pageSize - 4;
  if (isErratumSequence(insnAt(0), insnAt(1), insnAt(2)))
    return adrpOffset + 8;
  if (hasFourth && !isBranch(insnAt(2)) && isErratumSequence(insnAt(0), insnAt(1), insnAt(3)))
    return adrpOffset + 12;
  return 0;
}

// Finds out which parts of the sections are code, from the mapping symbols $x and $d. (lld:
// AArch64Err843419Patcher::init)
void ThunkCreator::readMappingSymbols() {
  std::vector<std::vector<MappingSym>> folded(ctx.liveObjs.size);
  mappingSyms.resize(ctx.liveObjs.size);
  parallelFor(ctx, ctx.liveObjs.size, [&](size_t pos) {
    const ObjFile &file = *ctx.liveObjs[pos];
    if (!file.isObject())
      return;
    for (u32 i = 1; i < file.firstGlobal; ++i) {
      const ElfSym &sym = file.syms[i];
      const u32 secIndex = file.secOf(sym);
      if (secIndex < firstSec || !(file.state[secIndex].load(relaxed) & Live))
        continue;
      MappingSym::Kind kind = MappingSym::Section;
      if (sym.type() != STT_SECTION) {
        const char *name = file.strtab + sym.name;
        const bool isMapping = name[0] == '$' && (name[1] == 'x' || name[1] == 'd') && (!name[2] || name[2] == '.');
        if (!isMapping || !(file.secs[secIndex].flags & SExec))
          continue;
        kind = name[1] == 'x' ? MappingSym::Code : MappingSym::Data;
      }
      const Sec *kept = keptOf(ctx, &file.secs[secIndex]);
      const bool isFolded = kept != &file.secs[secIndex];
      (isFolded ? folded : mappingSyms)[pos].push_back({kept, sym.value, kind});
    }
  });
  // The symbols of folded sections are those of the kept ones by now.
  for (const std::vector<MappingSym> &list : folded)
    for (const MappingSym &sym : list)
      mappingSyms[ctx.objs[sym.sec->file]->pos].push_back(sym);
  parallelFor(ctx, mappingSyms.size(), [&](size_t pos) {
    std::stable_sort(mappingSyms[pos].begin(), mappingSyms[pos].end(), [](const MappingSym &a, const MappingSym &b) {
      return std::pair(a.sec, a.value) < std::pair(b.sec, b.value);
    });
  });
}

// Finds the instructions to patch in a part, and on the first call also the sections that need a symbol.
void ThunkCreator::scanForErrata(const Part &part, bool isFirst, std::vector<ErratumSite> &sites) const {
  const ObjFile &file = *part.run.file;
  const bool isOfLinker = !(file.shdrs || file.isBinary);
  if (isOfLinker)
    return;
  const std::vector<MappingSym> &syms = mappingSyms[file.pos];
  forEachSection(ctx, *part.range->out, part.run, [&](u32 secIndex) {
    const Sec &sec = file.secs[secIndex];
    if (sec.flags & SPieces)
      return;
    const auto isBefore = [](const MappingSym &sym, const Sec *sec) { return sym.sec < sec; };
    auto sym = std::lower_bound(syms.begin(), syms.end(), &sec, isBefore);
    const auto end = std::lower_bound(sym, syms.end(), &sec + 1, isBefore);
    const bool hasSectionSym =
        std::any_of(sym, end, [](const MappingSym &sym) { return sym.kind == MappingSym::Section; });
    if (isFirst && !hasSectionSym)
      sites.push_back({ErratumSite::NoSectionSym, secIndex, 0, 0});
    if (sec.flags & SNobits)
      return;

    const u8 *contents = file.data + sec.off;
    const u64 va = part.range->out->addr + file.secOff[secIndex];
    while (sym != end) {
      if (sym->kind != MappingSym::Code) {
        ++sym;
        continue;
      }
      u64 offset = sym->value;
      sym = std::find_if(sym, end, [](const MappingSym &sym) { return sym.kind == MappingSym::Data; });
      const u64 codeEnd = sym == end ? sec.size : std::min(sym->value, u64(sec.size));
      while (offset < codeEnd) {
        const u64 start = offset;
        if (const u64 patchee = findErratum(contents, va, offset, codeEnd))
          sites.push_back({ErratumSite::Sequence, secIndex, start, patchee});
      }
    }
  });
}

// Makes a patch for the instruction at an offset unless it has one. (lld: implementPatch)
ThunkSection *ThunkCreator::createPatch(const Part &part, u32 secIndex, u64 start, u64 offset) {
  const ObjFile &file = *part.run.file;
  const Sec &sec = file.secs[secIndex];
  const u64 va = part.range->out->addr + file.secOff[secIndex];
  if (patched.contains({&sec, offset, 0}))
    return nullptr;

  // The relocation of the instruction goes to the patch.
  const std::span<const Rela> rels(file.rels(&sec), sec.numRel);
  const auto rel = std::find_if(rels.begin(), rels.end(),
                                [&](const Rela &rel) { return rel.offset == offset && rel.type != R_AARCH64_NONE; });
  if (rel != rels.end()) {
    // An adrp that initial-exec TLS had relaxed is not one any more.
    const bool isTlsIe =
        rel->type == R_AARCH64_TLSIE_ADR_GOTTPREL_PAGE21 || rel->type == R_AARCH64_TLSIE_LD64_GOTTPREL_LO12_NC;
    if (rel->type == R_AARCH64_JUMP26 || (isTlsIe && !ctx.arg.shared && !targetOf(ctx, file, rel->sym).preempt))
      return nullptr;
  }
  log(ctx, "detected cortex-a53-843419 erratum sequence starting at " + upperHex(va + start) + " in unpatched output.");

  Patch &patch = *patches.emplace_back(new Patch{});
  patch.file = &file;
  patch.sec = secIndex;
  patch.offset = offset;
  patch.rel = rel - rels.begin();
  // Without a relocation, the branch to the patch follows all others.
  if (rel == rels.end())
    patch.rel += numAddedRels[&sec]++;
  patch.name = "__CortexA53843419_" + upperHex(va + offset);
  patch.thunk.kind = Thunk::ErratumPatch;
  patch.thunk.patch = &patch;
  patched.insert({&sec, offset, 0});

  ThunkSection &section = *sections.emplace_back(new ThunkSection{part.range->out, 0, pass}).get();
  addThunk(section, patch.thunk);
  assignOffsets(section);
  return &section;
}

// Puts the patches of a range after its code or, if that is longer than a branch reaches, in distances like those of
// thunks. (lld: AArch64Err843419Patcher::insertPatches)
void ThunkCreator::placePatches(const Range &range, std::span<ThunkSection *const> added) {
  const RunRef *runs = ctx.classRuns[range.out->cls].begin() + range.in->first;
  const u64 spacing = ctx.arch->thunkSpacing;
  u64 previousLimit = runs[0].file->secOff[runs[0].first];
  u64 upperBound = previousLimit + spacing;
  auto next = added.begin();
  auto offsetOfPatchee = [&](const ThunkSection *section) {
    const Patch &patch = *section->thunks[0]->patch;
    return patch.file->secOff[patch.sec] + patch.offset;
  };
  for (const RunRef &run : std::span(runs, range.in->num))
    forEachSection(ctx, *range.out, run, [&](u32 i) {
      const u64 limit = run.file->secOff[i] + placedSize(ctx, *run.file, run.file->secs[i]);
      if (limit > upperBound) {
        for (; next != added.end() && offsetOfPatchee(*next) < previousLimit; ++next)
          (*next)->startOffset = previousLimit;
        upperBound = previousLimit + spacing;
      }
      previousLimit = limit;
    });
  for (; next != added.end(); ++next)
    (*next)->startOffset = previousLimit;
}

// Whether the branches to the patches and back are in range. lld makes thunks for them if they are not.
void ThunkCreator::checkPatches() {
  for (const std::unique_ptr<Patch> &patch : patches) {
    const Thunk &thunk = patch->thunk;
    const u64 patchee = thunk.section->out->addr + patch->file->secOff[patch->sec] + patch->offset;
    const u64 start = addressOfThunk(thunk);
    const u64 reach = ctx.arch->branchRange(R_AARCH64_JUMP26);
    if (!isInRange(reach, patchee, start) || !isInRange(reach, start + 4, patchee + 4))
      unsupported(ctx, "a patch for Cortex-A53 erratum 843419 that is out of the range of a branch, " + patch->name);
  }
}

bool ThunkCreator::patchErrata() {
  const bool isFirst = mappingSyms.empty();
  if (isFirst)
    readMappingSymbols();
  checkPatches();

  std::vector<std::vector<ErratumSite>> sites(parts.size());
  parallelFor(ctx, parts.size(), [&](size_t i) { scanForErrata(parts[i], isFirst, sites[i]); });
  std::vector<std::vector<ThunkSection *>> added(ranges.size());
  for (size_t i = 0; i < parts.size(); ++i)
    for (const ErratumSite &site : sites[i]) {
      if (site.kind == ErratumSite::NoSectionSym)
        syms.push_back({nullptr, ThunkSym::Section, parts[i].run.file, site.sec});
      else if (ThunkSection *section = createPatch(parts[i], site.sec, site.start, site.patchee))
        added[parts[i].range - ranges.data()].push_back(section);
    }

  bool isChanged = false;
  for (size_t i = 0; i < ranges.size(); ++i)
    if (!added[i].empty()) {
      placePatches(ranges[i], added[i]);
      isChanged = true;
    }
  insertSections(added);
  resizeSymtab();
  return isChanged;
}

// Writes the instruction that the branch to the patch replaces, and a branch back.
void ThunkCreator::write(const Patch &patch, u8 *at) {
  const ObjFile &file = *patch.file;
  const Sec &sec = file.secs[patch.sec];
  const u64 start = addressOfThunk(patch.thunk);
  yauld::write<u32>(at, read<u32>(file.data + sec.off + patch.offset));
  if (patch.rel < sec.numRel) {
    Rela rel = file.rels(&sec)[patch.rel];
    rel.offset = 0;
    ctx.arch->relocate(ctx, file, sec, &rel, &rel + 1, at, start);
  }
  constexpr u32 branch = 0x14000000;
  const u64 patchee = patch.thunk.section->out->addr + file.secOff[patch.sec] + patch.offset;
  const u64 distance = patchee + 4 - (start + 4);
  yauld::write<u32>(at + 4, branch | (distance >> 2 & 0x3ffffff));
}
