//===- Thunks.cpp - Range extension thunks --------------------------------===//

// A branch whose destination is out of range goes to a thunk, a small piece of code that goes on to the destination.
// Thunks move other code, which may put more branches out of range, hence the passes. The relocations of the input stay
// as they are; ObjFile::redirects has those that go to a thunk. The order of all steps is that of lld, because it
// decides where thunks are. (lld: ThunkCreator, AArch64Thunk)

#include "Thunks.h"
#include "Arch/ARM.h"
#include "LinkerScript.h"
#include "OutputSections.h"
#include "Relocations.h"
#include "Resolve.h"
#include <algorithm>

using namespace yauld;

static bool fitsBranch(i64 distance) { return -(1ll << 27) <= distance && distance < 1ll << 27; }

static u64 valueOf(Ctx &ctx, const Destination &destination) {
  const ObjFile &file = *destination.file;
  const bool isLocal = destination.sym < file.firstGlobal;
  const u32 id = isLocal ? 0 : file.symId[destination.sym - file.firstGlobal];
  const u64 value = isLocal ? file.localVA[destination.sym] : ctx.symVA[id];
  if (likely(!ctx.hasOldValues) || value & (slowVA | pcOnlyVA))
    return value;

  const ElfSym &sym = isLocal ? file.syms[destination.sym] : elfSym(ctx, id);
  const Sec &sec = isLocal ? file.secs[file.secOf(sym)] : *ctx.symSec[id];
  const ObjFile &definer = *ctx.objs[sec.file];
  // The value of a common symbol is its alignment.
  const u64 offset = &definer == ctx.commonFile ? 0 : sym.value;
  return symVAOf(outOf(ctx, sec.osec)->addr + offsetInOutput(ctx, definer, sec, offset));
}

// Returns the PLT entry that calls of the symbol go to, or 0.
static u32 pltSlotOf(Ctx &ctx, const Destination &destination) {
  const ObjFile &file = *destination.file;
  const bool isLocal = destination.sym < file.firstGlobal;
  if (isLocal && file.syms[destination.sym].type() != STT_GNU_IFUNC)
    return 0;
  return slotsOf(ctx, file, destination.sym).plt;
}

// lld: Thunk::getDestVA
static u64 destinationVA(Ctx &ctx, const Destination &destination) {
  if (const u32 slot = pltSlotOf(ctx, destination))
    return pltEntryVA(ctx, slot) + (ctx.arch->machine == EM_ARM && hasThumbPlt(ctx));
  const Rela rel{0, /*type=*/0, destination.sym, destination.addend};
  return targetVA(ctx, *destination.file, rel, valueOf(ctx, destination));
}

// Whether a branch to the symbol goes to the next instruction, because it has no address
static bool isUndefined(Ctx &ctx, const Destination &destination) {
  const Target target = targetOf(ctx, *destination.file, destination.sym);
  return target.undef || (target.id && kindOf(ctx, target.id) == KShared);
}

namespace {
// The branches of a target, for templates, so that no virtual call is needed for each relocation

struct AArch64Branches {
  // Whether branches with the same destination can have the same thunk
  static constexpr bool canShare = true;
  static bool isBranch(u32 type) {
    return type == R_AARCH64_CALL26 || type == R_AARCH64_JUMP26 || type == R_AARCH64_PLT32;
  }
  // What the addend of a branch to the symbol itself makes up for
  static u32 pcBias(u32 type) { return 0; }
  static bool reaches(u32 type, u64 reach, u64 src, u64 dst) { return isInRange(reach, src, dst); }
  static bool canGoTo(Ctx &ctx, u32 type, const Thunk &thunk) { return true; }
  // The address that branches to the thunk go to
  static u64 entryOf(const Thunk &thunk, u64 address) { return address; }

  // lld: AArch64::needsThunk
  [[gnu::always_inline]] static bool needsThunk(Ctx &ctx, u32 type, u64 reach, u64 src,
                                                const Destination &destination) {
    const u64 value = valueOf(ctx, destination);
    if (likely(!(value & (slowVA | pcOnlyVA))))
      return !isInRange(reach, src, value + destination.addend);
    if (!pltSlotOf(ctx, destination) && isUndefined(ctx, destination))
      return false;
    return !isInRange(reach, src, destinationVA(ctx, destination));
  }
};

struct ARMBranches {
  static constexpr bool canShare = false; // Those of different types can need different thunks.
  static bool isBranch(u32 type) {
    return isThumbBranch(type) || type == R_ARM_CALL || type == R_ARM_JUMP24 || type == R_ARM_PLT32 ||
           type == R_ARM_PC24;
  }
  static u32 pcBias(u32 type) { return pcBiasOf(type); }

  // lld: ARM::inBranchRange
  static bool reaches(u32 type, u64 reach, u64 src, u64 dst) {
    // blx from Thumb code to ARM code is relative to its address rounded down to a multiple of 4.
    src &= dst & 1 ? ~0ull : ~3ull;
    const i64 distance = i32((dst & ~1ull) - pcBias(type) - src);
    return -i64(reach) <= distance && distance < i64(reach);
  }
  static bool canGoTo(Ctx &ctx, u32 type, const Thunk &thunk) {
    return !needsInterworking(ctx, type, thunk.armCode->isThumb(), /*isFunction=*/true);
  }
  static u64 entryOf(const Thunk &thunk, u64 address) { return address + thunk.armCode->isThumb(); }

  // lld: ARM::needsThunk
  static bool needsThunk(Ctx &ctx, u32 type, u64 reach, u64 src, const Destination &destination) {
    const bool usesPlt = pltSlotOf(ctx, destination);
    if (!usesPlt && isUndefined(ctx, destination))
      return false;
    const u64 dst = destinationVA(ctx, destination);
    const bool isFunction = usesPlt || isArmFunction(ctx, *destination.file, destination.sym);
    return needsInterworking(ctx, type, dst, isFunction) || !reaches(type, reach, src, dst);
  }
};
} // namespace

// Whether a linker script or an option assigns the address, so that it can move by any distance
static bool isAssigned(Ctx &ctx, const Destination &destination) {
  const ObjFile &file = *destination.file;
  return destination.sym >= file.firstGlobal && !ctx.symDef[file.symId[destination.sym - file.firstGlobal]].file;
}

u32 ThunkCreator::Key::hash() const {
  constexpr u64 factor = 0x9e3779b97f4a7c15;
  const u64 hash = (u64(base) * factor ^ value) * factor ^ u64(addend);
  return hash * factor >> 20;
}

// Thunks

u64 ThunkCreator::startOf(const ThunkSection &section) const {
  return section.out->addr + (section.index ? ctx.thunkFile->secOff[section.index] : section.startOffset);
}

ThunkCreator::Key ThunkCreator::keyOf(const Destination &destination) {
  const ObjFile &file = *destination.file;
  const bool isLocal = destination.sym < file.firstGlobal;
  const Target target = targetOf(ctx, file, destination.sym);
  const void *symbol = isLocal ? (const void *)&file.syms[destination.sym] : &ctx.symDef[target.id];
  const Key ofSymbol{symbol, 0, destination.addend};
  if (target.undef || target.absolute || pltSlotOf(ctx, destination))
    return ofSymbol;

  if (isLocal) {
    const ElfSym &sym = file.syms[destination.sym];
    return {keptOf(ctx, &file.secs[file.secOf(sym)]), sym.value, destination.addend};
  }
  const SymDef &def = ctx.symDef[target.id];
  if (def.file && ctx.symSec[target.id])
    return {keptOf(ctx, ctx.symSec[target.id]), elfSym(ctx, target.id).value, destination.addend};
  if (!def.file && ctx.linkerSyms[def.sym].cls >= 0) {
    const LinkerSym &sym = ctx.linkerSyms[def.sym];
    return {&ctx.outOfClass[sym.cls], offsetOf(ctx, sym), destination.addend};
  }
  return ofSymbol;
}

// Whether an indirect branch may go to the destination (lld: isAArch64BTILandingPad)
bool ThunkCreator::isLandingPad(const Destination &destination) {
  const Target target = targetOf(ctx, *destination.file, destination.sym);
  if (target.undef || target.absolute || pltSlotOf(ctx, destination))
    return true;
  // All other places have to take care of it themselves.
  if (target.id && !(ctx.symDef[target.id].file && ctx.symSec[target.id]))
    return true;

  const Key key = keyOf(destination);
  const Sec &sec = *(const Sec *)key.base;
  const u64 offset = key.value + key.addend;
  if (sec.flags & (SPieces | SEh | SNobits) || offset >= sec.size || sec.size - offset < 4)
    return true;
  switch (read<u32>(ctx.objs[sec.file]->data + sec.off + offset)) {
  case 0xd503233f: // paciasp
  case 0xd503237f: // pacibsp
  case 0xd503245f: // bti c
  case 0xd503249f: // bti j
  case 0xd50324df: // bti jc
    return true;
  default:
    return false;
  }
}

bool ThunkCreator::isShortArm(Thunk &thunk) {
  const ARMLongThunk &code = *thunk.armCode;
  const u64 destination = destinationVA(ctx, thunk.destination);
  const u32 type = code.shortBranch;
  const bool isSameSet = bool(destination & 1) == code.isThumb();
  thunk.mayBeShort = type && isSameSet &&
                     ARMBranches::reaches(type, ctx.arch->branchRange(type), addressOfThunk(thunk), destination);
  if (!thunk.mayBeShort && code.hasAddress()) {
    if (code.isThumb() && code.words.size() > 1)
      addSymbol(thunk, ThunkSym::ArmCode);
    addSymbol(thunk, ThunkSym::Data);
  }
  return thunk.mayBeShort;
}

// Decides whether one instruction is enough. This depends on the present addresses. (lld: getMayUseShortThunk)
bool ThunkCreator::isShort(Thunk &thunk) {
  if (!thunk.mayBeShort)
    return false;
  if (thunk.kind == Thunk::ARMLong)
    return isShortArm(thunk);
  const u64 distance = destinationVA(ctx, thunk.destination) - addressOfThunk(thunk);
  if (thunk.kind == Thunk::LandingPad) {
    // The destination follows if this is the last thunk of the section. Its address may be from before this section
    // had a size.
    thunk.mayBeShort = distance + thunk.offset == 0 || distance <= 4;
    return thunk.mayBeShort;
  }
  thunk.mayBeShort = fitsBranch(distance);
  if (!thunk.mayBeShort && thunk.kind == Thunk::AbsLong) {
    addSymbol(thunk, ThunkSym::Data);
    thunk.p2align = 3; // for the address in the thunk
  }
  return thunk.mayBeShort;
}

u32 ThunkCreator::sizeOf(Thunk &thunk) {
  if (thunk.kind == Thunk::ErratumPatch)
    return 8;
  if (isShort(thunk))
    return 4;
  switch (thunk.kind) {
  case Thunk::AbsLong:
    return 16;
  case Thunk::AbsXOLong:
    return 20;
  case Thunk::Adrp:
    return 12;
  case Thunk::LandingPad:
  case Thunk::ErratumPatch:
    return 8;
  case Thunk::ARMLong:
    return thunk.armCode->size();
  }
}

string ThunkCreator::nameOf(const ThunkSym &sym) {
  const ARMLongThunk *armCode = sym.thunk->armCode;
  if (sym.kind == ThunkSym::Code)
    return !armCode ? "$x" : armCode->isThumb() ? "$t" : "$a";
  if (sym.kind == ThunkSym::ArmCode)
    return "$a";
  if (sym.kind == ThunkSym::Data)
    return "$d";
  if (sym.thunk->patch)
    return sym.thunk->patch->name;
  constexpr const char *prefixes[] = {"__AArch64AbsLongThunk_", "__AArch64AbsXOLongThunk_", "__AArch64ADRPThunk_",
                                      "__AArch64BTIThunk_"};
  const Destination &destination = sym.thunk->destination;
  const ObjFile &file = *destination.file;
  const string_view name = destination.sym < file.firstGlobal
                               ? rawName(ctx, file, destination.sym)
                               : symName(ctx, file.symId[destination.sym - file.firstGlobal]);
  return (armCode ? armCode->prefix : prefixes[sym.thunk->kind]) + str(name);
}

void ThunkCreator::addSymbol(Thunk &thunk, ThunkSym::Kind kind) {
  syms.push_back({&thunk, kind});
  namesSize += nameOf(syms.back()).size() + 1;
}

// lld: ThunkSection::addThunk
void ThunkCreator::addThunk(ThunkSection &section, Thunk &thunk) {
  thunk.section = &section;
  section.thunks.push_back(&thunk);
  addSymbol(thunk, ThunkSym::Function);
  thunk.sym = syms.size(); // The first symbol of the file is the null one.
  addSymbol(thunk, ThunkSym::Code);
  // Decide whether there are more symbols, which have to follow these.
  if (thunk.kind == Thunk::AbsLong || (thunk.armCode && thunk.armCode->hasAddress()))
    isShort(thunk);
}

// Returns a thunk that a branch in the output section reaches, or null.
template <class Branches>
Thunk *ThunkCreator::findThunk(const std::vector<Thunk *> &candidates, const OutSec &out, u32 type, u64 src) {
  const u64 reach = ctx.arch->branchRange(type);
  for (Thunk *thunk : candidates) {
    // Another section of an OVERLAY may not be in memory.
    const OutSec *thunkOut = thunk->section->out;
    if (thunkOut != &out && thunkOut->desc->inOverlay)
      continue;
    if (Branches::canGoTo(ctx, type, *thunk) &&
        Branches::reaches(type, reach, src, Branches::entryOf(*thunk, addressOfThunk(*thunk))))
      return thunk;
  }
  return nullptr;
}

// out: the output section of the branch
// type: that of its relocation
Thunk *ThunkCreator::createThunk(const OutSec &out, u32 type, const Destination &destination) {
  Thunk &thunk = *thunks.emplace_back(new Thunk{});
  thunk.destination = destination;
  if (ctx.arch->machine == EM_ARM) {
    const bool toThumb = destinationVA(ctx, destination) & 1;
    thunk.kind = Thunk::ARMLong;
    thunk.pcBias = pcBiasOf(type);
    thunk.armCode = &longThunkFor(ctx, type, toThumb, out, *destination.file, destination.sym);
    thunk.p2align = thunk.armCode->isThumb() ? 1 : 2;
  } else if (ctx.arg.pic || ctx.arg.picVeneer)
    thunk.kind = Thunk::Adrp;
  else
    thunk.kind = out.flags & SHF_AARCH64_PURECODE ? Thunk::AbsXOLong : Thunk::AbsLong;
  thunk.mayNeedLandingPad = ctx.features & GNU_PROPERTY_AARCH64_FEATURE_1_BTI && !isLandingPad(destination);

  const ObjFile &file = *destination.file;
  if (destination.sym >= file.firstGlobal)
    ctx.symFlags[file.symId[destination.sym - file.firstGlobal]].fetch_or(NeedLanding, relaxed);
  return &thunk;
}

// Long thunks end in an indirect branch, which has to go to a BTI instruction. (lld: addSyntheticLandingPads)
bool ThunkCreator::addLandingPads() {
  bool isChanged = false;
  for (const std::unique_ptr<Thunk> &thunk : thunks) {
    if (!thunk->mayNeedLandingPad || isShort(*thunk))
      continue;
    const Key key = keyOf(thunk->destination);
    Thunk *&landingPad = landingPadOf[key];
    if (!landingPad) {
      landingPad = landingPads.emplace_back(new Thunk{}).get();
      landingPad->kind = Thunk::LandingPad;
      landingPad->destination = thunk->destination;
      addThunk(*sectionBefore(*(const Sec *)key.base), *landingPad);
      isChanged = true;
    }
    thunk->landingPad = landingPad;
  }
  return isChanged;
}

// Sections of thunks

ThunkSection *ThunkCreator::createSection(Range &range, u64 offset) {
  ThunkSection *section = sections.emplace_back(new ThunkSection{range.out, offset, pass}).get();
  range.sections.push_back(section);
  if (ctx.arg.fixCortexA53Errata843419 && range.out->size > ctx.arch->thunkSpacing) {
    const RunRef *runs = ctx.classRuns[range.out->cls].begin() + range.in->first;
    section->takesPages = runs[range.in->num - 1].end - runs[0].file->secOff[runs[0].first] > 4096;
  }
  return section;
}

// Creates sections in distances that most branches reach. (lld: createInitialThunkSections)
void ThunkCreator::createInitialSections(Range &range) {
  if (!range.in->num)
    return;
  const u32 spacing = ctx.arch->thunkSpacing;
  const RunRef *runs = ctx.classRuns[range.out->cls].begin() + range.in->first;
  const u32 begin = runs[0].file->secOff[runs[0].first];
  const u32 end = runs[range.in->num - 1].end;
  // Put the last one near the end only if the code is not far longer than the distance.
  const u32 lastLowerBound = end - begin > u64(spacing) * 2 ? end - spacing : UINT32_MAX;

  u32 limit = begin;
  u32 previousLimit = begin;
  u32 upperBound = begin + spacing;
  bool isDone = false;
  for (const RunRef &run : std::span(runs, range.in->num)) {
    // Sections that end before both bounds only move the limit.
    if (run.end <= std::min(upperBound, lastLowerBound)) {
      limit = previousLimit = run.end;
      continue;
    }
    forEachSection(ctx, *range.out, run, [&](u32 i) {
      if (isDone)
        return;
      limit = run.file->secOff[i] + placedSize(ctx, *run.file, run.file->secs[i]);
      if (limit > upperBound) {
        createSection(range, previousLimit);
        upperBound = previousLimit + spacing;
      }
      if (limit > lastLowerBound)
        isDone = true;
      else
        previousLimit = limit;
    });
    if (isDone)
      break;
  }
  createSection(range, limit);
}

// Returns a section that the branch reaches. addend: that of its destination (lld: getISDThunkSec)
template <class Branches> ThunkSection *ThunkCreator::sectionInReach(const Need &need, i64 addend) {
  Range &range = *need.part->range;
  const ObjFile &file = *need.part->run.file;
  const Branch &branch = *need.branch;
  const Sec &sec = file.secs[branch.sec];
  const u64 src = need.src;
  const u64 reach = ctx.arch->branchRange(branch.type);
  auto reaches = [&](u64 dst) { return Branches::reaches(branch.type, reach, src, dst); };
  for (ThunkSection *section : range.sections) {
    const u64 start = startOf(*section);
    const u64 end = start + section->sizeInOutput();
    if (reaches(src > end - Branches::pcBias(branch.type) ? start : end))
      return section;
  }

  // Place a new one next to the input section.
  const u64 outAddr = range.out->addr;
  const u64 secOffset = file.secOff[branch.sec];
  u64 offset = secOffset;
  if (!reaches(outAddr + offset + addend)) {
    offset += sec.size;
    if (!reaches(outAddr + offset + addend))
      fatal(ctx, "InputSection too large for range extension thunk " +
                     placeOf(ctx, file, &sec, src - (outAddr << (secOffset % 64)))); // as in lld
  }
  return createSection(range, offset);
}

// Returns the section of thunks right before an input section. (lld: getISThunkSec)
ThunkSection *ThunkCreator::sectionBefore(const Sec &sec) {
  ThunkSection *&section = sectionsBefore[&sec];
  if (section)
    return section;
  const u64 offset = offsetOf(ctx, sec);
  const OutSec *out = outOf(ctx, sec.osec);
  const auto [first, end] = rangesOf[out];
  for (Range &range : std::span(ranges).subspan(first, end - first)) {
    if (!range.in->num)
      continue;
    const RunRef *runs = ctx.classRuns[out->cls].begin() + range.in->first;
    const RunRef &last = runs[range.in->num - 1];
    const u64 lastOffset = last.file->secOff[last.last];
    if (runs[0].file->secOff[runs[0].first] <= offset && offset <= lastOffset) {
      section = createSection(range, offset);
      section->takesPages = false;
      return section;
    }
  }
  unsupported(ctx, "a BTI landing pad for " + ctx.objs[sec.file]->place(&sec) + ", which is not in a section of code");
}

// Forward thunks come after the others, the one with the farthest destination first. Then more of them can be short.
// (lld: ThunkSection::sortByDestination)
void ThunkCreator::sortByDestination(ThunkSection &section) {
  const u64 start = startOf(section);
  std::vector<std::pair<u64, Thunk *>> keys;
  for (Thunk *thunk : section.thunks) {
    // lld includes the addend of the relocation here, which makes up for the pc on ARM.
    const u32 bias = thunk->armCode && !pltSlotOf(ctx, thunk->destination) ? thunk->pcBias : 0;
    keys.push_back({destinationVA(ctx, thunk->destination) - bias, thunk});
  }
  const auto forward =
      std::stable_partition(keys.begin(), keys.end(), [&](const auto &key) { return key.first <= start; });
  std::stable_sort(forward, keys.end(), [](const auto &a, const auto &b) { return a.first > b.first; });
  for (size_t i = 0; i < keys.size(); ++i)
    section.thunks[i] = keys[i].second;
}

// Returns whether the size or alignment has changed.
bool ThunkCreator::assignOffsets(ThunkSection &section) {
  bool isChanged = false;
  u64 offset = 0;
  for (Thunk *thunk : section.thunks) {
    if (thunk->p2align > section.p2align) {
      section.p2align = thunk->p2align;
      isChanged = true;
    }
    offset = alignTo(offset, 1ull << thunk->p2align);
    thunk->offset = offset;
    thunk->size = sizeOf(*thunk);
    offset += thunk->size;
  }
  isChanged |= offset != section.size;
  section.size = offset;
  if (isChanged)
    section.out->placedSize.reset();
  return isChanged;
}

constexpr string_view patchSectionName = ".text.patch";

// Copies the runs of a range to `runs`, with the new sections, which are in the order of their offsets, in between.
void ThunkCreator::insertInto(const Range &range, std::span<ThunkSection *const> added, Vec<RunRef> &runs) {
  size_t next = 0;
  auto insertNext = [&] {
    const u32 index = added[next++]->index;
    runs.push({ctx.thunkFile, 0, index, index});
  };
  // As in lld, a section of thunks comes before an input section at its offset, but after one of the linker.
  // A patch comes before both, but after other patches.
  auto isNextBefore = [&](const ObjFile &file, u32 secIndex) {
    if (next == added.size())
      return false;
    const u64 offset = file.secOff[secIndex];
    const bool isOfLinker = !(file.shdrs || file.isBinary) || file.secs[secIndex].flags & SPieces;
    const bool isPatch = &file == ctx.thunkFile && file.names[secIndex] == patchSectionName;
    const bool staysBefore = added[next]->isPatch() ? isPatch : isOfLinker;
    return added[next]->startOffset < offset || (added[next]->startOffset == offset && !staysBefore);
  };

  const Vec<RunRef> &old = ctx.classRuns[range.out->cls];
  for (const RunRef &run : std::span(old.begin() + range.in->first, range.in->num)) {
    if (next == added.size() || run.end < added[next]->startOffset) {
      runs.push(run);
      continue;
    }
    RunRef rest = run;
    u32 previous = 0;
    forEachSection(ctx, *range.out, run, [&](u32 i) {
      while (isNextBefore(*run.file, i)) {
        if (previous && rest.first != i) {
          RunRef part = rest;
          part.last = previous;
          part.summary = rest.summary = nullptr;
          runs.push(part);
          rest.first = i;
        }
        insertNext();
      }
      previous = i;
    });
    runs.push(rest);
  }
  while (next < added.size())
    insertNext();
}

// Moves the sections of Ctx::thunkFile to larger arrays, with `numAdded` more. Returns the index of the first new one.
static u32 growThunkFile(Ctx &ctx, u32 numAdded) {
  if (!ctx.thunkFile)
    ctx.thunkFile = addInternalObj(ctx, 0);
  ObjFile &file = *ctx.thunkFile;
  const u32 oldNumSecs = file.numSecs;
  file.numSecs += numAdded;
  auto grow = [&]<class T>(T *&array) {
    T *old = array;
    array = alloc<T>(file.numSecs);
    if (old)
      memcpy((void *)array, (const void *)old, oldNumSecs * sizeof(T));
  };
  grow(file.secs);
  grow(file.names);
  grow(file.state);
  grow(file.secOff);
  for (u32 i = firstSec; i < file.numSecs; ++i)
    file.state[i].store(Live, relaxed);
  return oldNumSecs;
}

// Gives the new sections with thunks a place among the input sections. The addresses stay until the caller assigns
// them. (lld: ThunkCreator::mergeThunks)
void ThunkCreator::insertNewSections() {
  std::vector<std::vector<ThunkSection *>> added(ranges.size());
  for (size_t i = 0; i < ranges.size(); ++i) {
    std::erase_if(ranges[i].sections, [](const ThunkSection *section) { return !section->size; });
    for (ThunkSection *section : ranges[i].sections)
      if (section->pass == pass)
        added[i].push_back(section);
    std::stable_sort(added[i].begin(), added[i].end(),
                     [](const ThunkSection *a, const ThunkSection *b) { return a->startOffset < b->startOffset; });
  }
  insertSections(added);
}

// added: by range, in the order of their offsets
void ThunkCreator::insertSections(const std::vector<std::vector<ThunkSection *>> &added) {
  u32 numAdded = 0;
  for (const std::vector<ThunkSection *> &list : added)
    numAdded += list.size();
  if (numAdded) {
    u32 index = growThunkFile(ctx, numAdded);
    ObjFile *file = ctx.thunkFile;
    for (const std::vector<ThunkSection *> &list : added)
      for (ThunkSection *section : list) {
        section->index = index;
        file->names[index] = section->isPatch() ? patchSectionName : ".text.thunk";
        file->secOff[index] = section->startOffset;
        Sec &sec = file->secs[index++];
        sec.file = file->id;
        sec.osec = section->out->cls;
        sec.flags = SAlloc | SExec;
        sec.type = SHT_PROGBITS;
      }

    for (auto [out, bounds] : rangesOf) {
      const auto [first, end] = bounds;
      if (std::all_of(added.begin() + first, added.begin() + end, [](const auto &list) { return list.empty(); }))
        continue;
      Vec<RunRef> runs;
      for (u32 i = first; i < end; ++i) {
        const u32 firstRun = runs.size;
        insertInto(ranges[i], added[i], runs);
        ranges[i].in->first = firstRun;
        ranges[i].in->num = runs.size - firstRun;
      }
      ctx.classRuns[out->cls] = runs;
      OutSec &changed = ctx.outs[ctx.outOfClass[out->cls]];
      changed.isMoved = true;
      changed.placedSize.reset();
    }
  }

  for (const std::unique_ptr<ThunkSection> &section : sections)
    if (section->index) {
      ctx.thunkFile->secs[section->index].size = section->sizeInOutput();
      ctx.thunkFile->secs[section->index].p2align = section->p2align;
    }
}

// Passes

void ThunkCreator::findRanges() {
  for (OutSec &out : ctx.outs) {
    if (!(out.flags & SHF_ALLOC) || !(out.flags & SHF_EXECINSTR))
      continue;
    const u32 first = ranges.size();
    forEachOf<InputDesc>(out.desc->commands, [&](InputDesc &in) { ranges.push_back({&out, &in, {}, {}}); });
    rangesOf[&out] = {first, ranges.size()};
  }
}

// A scan also finds the branches that are this close to their limit, so that passes that move code less need none.
constexpr u64 margin = 1 << 20;

// Whether code has moved so far since the last scan that other branches than those it found may need a thunk.
bool ThunkCreator::needsScan() {
  u64 growth = 0;
  for (const std::unique_ptr<ThunkSection> &section : sections)
    if (section->index)
      growth += section->size + section->out->align;
  // How far the sections move at least and at most. An output section grows by its thunks and their alignment.
  i64 least = 0;
  i64 most = 0;
  std::vector<u64> addrs;
  for (const OutSec &out : ctx.outs)
    addrs.push_back(out.flags & SHF_ALLOC ? out.addr : 0);
  if (!scannedAddrs.empty())
    for (size_t i = 0; i < addrs.size(); ++i) {
      const i64 move = addrs[i] - scannedAddrs[i];
      least = std::min(least, move);
      most = std::max(most, move);
    }
  // Assignments to `.` can move sections by any distance.
  if (!scannedAddrs.empty() && !ctx.script->hasDescriptions && most - least + growth - scannedGrowth <= margin)
    return false;
  scannedAddrs = std::move(addrs);
  scannedGrowth = growth;
  return true;
}

Destination ThunkCreator::destinationOf(const Redirect &redirect) const {
  return {ctx.objs[redirect.file], redirect.rela.sym, redirect.rela.addend};
}
template <class Branches> Destination ThunkCreator::destinationOf(const ObjFile &file, const Branch &branch) const {
  if (branch.thunk)
    return branch.thunk->destination;
  const Sec &sec = file.secs[branch.sec];
  if (sec.flags & SRedirected)
    for (const Redirect &redirect : redirectsOf(file, branch.sec))
      if (redirect.index == branch.rel)
        return destinationOf(redirect);
  const Rela &rel = file.rels(&sec)[branch.rel];
  return {&file, rel.sym, rel.addend + Branches::pcBias(rel.type)};
}

// Adds the branches that need a thunk now or may do so later.
template <class Branches> void ThunkCreator::findBranches(Part &part) {
  const ObjFile &file = *part.run.file;
  const std::vector<Branch> old = std::move(part.branches);
  part.branches.clear();
  auto known = old.begin();
  forEachSection(ctx, *part.range->out, part.run, [&](u32 secIndex) {
    const Sec &sec = file.secs[secIndex];
    if (!sec.numRel)
      return;
    std::span<const Redirect> redirects;
    if (sec.flags & SRedirected)
      redirects = redirectsOf(file, secIndex);
    const u64 va = part.range->out->addr + file.secOff[secIndex];
    const Rela *rels = file.rels(&sec);
    for (u32 i = 0; i < sec.numRel; ++i) {
      const u32 type = rels[i].type;
      if (!Branches::isBranch(type))
        continue;
      const u64 reach = ctx.arch->branchRange(type);
      if (known != old.end() && known->sec == secIndex && known->rel == i) {
        part.branches.push_back(*known++);
        continue;
      }
      while (!redirects.empty() && redirects[0].index < i)
        redirects = redirects.subspan(1);
      const bool isRedirected = !redirects.empty() && redirects[0].index == i;
      const Destination destination =
          isRedirected ? destinationOf(redirects[0])
                       : Destination{&file, rels[i].sym, rels[i].addend + Branches::pcBias(type)};
      if (isAssigned(ctx, destination) ||
          Branches::needsThunk(ctx, type, reach - margin, va + rels[i].offset, destination))
        part.branches.push_back({secIndex, i, rels[i].offset, type});
    }
  });
}

// Divides the parts of a range into batches of about the same size.
void ThunkCreator::createBatches(Range &range, std::span<Part> partsOfRange) {
  constexpr u64 maxBatches = 64;
  constexpr u64 minSize = 64 << 10;
  if (partsOfRange.empty())
    return;
  const RunRef &first = partsOfRange[0].run;
  u64 start = first.file->secOff[first.first];
  const u64 batchSize = std::max((partsOfRange.back().run.end - start) / maxBatches, minSize);
  size_t begin = 0;
  for (size_t i = 0; i < partsOfRange.size(); ++i) {
    const u64 end = partsOfRange[i].run.end;
    if (end - start < batchSize && i + 1 != partsOfRange.size())
      continue;
    range.batches.push_back({partsOfRange.subspan(begin, i + 1 - begin), {}, {}});
    begin = i + 1;
    start = end;
  }
}

// Returns where the sections of thunks are, first those of the range, then those that have thunks of other ranges.
std::vector<ThunkCreator::Extent> ThunkCreator::extentsFor(const Range &range) const {
  std::vector<Extent> extents;
  auto add = [&](const ThunkSection &section) {
    const u64 start = startOf(section);
    extents.push_back({start, start + section.sizeInOutput()});
  };
  for (const ThunkSection *section : range.sections)
    add(*section);
  for (const std::unique_ptr<ThunkSection> &section : sections) {
    if (extents.size() > maxExtents)
      break;
    const auto end = range.sections.end();
    if (!section->thunks.empty() && std::find(range.sections.begin(), end, section.get()) == end)
      add(*section);
  }
  return extents;
}

// numOwn: how many of the sections are those of the range of the branch
ThunkCreator::Reached ThunkCreator::sectionsInReach(std::span<const Extent> extents, size_t numOwn, u64 reach,
                                                    u64 src) {
  Reached reached;
  for (size_t i = 0; i < extents.size(); ++i) {
    const bool reachesStart = isInRange(reach, src, extents[i].start);
    const bool reachesEnd = isInRange(reach, src, extents[i].end);
    if (reachesStart && reachesEnd) {
      reached.sections |= 1ull << i;
      reached.hasOwn |= i < numOwn;
    } else if (reachesStart || reachesEnd) {
      reached.isExact = false;
    }
  }
  return reached;
}

// Finds out which branches need a thunk. Branches with the same destination that reach the same sections of thunks get
// the same thunk as the first of them, unless there are new sections by then. canShare: assume that there are none
template <class Branches>
void ThunkCreator::findNeeds(Batch &batch, std::span<const Extent> extents, size_t numOwn, bool isScan, bool canShare) {
  struct Entry {
    const void *symbol;
    i64 addend;
    u64 sections;
    u32 need;
  };
  constexpr size_t numEntries = 1024;
  std::vector<Entry> table; // by hash; a new entry replaces the old one

  batch.needs.clear();
  batch.users.clear();
  batch.mayAddSection = false;
  for (Part &part : batch.parts) {
    if (isScan)
      findBranches<Branches>(part);
    const ObjFile &file = *part.run.file;
    for (Branch &branch : part.branches) {
      const u64 src = part.range->out->addr + file.secOff[branch.sec] + branch.offset;
      const u64 reach = ctx.arch->branchRange(branch.type);
      // lld: normalizeExistingThunk
      if (branch.goesToThunk &&
          Branches::reaches(branch.type, reach, src, Branches::entryOf(*branch.thunk, addressOfThunk(*branch.thunk))))
        continue;
      branch.goesToThunk = false;
      const Destination destination = destinationOf<Branches>(file, branch);
      if (!Branches::needsThunk(ctx, branch.type, reach, src, destination))
        continue;

      const Reached reached = canShare ? sectionsInReach(extents, numOwn, reach, src) : Reached{};
      batch.mayAddSection |= !reached.hasOwn;
      if (canShare && reached.isExact) {
        table.resize(numEntries);
        const ObjFile &user = *destination.file;
        const bool isLocal = destination.sym < user.firstGlobal;
        const void *symbol = isLocal ? (const void *)&user.syms[destination.sym]
                                     : &ctx.symDef[user.symId[destination.sym - user.firstGlobal]];
        const u32 hash = Key{symbol, reached.sections, destination.addend}.hash();
        Entry &entry = table[hash % numEntries];
        if (entry.symbol == symbol && entry.addend == destination.addend && entry.sections == reached.sections) {
          batch.users.push_back({&branch, entry.need});
          continue;
        }
        entry = {symbol, destination.addend, reached.sections, u32(batch.needs.size())};
      }
      batch.needs.push_back({&branch, &part, src, keyOf(destination)});
    }
  }
}

// Makes the branches go to a thunk that have to, or away from one that is out of range by now.
template <class Branches> void ThunkCreator::redirectBranches(Range &range, bool isScan) {
  std::vector<Batch> &batches = range.batches;
  const std::vector<Extent> extents = extentsFor(range);
  auto findAllNeeds = [&](bool scans, bool canShare) {
    parallelFor(ctx, batches.size(),
                [&](size_t i) { findNeeds<Branches>(batches[i], extents, range.sections.size(), scans, canShare); });
  };
  const bool canShare = Branches::canShare && extents.size() <= maxExtents;
  findAllNeeds(isScan, canShare);
  if (canShare && std::any_of(batches.begin(), batches.end(), [](const Batch &batch) { return batch.mayAddSection; }))
    findAllNeeds(/*scans=*/false, /*canShare=*/false);

  // One after another, because a branch can use the thunks of the ones before.
  for (Batch &batch : batches)
    for (Need &need : batch.needs) {
      std::vector<Thunk *> &candidates = thunksOf[need.key];
      need.thunk = findThunk<Branches>(candidates, *range.out, need.branch->type, need.src);
      if (need.thunk)
        continue;
      const Destination destination = destinationOf<Branches>(*need.part->run.file, *need.branch);
      need.thunk = createThunk(*range.out, need.branch->type, destination);
      candidates.push_back(need.thunk);
      addThunk(*sectionInReach<Branches>(need, destination.addend), *need.thunk);
    }

  parallelFor(ctx, batches.size(), [&](size_t i) {
    auto redirect = [](Branch &branch, Thunk *thunk) {
      branch.thunk = thunk;
      branch.goesToThunk = true;
    };
    for (const Need &need : batches[i].needs)
      redirect(*need.branch, need.thunk);
    for (const auto &[branch, need] : batches[i].users)
      redirect(*branch, batches[i].needs[need].thunk);
  });
}

// lld: ThunkCreator::createThunks
bool ThunkCreator::run() {
  if (pass == 0) {
    findRanges();
    for (Range &range : ranges) {
      createInitialSections(range);
      for (const RunRef &run : std::span(ctx.classRuns[range.out->cls].begin() + range.in->first, range.in->num))
        parts.push_back({&range, run, {}});
    }
    auto part = parts.begin();
    for (Range &range : ranges) {
      createBatches(range, {part, part + range.in->num});
      part += range.in->num;
    }
  }
  bool isChanged = addLandingPads();
  const bool isScan = needsScan();
  for (Range &range : ranges) {
    if (ctx.arch->machine == EM_ARM)
      redirectBranches<ARMBranches>(range, isScan);
    else
      redirectBranches<AArch64Branches>(range, isScan);
    for (ThunkSection *section : range.sections) {
      if (pass == 0)
        sortByDestination(*section);
      isChanged |= assignOffsets(*section);
    }
  }
  for (auto [_, section] : sectionsBefore)
    isChanged |= assignOffsets(*section);

  insertNewSections();
  resizeSymtab();
  ++pass;
  return isChanged;
}

// The end of the passes

void ThunkCreator::resizeSymtab() {
  if (numSymsInSymtab == syms.size() || !synOut(ctx, SynSymtab))
    return;
  numSymsInSymtab = syms.size();
  resizeSynthetic(ctx, SynSymtab, ctx.arch->elf.sym * (ctx.numSymtab + syms.size()));
  if (synOut(ctx, SynSymtabShndx))
    resizeSynthetic(ctx, SynSymtabShndx, sizeof(u32) * (ctx.numSymtab + syms.size()));
  resizeSynthetic(ctx, SynStrtab, ctx.strtabSize + namesSize);
}

void ThunkCreator::writeArm(Thunk &thunk, u8 *at) {
  const ObjFile &file = *ctx.thunkFile;
  const Sec &sec = file.secs[thunk.section->index];
  const ARMLongThunk &code = *thunk.armCode;
  const u64 start = addressOfThunk(thunk);
  const u64 destination = destinationVA(ctx, thunk.destination);
  auto store = [&](u32 offset, u32 type, u64 value) {
    const Rela rel{thunk.offset + offset, type, thunk.sym, 0};
    ctx.arch->store(ctx, file, sec, rel, at + offset, value);
  };
  if (isShort(thunk)) {
    constexpr u16 thumbBranch[] = {0xf000, 0xb000}; // b.w S
    if (code.isThumb())
      writeArray(ctx, at, thumbBranch, std::size(thumbBranch));
    else
      yauld::write<u32>(ctx, at, 0xea000000); // b S
    store(0, code.shortBranch, destination - start - pcBiasOf(code.shortBranch));
    return;
  }
  const u64 value = code.base ? destination - start - code.base : destination;
  writeArray(ctx, at, code.halfwords.begin(), code.halfwords.size());
  writeArray(ctx, at + code.halfwords.size() * sizeof(u16), code.words.begin(), code.words.size());
  if (code.hasAddress())
    yauld::write<u32>(ctx, at + code.size() - sizeof(u32), value);
  for (const ARMLongThunk::Fixup &fixup : code.fixups)
    store(fixup.offset, fixup.type, value);
}

void ThunkCreator::write(Thunk &thunk, u8 *at) {
  if (thunk.armCode)
    return writeArm(thunk, at);
  const ObjFile &file = *ctx.thunkFile;
  const Sec &sec = file.secs[thunk.section->index];
  auto store = [&](u32 offset, u32 instruction, u32 type, u64 value) {
    yauld::write<u32>(at + offset, instruction);
    const Rela rel{thunk.offset + offset, type, 0, 0};
    ctx.arch->store(ctx, file, sec, rel, at + offset, value);
  };
  auto isInLimits = [&](i64 distance, i64 min, i64 max, const char *type) {
    if (min <= distance && distance <= max)
      return true;
    const OutSec &out = *thunk.section->out;
    diag(ctx, {out.off + (addressOfThunk(thunk) - out.addr)},
         string("relocation ") + type + " out of range: " + std::to_string(distance) + " is not in [" +
             std::to_string(min) + ", " + std::to_string(max) + "]");
    return false;
  };
  constexpr u32 branch = 0x14000000;           // b S
  constexpr u32 branchToRegister = 0xd61f0200; // br x16
  constexpr u32 landing = 0xd503245f;          // bti c
  constexpr u64 pageMask = ~u64(4095);
  const u64 start = addressOfThunk(thunk);
  u64 destination = destinationVA(ctx, thunk.destination);

  if (thunk.kind == Thunk::LandingPad) {
    yauld::write<u32>(at, landing);
    // Not even this branch reaches a function with a very large alignment.
    const u64 distance = destination - (start + 4);
    if (!isShort(thunk) && isInLimits(distance, -(1ll << 27), (1ll << 27) - 1, "R_AARCH64_CALL26"))
      store(4, branch, R_AARCH64_CALL26, distance);
    return;
  }
  if (isShort(thunk)) {
    store(0, branch, R_AARCH64_CALL26, destination - start);
    return;
  }

  if (thunk.mayNeedLandingPad)
    destination = addressOfThunk(*thunk.landingPad);
  switch (thunk.kind) {
  case Thunk::AbsLong:
    yauld::write<u32>(at, 0x58000050); // ldr x16, 8
    yauld::write<u32>(at + 4, branchToRegister);
    yauld::write<u64>(ctx, at + 8, destination);
    return;
  case Thunk::AbsXOLong:
    store(0, 0xd2800010, R_AARCH64_MOVW_UABS_G0_NC, destination); // movz x16, S
    store(4, 0xf2a00010, R_AARCH64_MOVW_UABS_G1_NC, destination); // movk x16, S, lsl 16
    store(8, 0xf2c00010, R_AARCH64_MOVW_UABS_G2_NC, destination); // movk x16, S, lsl 32
    store(12, 0xf2e00010, R_AARCH64_MOVW_UABS_G3, destination);   // movk x16, S, lsl 48
    yauld::write<u32>(at + 16, branchToRegister);
    return;
  case Thunk::Adrp: {
    const i64 distance = (destination & pageMask) - (start & pageMask);
    isInLimits(distance, -(1ll << 32), (1ll << 32) - 1, "R_AARCH64_ADR_PREL_PG_HI21");
    store(0, 0x90000010, R_AARCH64_ADR_PREL_PG_HI21_NC, distance); // adrp x16, S
    store(4, 0x91000210, R_AARCH64_ADD_ABS_LO12_NC, destination);  // add x16, x16, S
    yauld::write<u32>(at + 8, branchToRegister);
    return;
  }
  case Thunk::LandingPad:
  case Thunk::ErratumPatch:
  case Thunk::ARMLong:
    return;
  }
}

// Tells the relocations of the input that go to thunks.
void ThunkCreator::setRedirects() {
  std::vector<std::vector<const Part *>> partsOf(ctx.liveObjs.size);
  std::vector<std::vector<const Patch *>> patchesOf(ctx.liveObjs.size);
  for (const std::unique_ptr<Patch> &patch : patches)
    patchesOf[patch->file->pos].push_back(patch.get());
  for (const Part &part : parts)
    if (!part.branches.empty())
      partsOf[part.run.file->pos].push_back(&part);
  parallelFor(ctx, partsOf.size(), [&](size_t pos) {
    std::vector<Redirect> redirects;
    ObjFile &file = *ctx.liveObjs[pos];
    for (const Part *part : partsOf[pos])
      for (const Branch &branch : part->branches) {
        if (!branch.goesToThunk)
          continue;
        Sec &sec = file.secs[branch.sec];
        const i64 addend = ctx.arch->machine == EM_ARM ? -i64(pcBiasOf(branch.type)) : 0;
        const Rela rel{branch.offset, branch.type, branch.thunk->sym, addend};
        redirects.push_back({branch.sec, branch.rel, ctx.thunkFile->id, rel});
        sec.flags |= SRedirected;
      }
    for (const Patch *patch : patchesOf[pos]) {
      const Rela branch{patch->offset, R_AARCH64_JUMP26, patch->thunk.sym, 0};
      redirects.push_back({patch->sec, patch->rel, ctx.thunkFile->id, branch});
      file.secs[patch->sec].flags |= SRedirected;
    }
    if (redirects.empty())
      return;
    // They come before those of --branch-to-branch, which they replace.
    redirects.insert(redirects.end(), file.redirects.begin(), file.redirects.end());
    auto keyOf = [](const Redirect &redirect) { return std::pair(redirect.sec, redirect.index); };
    std::stable_sort(redirects.begin(), redirects.end(),
                     [&](const Redirect &a, const Redirect &b) { return keyOf(a) < keyOf(b); });
    const auto end = std::unique(redirects.begin(), redirects.end(),
                                 [&](const Redirect &a, const Redirect &b) { return keyOf(a) == keyOf(b); });
    file.redirects = {};
    file.redirects.reserve(end - redirects.begin());
    for (const Redirect &redirect : std::span(redirects.begin(), end))
      file.redirects.push(redirect);
  });
}

// Gives the symbols at the start of input sections sections of their own in Ctx::thunkFile, without contents.
void ThunkCreator::addSectionStarts() {
  const auto numStarts =
      std::count_if(syms.begin(), syms.end(), [](const ThunkSym &sym) { return sym.kind == ThunkSym::Section; });
  if (!numStarts)
    return;
  u32 index = growThunkFile(ctx, numStarts);
  for (ThunkSym &sym : syms) {
    if (sym.kind != ThunkSym::Section)
      continue;
    Sec &sec = ctx.thunkFile->secs[index];
    sec.file = ctx.thunkFile->id;
    sec.osec = sym.file->secs[sym.sec].osec;
    sec.flags = SAlloc;
    sec.type = SHT_PROGBITS;
    ctx.thunkFile->secOff[index] = sym.file->secOff[sym.sec];
    sym.sec = index++;
  }
}

u32 ThunkCreator::offsetInThunk(const ThunkSym &sym) {
  const ARMLongThunk *armCode = sym.thunk->armCode;
  switch (sym.kind) {
  case ThunkSym::Function:
    return armCode && armCode->isThumb();
  case ThunkSym::ArmCode:
    return 2 * armCode->halfwords.size();
  case ThunkSym::Data:
    return armCode ? armCode->size() - 4 : 8;
  case ThunkSym::Code:
  case ThunkSym::Section:
    return 0;
  }
}

void ThunkCreator::finish() {
  if (syms.empty())
    return;
  addSectionStarts();
  setRedirects();
  ObjFile &file = *ctx.thunkFile;
  u64 size = 0;
  for (u32 i = firstSec; i < file.numSecs; ++i) {
    file.secs[i].off = size;
    size += file.secs[i].size;
  }
  file.size = size;

  // Symbols refer to a section by its index in secs.
  file.numShdrs = file.numSecs;
  file.secIdx = alloc<u32>(file.numShdrs);
  for (u32 i = firstSec; i < file.numShdrs; ++i)
    file.secIdx[i] = i;
  file.numSyms = file.firstGlobal = syms.size() + 1;
  ElfSym *entries = alloc<ElfSym>(file.numSyms);
  u32 *shndxTable = alloc<u32>(file.numSyms);
  char *names = alloc<char>(namesSize + 1);
  file.localLen = alloc<u16>(file.numSyms);
  file.localVA = alloc<u64>(file.numSyms);
  u32 namePos = 0;
  for (u32 i = 1; i < file.numSyms; ++i) {
    const ThunkSym &sym = syms[i - 1];
    ctx.thunkSymFiles.push_back(sym.file ? sym.file->id : 0);
    if (sym.kind == ThunkSym::Section) {
      entries[i] = {u32(namesSize), STT_NOTYPE, 0, SHN_XINDEX, 0, 0};
      shndxTable[i] = sym.sec;
      continue;
    }
    const string name = nameOf(sym);
    if (name.size() >= noName)
      unsupported(ctx, "a thunk with a name of 64 KiB or more");
    ElfSym &entry = entries[i];
    entry.name = namePos;
    entry.info = sym.kind == ThunkSym::Function ? STT_FUNC : STT_NOTYPE;
    entry.shndx = SHN_XINDEX;
    entry.value = sym.thunk->offset + offsetInThunk(sym);
    entry.size = sym.kind == ThunkSym::Function ? sym.thunk->size : 0;
    shndxTable[i] = sym.thunk->section->index;
    file.localLen[i] = name.size();
    memcpy(names + namePos, name.data(), name.size());
    namePos += name.size() + 1;
  }
  file.syms = entries;
  file.shndxTable = shndxTable;
  file.strtab = names;
  file.strtabSize = namesSize;
  file.pos = ctx.liveObjs.size;
  ctx.liveObjs.push(&file);

  // They follow the other local symbols.
  if (!synOut(ctx, SynSymtab))
    return;
  file.numLocals = syms.size();
  file.localStart = ctx.numLocalSyms;
  file.localName = ctx.strtabSize;
  file.localNameSize = namesSize;
  for (SymChunk &chunk : ctx.symChunks)
    chunk.global += syms.size();
  ctx.numLocalSyms += syms.size();
  ctx.numSymtab += syms.size();
  ctx.strtabSize += namesSize;
  synOut(ctx, SynSymtab)->info = ctx.numLocalSyms;
}

void ThunkCreator::writeContents() {
  ObjFile &file = *ctx.thunkFile;
  u8 *contents = alloc<u8>(file.size);
  for (const std::unique_ptr<ThunkSection> &section : sections) {
    if (section->out->type == SHT_NOBITS)
      continue;
    for (Thunk *thunk : section->thunks) {
      u8 *at = contents + file.secs[section->index].off + thunk->offset;
      if (thunk->patch)
        write(*thunk->patch, at);
      else
        write(*thunk, at);
    }
  }
  file.data = contents;
}
