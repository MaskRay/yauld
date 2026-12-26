//===- Addresses.cpp - Addresses of the output sections -------------------===//

// Assigns the addresses of the output sections, in passes until nothing changes: thunks, relaxation, packed relocations
// and scripts depend on addresses, and addresses on their sizes. (lld: Writer::finalizeAddressDependentContent)

#include "Addresses.h"
#include "AndroidRelocs.h"
#include "Arch.h"
#include "ArmExidx.h"
#include "Diagnostics.h"
#include "DynRelocs.h"
#include "DynamicSections.h"
#include "EhFrame.h"
#include "GotRelax.h"
#include "Layout.h"
#include "LinkerScript.h"
#include "Memtag.h"
#include "OutputSections.h"
#include "RISCVRelax.h"
#include "Relocatable.h"
#include "Segments.h"
#include "SymbolTables.h"
#include "Thunks.h"
#include <algorithm>
#include <utility>

using namespace yauld;

// One pass

namespace {
// Assigns the addresses of the output sections and the offsets in them once. (lld: LinkerScript::assignOffsets)
class AddressAssigner {
public:
  explicit AddressAssigner(Ctx &ctx) : ctx(ctx), script(*ctx.script), dot(ctx.script->dot) {
    isStarted.resize(ctx.phdrs.size());
  }
  // Returns whether the address has changed.
  bool placeOutput(OutSec &out);

private:
  bool startsLoad(const OutSec &out) const;
  void moveToStart(OutSec &out);
  void updateLmaOffset(OutSec &out, bool isSameRegion);
  void placeContents(OutSec &out);
  void placeInputs(OutSec &out, const InputDesc &in);
  void addSize(OutSec &out, u64 size);
  void advanceRegions(u64 size);

  Ctx &ctx;
  LinkerScript &script;
  u64 &dot;
  // The end of .tbss, which the next one follows although `.` does not count it, or 0
  u64 tbss = 0;
  u64 lmaOffset = 0;
  // The size of the largest section of the OVERLAY so far
  u64 overlaySize = 0;
  // Of the current output section
  MemoryRegion *region = nullptr;
  MemoryRegion *lmaRegion = nullptr;
  // The segments that have a section already, by index
  std::vector<bool> isStarted;
};
} // namespace

// lld: LinkerScript::expandMemoryRegions
void AddressAssigner::advanceRegions(u64 size) {
  if (region)
    region->pos += size;
  if (lmaRegion && lmaRegion != region)
    lmaRegion->pos += size;
}

// lld: LinkerScript::expandOutputSection
void AddressAssigner::addSize(OutSec &out, u64 size) {
  out.size += size;
  if (out.desc->inOverlay) {
    // The sections of an OVERLAY share their place.
    size = out.size > overlaySize ? out.size - overlaySize : 0;
    overlaySize += size;
  }
  advanceRegions(size);
}

// Whether a segment starts with this section where it does by default. There may be other commands than SECTIONS.
bool AddressAssigner::startsLoad(const OutSec &out) const {
  return !script.hasSections && out.load >= 0 && ctx.phdrs[out.load].first == &out - ctx.outs.data();
}

// Moves `.` to the address of an output section, before alignment.
void AddressAssigner::moveToStart(OutSec &out) {
  const OutputDesc &desc = *out.desc;
  if (!(out.flags & SHF_ALLOC)) {
    dot = 0;
    return;
  }
  const bool hasAddress = out.startVA || desc.addr || startsLoad(out);
  const bool isTbss = out.flags & SHF_TLS && out.type == SHT_NOBITS;
  if (isTbss && !hasAddress) {
    if (tbss)
      dot = tbss;
    return;
  }
  if (region && !(hasAddress && script.hasSections))
    dot = region->pos;
  if (out.startVA)
    dot = *out.startVA;
  else if (desc.addr)
    dot = valueOf(ctx, desc.addr());
  else if (startsLoad(out))
    dot = loadStart(ctx, ctx.phdrs[out.load], dot);
  if (region)
    region->pos = std::max(region->pos, dot);
}

// Determines the distance of load addresses from addresses.
void AddressAssigner::updateLmaOffset(OutSec &out, bool isSameRegion) {
  if (out.desc->lma) {
    lmaOffset = valueOf(ctx, out.desc->lma()) - dot;
  } else if (lmaRegion) {
    lmaRegion->pos = alignTo(lmaRegion->pos, out.align);
    lmaOffset = lmaRegion->pos - dot;
  } else if (!isSameRegion) {
    lmaOffset = 0;
  }
  if (out.load >= 0 && !isStarted[out.load]) {
    isStarted[out.load] = true;
    ctx.phdrs[out.load].lmaOffset = lmaOffset;
  }
}

// Places the input sections of a description at the location counter.
void AddressAssigner::placeInputs(OutSec &out, const InputDesc &in) {
  // Without descriptions, OutputSections.cpp has computed the offsets.
  if (!script.hasDescriptions) {
    const Vec<RunRef> &runs = ctx.classRuns[out.cls];
    const u64 inputsEnd = runs.size ? runs.back().end : 0;
    if (out.isMoved && (!out.placedSize || out.addr != out.placedAddr)) {
      out.placedSize = placeMoved(ctx, out);
      out.placedAddr = out.addr;
    }
    const u64 size = out.isMoved ? *out.placedSize : inputsEnd;
    dot += size;
    addSize(out, size);
    return;
  }
  RunRef *begin = ctx.classRuns[out.cls].begin() + in.first;
  for (RunRef &run : std::span(begin, in.num)) {
    ObjFile &file = *run.file;
    const Sec &sec = file.secs[run.first];
    const u64 start = dot;
    dot = run.nopsBefore ? dot + run.nopsBefore : alignTo(dot, 1ull << placedAlign(ctx, file, sec));
    file.secOff[run.first] = dot - out.addr;
    dot += placedSize(ctx, file, sec);
    run.end = dot - out.addr;
    addSize(out, dot - start);
  }
}

void AddressAssigner::placeContents(OutSec &out) {
  out.size = 0;
  if (out.desc->startsOverlay)
    overlaySize = 0;
  for (auto &command : out.desc->commands) {
    if (auto *assignment = getAs<Assignment>(command)) {
      assign(ctx, *assignment, &out);
      addSize(out, assignment->size);
    } else if (auto *data = getAs<DataCommand>(command)) {
      data->offset = dot - out.addr;
      dot += data->size;
      addSize(out, data->size);
    } else {
      placeInputs(out, *getAs<InputDesc>(command));
    }
  }
  if (synOut(ctx, SynRelroPadding) == &out)
    addSize(out, alignTo(dot, ctx.commonPageSize) - dot);
}

bool AddressAssigner::placeOutput(OutSec &out) {
  const OutputDesc &desc = *out.desc;
  const u64 savedDot = dot;
  const bool isSameRegion = desc.region == region && !lmaRegion;
  region = desc.region;
  lmaRegion = desc.lmaRegion;

  moveToStart(out);
  script.dotBase = out.cls;
  // An address of SECTIONS or --section-start is not aligned.
  const bool hasAddress = out.startVA || desc.addr;
  if (!hasAddress || !script.hasSections) {
    const u64 start = dot;
    dot = alignTo(dot, out.align);
    advanceRegions(dot - start);
  }
  const bool hasChanged = out.addr != dot;
  out.addr = dot;
  updateLmaOffset(out, isSameRegion);
  placeContents(out);

  const bool isTbss = out.flags & SHF_TLS && out.type == SHT_NOBITS;
  if (isTbss)
    tbss = dot;
  if (!(out.flags & SHF_ALLOC) || isTbss)
    dot = savedDot;
  return hasChanged;
}

// Sets the addresses of the sections of the linker.
static void placeSynthetics(Ctx &ctx) {
  for (int i = 0; i < numSynthetics; ++i) {
    SynPlace &place = ctx.syn[i];
    if (place.out >= 0)
      place.va = ctx.outs[place.out].addr + ctx.synFile->secOff[firstSec + i];
    // As in lld, what refers to a section that is not needed gets the output section that would have it.
    else if (const OutSec *out = outOf(ctx, synSec(ctx, Synthetic(i)).osec))
      place.va = out->addr;
  }
}

// Returns the output section and the symbol that have changed, or -1 and 0. (lld: LinkerScript::assignAddresses)
static std::pair<int, u32> assignAddresses(Ctx &ctx) {
  LinkerScript &script = *ctx.script;
  script.hasAddresses = true;
  script.recordedErrors.clear();
  script.dotBase = betweenSections;
  if (!script.hasSections)
    script.dot = ctx.imageBase + ctx.headerSize;
  else
    script.dot = ctx.arg.imageBase ? ctx.imageBase : 0;
  const SymbolValues oldValues = linkerSymValues(ctx);
  for (const auto &[name, region] : script.regions)
    region->pos = valueOf(ctx, region->origin());

  AddressAssigner assigner(ctx);
  int firstChanged = -1;
  int outIndex = 0;
  for (Command command : script.commands) {
    if (auto *assignment = getAs<Assignment>(command)) {
      assign(ctx, *assignment, /*in=*/nullptr);
      continue;
    }
    if (assigner.placeOutput(ctx.outs[outIndex]) && firstChanged < 0)
      firstChanged = outIndex;
    ++outIndex;
  }
  placeSynthetics(ctx);
  return {firstChanged, changedSymbol(ctx, oldValues)};
}

// Passes

// With -r, all addresses are 0. Groups shrink to the members that are left.
static void finalizeRelocatable(Ctx &ctx) {
  for (OutSec &out : ctx.outs) {
    out.addr = 0;
    const Vec<RunRef> &runs = ctx.classRuns[out.cls];
    if (out.type != SHT_GROUP || !runs.size)
      continue;
    const ObjFile &file = *runs[0].file;
    const Sec &group = file.secs[runs[0].first];
    // ld.lld has them overlap others.
    if (runs.size > 1 || group.type != SHT_GROUP)
      unsupported(ctx, "an output section with a section group and other sections");
    out.size = 4 + 4 * membersInOutput(ctx, file, group).size();
  }
  placeSynthetics(ctx);
}

// Whether a branch from one output section to another may be out of range
static bool isWide(Ctx &ctx) {
  u64 start = ctx.imageBase;
  u64 end = start;
  for (const OutSec &out : ctx.outs)
    if (out.flags & SHF_ALLOC) {
      start = std::min(start, out.addr);
      end = std::max(end, out.addr + out.size);
    }
  constexpr u64 reach = 128 << 20;
  return end - start >= reach - 2 * farAddend;
}

// Creates thunks and assigns addresses until neither they nor the values of symbols nor the size of .relr.dyn change.
static void iterateAddresses(Ctx &ctx, ThunkCreator &thunks, RISCVRelaxer &relaxer) {
  constexpr int maxPasses = 5;
  constexpr int maxThunkPasses = 30;
  const bool hasDescriptions = ctx.script->hasDescriptions;
  if (!hasDescriptions)
    orderRelative(ctx);
  // After resolveLinkOrder() with descriptions, sections have no new offsets yet.
  bool needsPass = hasDescriptions && ctx.hasLinkOrder;
  int numPasses = 0;
  int numThunkPasses = 0;
  do {
    bool isResized = false;
    const bool mayNeedThunks =
        ctx.arch->thunkSpacing && (ctx.hasFarBranch || ctx.arg.fixCortexA53Errata843419 || isWide(ctx));
    if (mayNeedThunks || numThunkPasses) {
      // Later passes look at few branches, for which the thunks compute the values.
      ctx.hasOldValues = numThunkPasses && !ctx.hasFarBranch && !ctx.arg.fixCortexA53Errata843419;
      if (!ctx.hasOldValues)
        assignValues(ctx);
      isResized = thunks.run();
      if (++numThunkPasses >= maxThunkPasses && isResized) {
        errorOrWarn(ctx, "address assignment did not converge");
        return;
      }
      if (ctx.arg.fixCortexA53Errata843419) {
        if (isResized)
          assignAddresses(ctx);
        isResized |= thunks.patchErrata();
      }
    }
    if (ctx.arch->machine == EM_RISCV) {
      isResized = relaxer.run();
      if (relaxer.pass >= maxThunkPasses && isResized) {
        errorOrWarn(ctx, "address assignment did not converge");
        return;
      }
    }
    if (restoreGotLoads(ctx)) {
      isResized = true;
      if (ctx.hasDynsym)
        layoutDynamic(ctx);
    }
    if (hasDescriptions)
      orderRelative(ctx);
    if (ctx.arg.androidPack && synOut(ctx, SynRelaDyn)) {
      assignValues(ctx);
      if (encodeAndroidRelocs(ctx)) {
        isResized = true;
        resizeSynthetic(ctx, SynRelaDyn, ctx.androidRelocs.size());
      }
    }
    if (synOut(ctx, SynRelrDyn) && encodeRelr(ctx)) {
      isResized = true;
      resizeSynthetic(ctx, SynRelrDyn, ctx.arch->elf.word * u64(ctx.relr.size));
    }
    isResized |= layoutTaggedGlobals(ctx);
    isResized |= updateEhFrameHdr(ctx);
    const auto [section, symbol] = assignAddresses(ctx);
    if (isResized)
      continue;
    if (section < 0 && !symbol) {
      if (std::exchange(needsPass, false))
        continue;
      return;
    }
    if (++numPasses == maxPasses) {
      if (section >= 0) {
        const OutSec &out = ctx.outs[section];
        errorOrWarn(ctx, "address (" + hex(out.addr) + ") of section '" + str(out.name) + "' does not converge");
      }
      if (symbol)
        errorOrWarn(ctx, "assignment to symbol " + demangleId(ctx, symbol) + " does not converge");
      return;
    }
  } while (!ctx.e.count);
}

// lld: Writer::finalizeAddressDependentContent
void yauld::finalizeAddresses(Ctx &ctx) {
  AlignSynthesizer aligns(ctx);
  if (ctx.arg.relocatable && ctx.arch->machine == EM_RISCV)
    aligns.run();
  assignAddresses(ctx);
  layoutArmExidx(ctx);
  if (ctx.hasLinkOrder)
    resolveLinkOrder(ctx);
  if (ctx.arg.relocatable) {
    // In lld, a symbol keeps the input section of the expression.
    if (ctx.script->hasDescriptions && assignAddresses(ctx).second)
      unsupported(ctx, "-r with an assignment that needs the addresses of later sections");
    finalizeRelocatable(ctx);
    aligns.addRelocations();
    return;
  }
  ctx.thunks = new ThunkCreator(ctx);
  RISCVRelaxer relaxer(ctx);
  iterateAddresses(ctx, *ctx.thunks, relaxer);
  if (ctx.arch->machine == EM_RISCV)
    log(ctx, "relaxation passes: " + std::to_string(relaxer.pass));
  ctx.thunks->finish();
  finishLocalSymbols(ctx);
  for (const OutSec &out : ctx.outs) {
    if (out.addr % out.align)
      warn(ctx, "address (" + hex(out.addr) + ") of section " + str(out.name) + " is not a multiple of alignment (" +
                    std::to_string(out.align) + ")");
    if (!ctx.script->hasSections && out.flags & SHF_ALLOC && out.addr < ctx.imageBase)
      errorOrWarn(ctx, "section '" + str(out.name) + "' address (" + hex(out.addr) + ") is smaller than image base (" +
                           hex(ctx.imageBase) + "); specify --image-base");
  }
}

// Decides whether the headers are in the first segment: if there is space for them before the sections.
// (lld: LinkerScript::allocateHeaders)
void yauld::allocateHeaders(Ctx &ctx) {
  u64 minAddr = ~0ull;
  for (const OutSec &out : ctx.outs)
    if (out.flags & SHF_ALLOC)
      minAddr = std::min(minAddr, out.addr);
  const auto firstLoad =
      std::find_if(ctx.phdrs.begin(), ctx.phdrs.end(), [](const OutPhdr &phdr) { return phdr.type == PT_LOAD; });
  if (firstLoad == ctx.phdrs.end()) {
    ctx.imageBase = 0;
    return;
  }

  // PHDRS may ask for them.
  const std::vector<PhdrDesc> &descs = ctx.script->phdrs;
  const bool isExplicit =
      std::any_of(descs.begin(), descs.end(), [](const PhdrDesc &desc) { return desc.hasFileHeader || desc.hasPhdrs; });
  bool hasSpace;
  if (isExplicit)
    hasSpace = ctx.headerSize <= minAddr;
  else
    hasSpace = !ctx.arg.omagic && !ctx.arg.nmagic && ctx.headerSize <= minAddr % ctx.maxPageSize;
  if (hasSpace) {
    ctx.imageBase = (minAddr - ctx.headerSize) & -ctx.maxPageSize;
    return;
  }

  if (isExplicit)
    error(ctx, "could not allocate headers");
  ctx.imageBase = 0;
  const int load = firstLoad - ctx.phdrs.begin();
  const auto firstOut =
      std::find_if(ctx.outs.begin(), ctx.outs.end(), [&](const OutSec &out) { return out.load == load; });
  firstLoad->first = firstOut == ctx.outs.end() ? OutPhdr::Empty : int(firstOut - ctx.outs.begin());
  for (OutPhdr &phdr : ctx.phdrs)
    if (phdr.type == PT_PHDR)
      phdr.first = OutPhdr::Removed;
}
