//===- GotRelax.cpp - Undo relaxations of GOT loads that do not reach -----===//
//
// The scan decides that a CGotRelaxed relocation needs no GOT entry before there are addresses. An instruction whose
// symbol turns out to be more than 2 GiB away has to load the address from the GOT again. This adds the entries.
//
//===----------------------------------------------------------------------===//

#include "GotRelax.h"
#include "Arch.h"
#include "DynRelocs.h"
#include "Layout.h"
#include "OutputSections.h"
#include "Relocations.h"
#include "SymbolTables.h"
#include "Thunks.h"

using namespace yauld;

bool yauld::isSmallImage(Ctx &ctx) {
  u64 start = UINT64_MAX;
  u64 end = 0;
  for (const OutSec &out : ctx.outs) {
    if (!(out.flags & SHF_ALLOC))
      continue;
    start = std::min(start, out.addr);
    end = std::max(end, out.addr + out.size);
  }
  // An operand can be the address itself, but not in position-independent code.
  return end <= INT32_MAX || (ctx.arg.pic && end - start <= INT32_MAX);
}

// Returns the relaxed relocations of a section that are out of range now.
static std::vector<const Rela *> findUnreachable(Ctx &ctx, const ObjFile &file, const Sec &sec) {
  std::vector<const Rela *> found;
  const u8 *contents = file.data + sec.off;
  const u64 va = ctx.outs[ctx.outOfClass[sec.osec]].addr + offsetOf(ctx, sec);
  const std::span rels(file.rels(&sec), sec.numRel);
  for (size_t i = 0; i < rels.size(); ++i) {
    const Rela &rel = rels[i];
    const u32 cls = ctx.arch->classOf(rel.type);
    // As in the scan: without -shared, the call to __tls_get_addr, which is the next relocation, has disappeared.
    if ((cls == CTlsGd || cls == CTlsLd) && !ctx.arg.shared)
      ++i;
    if (cls != CGotRelaxed || ctx.usesGot.contains(&rel))
      continue;
    const Target target = targetOf(ctx, file, rel.sym);
    const u8 *loc = contents + rel.offset;
    if (!target.inImage() || target.ifunc || !ctx.arch->relaxesGot(ctx.arg.pic, loc, rel))
      continue;
    const u64 value = targetVA(ctx, file, rel, symbolVA(ctx, file, rel.sym));
    // An immediate operand is the address, without the addend for the end of the instruction.
    const i64 operand = ctx.arch->relaxesGot(/*pic=*/true, loc, rel) ? value - (va + rel.offset) : value - rel.addend;
    if (operand != i32(operand))
      found.push_back(&rel);
  }
  return found;
}

// Adds the GOT entry of a symbol, unless it has one.
static void addEntry(Ctx &ctx, const ObjFile &file, u32 sym) {
  const LocalSym local{file.pos, sym};
  Slots *slots;
  u32 id = 0;
  if (sym >= file.firstGlobal) {
    id = file.symId[sym - file.firstGlobal];
    slots = &addSlots(ctx, id);
  } else if (LocalNeed *need = findLocalNeed(ctx, local)) {
    slots = &need->slots;
  } else {
    auto pos = std::partition_point(ctx.localNeeds.begin(), ctx.localNeeds.end(),
                                    [&](const LocalNeed &other) { return other.local < local; });
    slots = &ctx.localNeeds.insert(pos, {local, 0, {}})->slots;
  }
  if (!slots->got[GotAddress])
    slots->got[GotAddress] = addGot(ctx, id, id ? LocalSym{} : local, GotAddress);
}

bool yauld::restoreGotLoads(Ctx &ctx) {
  if (!ctx.gotRelaxed || isSmallImage(ctx))
    return false;
  assignValues(ctx);

  // The sections with code in the order of the output, which is that of the entries
  std::vector<std::pair<const ObjFile *, const Sec *>> sections;
  for (const OutSec &out : ctx.outs)
    if (out.flags & SHF_EXECINSTR)
      for (const RunRef &run : ctx.classRuns[out.cls])
        forEachSection(ctx, out, run, [&](u32 i) {
          if (run.file->secs[i].numRel)
            sections.push_back({run.file, &run.file->secs[i]});
        });
  std::vector<std::vector<const Rela *>> found(sections.size());
  parallelFor(
      ctx, sections.size(), [&](size_t i) { found[i] = findUnreachable(ctx, *sections[i].first, *sections[i].second); },
      64);

  const u32 firstNew = ctx.gotEntries.size;
  for (size_t i = 0; i < sections.size(); ++i)
    for (const Rela *rel : found[i]) {
      ctx.usesGot.insert(rel);
      addEntry(ctx, *sections[i].first, rel->sym);
    }
  if (ctx.gotEntries.size == firstNew)
    return false;
  resizeSynthetic(ctx, SynGot, 8 * u64(ctx.gotEntries.size));
  if (ctx.arg.pic) {
    const u32 numOld = ctx.numRelative;
    addRelativeGot(ctx, firstNew);
    orderRelative(ctx);
    if (ctx.numRelative != numOld && !ctx.arg.androidPack)
      resizeSynthetic(ctx, SynRelaDyn, synSec(ctx, SynRelaDyn).size + dynRelSize(ctx) * u64(ctx.numRelative - numOld));
  }
  return true;
}
