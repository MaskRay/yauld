//===- ArmExidx.cpp - .ARM.exidx ------------------------------------------===//

// The table tells the unwinder how to leave a function. An entry is the address of the first function that it is for,
// and a word: instructions, the address of such in .ARM.extab, or cantUnwind. It ends where the next one starts, so the
// entries are in the order of addresses, and code without an entry needs one with cantUnwind. In the input, there is a
// section with SHF_LINK_ORDER for each section with code. (lld: ARMExidxSyntheticSection)

#include "ArmExidx.h"
#include "Arch.h"
#include "Layout.h"
#include "MarkLive.h"
#include "OutputSections.h"
#include <algorithm>

using namespace yauld;

constexpr u8 exidxCode = secTypeCode(SHT_ARM_EXIDX);
constexpr u32 entrySize = 8;
constexpr u32 cantUnwind = 1;
constexpr i64 maxDistance = 1ll << 30; // An entry has 31 bits for the distance to the function.

void yauld::collectArmExidx(Ctx &ctx) {
  if (ctx.arch->machine != EM_ARM || ctx.arg.relocatable)
    return;
  parallelFor(ctx, ctx.liveObjs.size, [&](size_t pos) {
    ObjFile &file = *ctx.liveObjs[pos];
    for (u32 i = firstSec; i < file.numSecs; ++i)
      if (file.secs[i].type == exidxCode && file.state[i].load(relaxed) & Live)
        file.state[i].fetch_xor(Live | InExidx, relaxed);
  });
}

// Whether the table has entries for the section.
static bool isCode(const Sec &sec) { return (sec.flags & (SAlloc | SExec)) == (SAlloc | SExec) && sec.size; }

u64 yauld::estimateArmExidx(Ctx &ctx) {
  if (ctx.arch->machine != EM_ARM)
    return 0;
  u64 size = 0;
  for (const ObjFile *file : ctx.liveObjs)
    for (const Dependent &dependent : file->dependents)
      if (file->state[dependent.sec].load(relaxed) & InExidx && isCode(file->secs[dependent.on]))
        size += entrySize;
  return size;
}

// Returns the index of the section with the entries for some code, or 0.
static u32 tableOf(ObjFile &file, u32 secIndex) {
  if (file.secs[secIndex].flags & SHasDependents)
    for (const Dependent &dependent : dependentsOf(file, secIndex))
      if (file.state[dependent.sec].load(relaxed) & InExidx)
        return dependent.sec;
  return 0;
}

// Returns the code of the output in the order of addresses.
static std::vector<ExidxEntry> findCode(Ctx &ctx) {
  std::vector<const OutSec *> outs;
  for (const OutSec &out : ctx.outs)
    if (out.flags & SHF_EXECINSTR)
      outs.push_back(&out);
  std::stable_sort(outs.begin(), outs.end(), [](const OutSec *a, const OutSec *b) { return a->addr < b->addr; });

  std::vector<ExidxEntry> found;
  for (const OutSec *out : outs) {
    for (const RunRef &run : ctx.classRuns[out->cls]) {
      ObjFile &file = *run.file;
      // Those of the linker have none.
      if (!file.shdrs)
        continue;
      for (u32 i = run.first; i <= run.last; ++i)
        if (file.secs[i].osec == u32(out->cls) && isCode(file.secs[i]) && hasPlace(ctx, file, i))
          found.push_back({&file, i, tableOf(file, i), 0});
    }
  }
  return found;
}

static u64 codeAddress(Ctx &ctx, const ExidxEntry &entry) {
  const Sec &sec = entry.file->secs[entry.code];
  return ctx.outs[ctx.outOfClass[sec.osec]].addr + entry.file->secOff[entry.code];
}

// Returns the second word of the entry at an offset in a section. That of a reference to .ARM.extab is 0: the
// relocation is still to be applied.
static u32 unwindWord(const ExidxEntry &entry, u32 off) {
  if (!entry.table)
    return cantUnwind;
  const u8 *data = entry.file->data;
  return read<u32>(data + entry.file->secs[entry.table].off + off + 4, isBigEndian(data));
}
static u32 tableSize(const ExidxEntry &entry) { return entry.table ? entry.file->secs[entry.table].size : entrySize; }

// Whether the last entry of prev can be for all of the code of the next one, too. (lld: isDuplicateArmExidxSec)
static bool covers(const ExidxEntry &prev, const ExidxEntry &next) {
  if (tableSize(prev) < entrySize)
    return false;
  const u32 word = unwindWord(prev, tableSize(prev) - entrySize);
  const bool isReference = !(word & 1u << 31) && word != cantUnwind;
  if (isReference)
    return false;
  for (u32 off = 0; off + entrySize <= tableSize(next); off += entrySize)
    if (unwindWord(next, off) != word)
      return false;
  return true;
}

void yauld::layoutArmExidx(Ctx &ctx) {
  if (!synOut(ctx, SynArmExidx))
    return;
  std::vector<ExidxEntry> &entries = ctx.exidxEntries;
  entries = findCode(ctx);
  std::erase_if(entries, [&](const ExidxEntry &entry) {
    const i64 distance = codeAddress(ctx, entry) - synAddr(ctx, SynArmExidx);
    return !entry.table && (distance < -maxDistance || distance >= maxDistance);
  });
  if (entries.empty())
    return;
  ctx.exidxEnd = entries.back();
  if (ctx.arg.mergeExidx) {
    size_t numKept = 1;
    for (size_t i = 1; i < entries.size(); ++i)
      if (!covers(entries[numKept - 1], entries[i]))
        entries[numKept++] = entries[i];
    entries.resize(numKept);
  }

  u64 off = 0;
  for (ExidxEntry &entry : entries) {
    entry.off = off;
    if (entry.table)
      entry.file->secOff[entry.table] = ctx.synFile->secOff[firstSec + SynArmExidx] + off;
    off += tableSize(entry);
  }
  resizeSynthetic(ctx, SynArmExidx, off + entrySize);

  // As in lld, the first section of the output section decides about sh_link.
  OutSec &out = *synOut(ctx, SynArmExidx);
  const RunRef &first = ctx.classRuns[out.cls][0];
  if (out.flags & SHF_LINK_ORDER && first.file == ctx.synFile && first.first == firstSec + SynArmExidx)
    out.link = ctx.outOfClass[entries[0].file->secs[entries[0].code].osec] + 1;
}

void yauld::writeArmExidx(Ctx &ctx, u32 begin, u32 end) {
  const std::vector<ExidxEntry> &entries = ctx.exidxEntries;
  const u64 tableVA = synAddr(ctx, SynArmExidx);
  u8 *table = synAt(ctx, SynArmExidx);
  const bool isLast = end == entries.size();
  const u32 endOff = synSec(ctx, SynArmExidx).size - entrySize;
  const u64 rangeEnd = isLast ? endOff + entrySize : entries[end].off;
  ctx.out.prepare(ctx.syn[SynArmExidx].off + entries[begin].off, rangeEnd - entries[begin].off);

  auto writeCantUnwind = [&](u32 off, u64 codeVA) {
    const i64 distance = codeVA - (tableVA + off);
    if (distance < -maxDistance || distance >= maxDistance)
      diag(ctx, {u64(table + off - ctx.out.buf)},
           "<internal>:(.ARM.exidx+" + hex(off) + "): relocation R_ARM_PREL31 out of range: " +
               std::to_string(distance) + " is not in [" + std::to_string(-maxDistance) + ", " +
               std::to_string(maxDistance - 1) + "]");
    write<u32>(ctx, table + off, distance & 0x7fffffff);
    write<u32>(ctx, table + off + 4, cantUnwind);
  };
  for (const ExidxEntry &entry : std::span(entries).subspan(begin, end - begin)) {
    if (!entry.table) {
      writeCantUnwind(entry.off, codeAddress(ctx, entry));
      continue;
    }
    const ObjFile &file = *entry.file;
    const Sec &sec = file.secs[entry.table];
    const Rela *rels = file.rels(&sec);
    memcpy(table + entry.off, file.data + sec.off, sec.size);
    ctx.arch->relocate(ctx, file, sec, rels, rels + sec.numRel, table + entry.off, tableVA + entry.off);
  }
  if (isLast)
    writeCantUnwind(endOff, codeAddress(ctx, ctx.exidxEnd) + ctx.exidxEnd.file->secs[ctx.exidxEnd.code].size);
}
