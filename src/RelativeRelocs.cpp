//===- RelativeRelocs.cpp - Relative relocations --------------------------===//

// Collects the words that the dynamic loader adds the load base to, for .relr.dyn and .rela.dyn. They are found one
// input section at a time, with offsets that remain valid while the addresses change.

#include "Layout.h"
#include "LinkerScript.h"
#include <algorithm>
#include <utility>

using namespace yauld;

// Fills in Ctx::relativeWords and relativeParts with the sections that may have such words, by class and offset. This
// is a merge sort of 8 runs.
static void sortRelativeSections(Ctx &ctx) {
  struct Item {
    u64 key; // class and offset in the output section
    const Sec *sec;
    bool operator<(const Item &other) const { return key < other.key; }
  };
  constexpr u32 offsetBits = 40;
  constexpr u32 numRuns = 8;
  const u32 numItems = ctx.relativeSections.size;
  Item *items = alloc<Item>(numItems);
  Item *merged = alloc<Item>(numItems);
  auto startOfRun = [&](u64 run) { return numItems * run / numRuns; };
  parallelFor(ctx, numRuns, [&](size_t run) {
    const u64 first = startOfRun(run);
    const u64 last = startOfRun(run + 1);
    for (u64 i = first; i < last; ++i) {
      const Sec *sec = ctx.relativeSections[i];
      items[i] = {u64(sec->osec) << offsetBits | offsetOf(ctx, *sec), sec};
    }
    std::sort(items + first, items + last);
  });
  for (u32 width = 1; width < numRuns; width *= 2) {
    parallelFor(ctx, numRuns / width / 2, [&](size_t i) {
      const u64 first = startOfRun(2 * i * width);
      const u64 mid = startOfRun((2 * i + 1) * width);
      const u64 last = startOfRun((2 * i + 2) * width);
      std::merge(items + first, items + mid, items + mid, items + last, merged + first);
    });
    std::swap(items, merged);
  }

  ctx.relativeWords.reserve(numItems + 1); // one more for .got
  ctx.relativeWords.size = numItems;
  parallelFor(ctx, numItems, [&](size_t i) { ctx.relativeWords[i].sec = items[i].sec; }, 1024);
  for (u32 first = 0; first < numItems;) {
    const u32 cls = items[first].key >> offsetBits;
    auto isInClass = [&](const Item &item) { return item.key >> offsetBits == cls; };
    const u32 last = std::partition_point(items + first, items + numItems, isInClass) - items;
    ctx.relativeParts.push_back({int(cls), 0, first, last, 0});
    first = last;
  }
}

// Whether the output has a relative relocation for this one
static bool isRelative(Ctx &ctx, const ObjFile &file, const Rela &rel) {
  if (rel.type != ctx.arch->symbolicRel || !ctx.arg.pic)
    return false;
  // This spares targetOf() the lookup of the definition.
  if (rel.sym >= file.firstGlobal && ctx.symFlags[file.symId[rel.sym - file.firstGlobal]].load(relaxed) & Plain)
    return true;
  return targetOf(ctx, file, rel.sym).inImage();
}

u32 yauld::gotRelType(Ctx &ctx, const GotEntry &entry) {
  const Arch &arch = *ctx.arch;
  const bool isPreemptible = ctx.symFlags[entry.id].load(relaxed) & Preempt;
  // Then the offset in the TLS segment and the module are known.
  const bool isInExecutable = !isPreemptible && !ctx.arg.shared;
  if (entry.second)
    return entry.use == GotTlsGd && isPreemptible ? arch.tlsOffsetRel : 0;
  switch (entry.use) {
  case GotAddress: {
    if (isPreemptible)
      return arch.gotRel;
    if (!ctx.arg.pic)
      return 0;
    const Target target =
        entry.id ? targetOf(ctx, entry.id) : targetOf(ctx, *ctx.liveObjs[entry.local.file], entry.local.sym);
    return target.inImage() ? arch.relativeRel : 0;
  }
  case GotTlsDesc:
    return arch.tlsDescRel;
  case GotTlsIe:
    return isInExecutable ? 0 : arch.tlsGotRel;
  case GotTlsGd:
  case GotTlsLd:
    return isInExecutable ? 0 : arch.tlsModuleRel;
  default:
    return 0;
  }
}

// Finds the relative relocations of a section, in the order of their offsets.
static void collectWords(Ctx &ctx, RelativeWords &words) {
  const Sec &sec = *words.sec;
  const ObjFile &file = *ctx.objs[sec.file];
  const Rela *rels = file.rels(&sec);
  if (ctx.arg.relrPack)
    words.relr.reserve(sec.numRel);
  for (u32 i = 0; i < sec.numRel; ++i) {
    if (!isRelative(ctx, file, rels[i]))
      continue;
    if (usesRelr(ctx, sec, rels[i].offset) && !isTagged(ctx, file, rels[i].sym))
      words.relr.push(u64(rels[i].offset)); // a copy, as the field may be misaligned
    else
      words.rela.push(i);
  }
  if (!std::is_sorted(words.relr.begin(), words.relr.end()))
    std::sort(words.relr.begin(), words.relr.end());
  std::sort(words.rela.begin(), words.rela.end(), [&](u32 a, u32 b) { return rels[a].offset < rels[b].offset; });
}

static void countWords(Ctx &ctx, const RelativeWords &words) {
  if (words.relr.size)
    setFlag(ctx.hasRelr);
  if (words.rela.size)
    ctx.numRelative.fetch_add(words.rela.size, relaxed);
}

void yauld::collectRelative(Ctx &ctx) {
  sortRelativeSections(ctx);
  parallelFor(
      ctx, ctx.relativeWords.size,
      [&](size_t i) {
        collectWords(ctx, ctx.relativeWords[i]);
        countWords(ctx, ctx.relativeWords[i]);
      },
      16);

  addRelativeGot(ctx, 0);
  ctx.relaCount = ctx.numRelative;
}

void yauld::addRelativeGot(Ctx &ctx, u32 first) {
  RelativeWords got{&synSec(ctx, SynGot), {}, {}, 0};
  for (u32 i = first; i < ctx.gotEntries.size; ++i) {
    if (gotRelType(ctx, ctx.gotEntries[i]) != ctx.arch->relativeRel)
      continue;
    if (ctx.arg.relrPack && !isTagged(ctx, ctx.gotEntries[i]))
      got.relr.push(8 * u64(ctx.arch->gotHeaderEntries + i));
    else
      got.rela.push(i);
  }
  if (got.relr.size || got.rela.size) {
    countWords(ctx, got);
    ctx.relativeWords.push(got);
    ctx.relativeParts.push_back({got.sec->osec, 0, ctx.relativeWords.size - 1, ctx.relativeWords.size, 0});
  }
}

void yauld::orderRelative(Ctx &ctx) {
  auto byOffset = [&](const RelativeWords &a, const RelativeWords &b) {
    return offsetOf(ctx, *a.sec) < offsetOf(ctx, *b.sec);
  };
  for (RelativePart &part : ctx.relativeParts) {
    part.out = ctx.outOfClass[part.cls];
    // The order of these sections was not known before.
    if (ctx.outs[part.out].flags & SHF_LINK_ORDER || ctx.script->hasDescriptions) {
      RelativeWords *first = ctx.relativeWords.begin() + part.first;
      RelativeWords *last = ctx.relativeWords.begin() + part.last;
      if (!std::is_sorted(first, last, byOffset))
        std::sort(first, last, byOffset);
    }
  }
  std::stable_sort(
      ctx.relativeParts.begin(), ctx.relativeParts.end(),
      [&](const RelativePart &a, const RelativePart &b) { return ctx.outs[a.out].addr < ctx.outs[b.out].addr; });

  if (!ctx.numRelative)
    return;
  u32 numRela = 0;
  for (const RelativePart &part : ctx.relativeParts)
    for (u32 i = part.first; i < part.last; ++i) {
      ctx.relativeWords[i].firstRela = numRela;
      numRela += ctx.relativeWords[i].rela.size;
    }
}

namespace {
// An address in .relr.dyn stands for one word. The bitmaps that follow it, with the lowest bit set, stand for some of
// the next 63 words each.
class RelrEncoder {
public:
  RelrEncoder(Vec<u64> &out) : out(out) {}
  void add(u64 addr);
  void finish() {
    if (bitmap)
      out.push(bitmap << 1 | 1);
  }

private:
  static constexpr u32 bitmapBytes = 63 * 8;

  Vec<u64> &out;
  u64 base = 0; // of the bitmap
  u64 bitmap = 0;
  bool hasBase = false;
};
} // namespace

// Adds an address, which is greater than the previous one.
void RelrEncoder::add(u64 addr) {
  for (;;) {
    const u64 off = addr - base;
    if (hasBase && off < bitmapBytes && off % 8 == 0) {
      bitmap |= 1ull << (off / 8);
      return;
    }
    if (!hasBase || !bitmap)
      break;
    out.push(bitmap << 1 | 1);
    bitmap = 0;
    base += bitmapBytes;
  }
  out.push(addr);
  base = addr + 8;
  hasBase = true;
}

// If all output sections with relative relocations have moved by the same number of bytes, adds it to the addresses in
// .relr.dyn and returns true.
static bool moveRelr(Ctx &ctx) {
  // The offsets in output sections may change with descriptions.
  bool movedTogether = ctx.relr.size && !ctx.script->hasDescriptions;
  u64 distance = 0;
  for (RelativePart &part : ctx.relativeParts) {
    const u64 addr = ctx.outs[part.out].addr;
    const u64 partDistance = addr - part.addr;
    if (&part != &ctx.relativeParts[0] && partDistance != distance)
      movedTogether = false;
    distance = partDistance;
    part.addr = addr;
  }
  if (!movedTogether)
    return false;
  for (u64 &word : ctx.relr) {
    const bool isBitmap = word & 1;
    if (!isBitmap)
      word += distance;
  }
  return true;
}

bool yauld::encodeRelr(Ctx &ctx) {
  if (moveRelr(ctx))
    return false;
  const u32 oldSize = ctx.relr.size;
  ctx.relr.size = 0;
  RelrEncoder encoder(ctx.relr);
  for (const RelativePart &part : ctx.relativeParts)
    for (u32 i = part.first; i < part.last; ++i) {
      const RelativeWords &words = ctx.relativeWords[i];
      const u64 start = part.addr + offsetOf(ctx, *words.sec);
      for (u64 off : words.relr)
        encoder.add(start + off);
    }
  encoder.finish();
  // It must not shrink, or the addresses might never settle. Bitmaps without bits have no effect.
  if (ctx.relr.size < oldSize)
    log(ctx, ".relr.dyn needs " + std::to_string(oldSize - ctx.relr.size) + " padding word(s)");
  while (ctx.relr.size < oldSize)
    ctx.relr.push(1);
  return ctx.relr.size != oldSize;
}
