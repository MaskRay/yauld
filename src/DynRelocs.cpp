//===- DynRelocs.cpp - Dynamic relocations and the GOT --------------------===//

// Collects the words that the dynamic loader adds the load base to, for .relr.dyn and .rela.dyn. They are found one
// input section at a time, with offsets that remain valid while the addresses change. Writes all dynamic relocations.

#include "DynRelocs.h"
#include "Arch.h"
#include "Layout.h"
#include "LinkerScript.h"
#include "Memtag.h"
#include "Relocations.h"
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

// Returns the type of the dynamic relocation of a GOT entry, or 0.
static u32 gotRelType(Ctx &ctx, const GotEntry &entry) {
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
      got.relr.push(ctx.arch->elf.word * u64(ctx.arch->gotHeaderEntries + i));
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
// the next 63 words each, or 31 if Word is u32.
template <class Word> class RelrEncoder {
public:
  RelrEncoder(Vec<u64> &out) : out(out) {}
  void add(u64 addr);
  void finish() {
    if (bitmap)
      out.push(bitmap << 1 | 1);
  }

private:
  static constexpr u32 wordSize = sizeof(Word);
  static constexpr u32 bitmapBytes = (8 * wordSize - 1) * wordSize;

  Vec<u64> &out;
  u64 base = 0; // of the bitmap
  u64 bitmap = 0;
  bool hasBase = false;
};
} // namespace

// Adds an address, which is greater than the previous one.
template <class Word> void RelrEncoder<Word>::add(u64 addr) {
  for (;;) {
    const u64 off = addr - base;
    if (hasBase && off < bitmapBytes && off % wordSize == 0) {
      bitmap |= 1ull << (off / wordSize);
      return;
    }
    if (!hasBase || !bitmap)
      break;
    out.push(bitmap << 1 | 1);
    bitmap = 0;
    base += bitmapBytes;
  }
  out.push(addr);
  base = addr + wordSize;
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

template <class Word> static void encodeRelativeParts(Ctx &ctx) {
  RelrEncoder<Word> encoder(ctx.relr);
  for (const RelativePart &part : ctx.relativeParts)
    for (u32 i = part.first; i < part.last; ++i) {
      const RelativeWords &words = ctx.relativeWords[i];
      const u64 start = part.addr + offsetOf(ctx, *words.sec);
      for (u64 off : words.relr)
        encoder.add(start + off);
    }
  encoder.finish();
}

bool yauld::encodeRelr(Ctx &ctx) {
  if (moveRelr(ctx))
    return false;
  const u32 oldSize = ctx.relr.size;
  ctx.relr.size = 0;
  if (ctx.arch->elf.word == 8)
    encodeRelativeParts<u64>(ctx);
  else
    encodeRelativeParts<u32>(ctx);
  // It must not shrink, or the addresses might never settle. Bitmaps without bits have no effect.
  if (ctx.relr.size < oldSize)
    log(ctx, ".relr.dyn needs " + std::to_string(oldSize - ctx.relr.size) + " padding word(s)");
  while (ctx.relr.size < oldSize)
    ctx.relr.push(1);
  return ctx.relr.size != oldSize;
}

// Returns the number of relocations in .rela.dyn.
u64 yauld::countDynRelocs(Ctx &ctx) {
  u64 count = ctx.numRelative + ctx.dynRelocs.size;
  for (const GotEntry &entry : ctx.gotEntries) {
    const u32 type = gotRelType(ctx, entry);
    if (type && type != ctx.arch->relativeRel)
      ++count;
  }
  for (const CopiedSym &copied : ctx.copiedSyms)
    if (!copied.alias)
      ++count;
  return sectionOfIrelative(ctx) == SynRelaDyn ? count + ctx.ifuncs.size : count;
}

// Writing the GOT and dynamic relocations

// Returns the addend of the dynamic relocation of a GOT entry or, if it has none, its contents.
static u64 gotValue(Ctx &ctx, const GotEntry &entry) {
  const bool isModuleId = entry.use == GotTlsLd || (entry.use == GotTlsGd && !entry.second);
  const bool isPreemptible = ctx.symFlags[entry.id].load(relaxed) & Preempt;
  if (entry.use == GotTlsLd && entry.second)
    return 0; // the offset that __tls_get_addr is to add
  if (isModuleId && !isPreemptible && !ctx.arg.shared)
    return 1; // that of the executable
  if (isModuleId || isPreemptible)
    return 0;
  u64 va;
  bool isUndefined;
  if (entry.id) {
    va = addressOf(ctx.symVA[entry.id]);
    isUndefined = kindOf(ctx, entry.id) != KDefined;
  } else {
    const ObjFile &file = *ctx.liveObjs[entry.local.file];
    const u32 symIndex = entry.local.sym;
    va = targetVA(ctx, file, {0, 0, symIndex, 0}, file.localVA[symIndex]);
    isUndefined = targetOf(ctx, file, symIndex).undef;
  }
  if (entry.use == GotAddress)
    return va;
  const bool isTpOffset = entry.use == GotTlsIe && !ctx.arg.shared;
  if (!isUndefined)
    va -= isTpOffset ? ctx.threadPointer : ctx.tlsBase;
  return entry.use == GotTlsGd ? va - ctx.arch->dtpBias : va;
}

void yauld::computeRelative(Ctx &ctx, const RelativeWords &words, Rela *out) {
  const u32 type = ctx.arch->relativeRel;
  if (words.sec == &synSec(ctx, SynGot)) {
    for (u32 i : words.rela)
      *out++ = {gotEntryVA(ctx, i + 1), type, 0, i64(gotValue(ctx, ctx.gotEntries[i]))};
    return;
  }

  const ObjFile &file = *ctx.objs[words.sec->file];
  const u64 secVA = ctx.outs[ctx.outOfClass[words.sec->osec]].addr + offsetOf(ctx, *words.sec);
  for (u32 i : words.rela) {
    const Rela &rel = file.rels(words.sec)[i];
    *out++ = {secVA + rel.offset, type, 0, i64(targetVA(ctx, file, rel, symbolVA(ctx, file, rel.sym)))};
  }
}

// Whether the output has relocations as they are in memory
static bool writesRelaAsInMemory(Ctx &ctx) {
  return ctx.arg.isRela && ctx.arch->elf.word == 8 && !ctx.arch->elf.isBigEndian;
}

// Writes dynamic relocations, without the addends for -z rel.
static void writeRels(Ctx &ctx, u8 *at, const Vec<Rela> &rels) {
  const u32 relSize = dynRelSize(ctx);
  ctx.out.prepare(at - ctx.out.buf, rels.size * relSize);
  if (writesRelaAsInMemory(ctx)) {
    memcpy(at, rels.data, rels.size * sizeof(Rela));
    return;
  }
  for (const Rela &rel : rels) {
    if (ctx.arch->elf.word == 8) {
      writeArray(ctx, at, (const u64 *)&rel, relSize / sizeof(u64));
    } else {
      write<Rel32>(ctx, at, {u32(rel.offset), rel.sym << 8 | rel.type});
      if (ctx.arg.isRela)
        write<u32>(ctx, at + sizeof(Rel32), rel.addend);
    }
    at += relSize;
  }
}

void yauld::writeRelative(Ctx &ctx, const RelativeWords &words) {
  u8 *at = synAt(ctx, SynRelaDyn) + u64(words.firstRela) * dynRelSize(ctx);
  if (writesRelaAsInMemory(ctx)) {
    ctx.out.prepare(at - ctx.out.buf, words.rela.size * sizeof(Rela));
    computeRelative(ctx, words, (Rela *)at);
    return;
  }
  Vec<Rela> rels;
  rels.reserve(words.rela.size);
  rels.size = words.rela.size;
  computeRelative(ctx, words, rels.data);
  writeRels(ctx, at, rels);
}

static Rela irelativeOf(Ctx &ctx, const Ifunc &ifunc) {
  return {gotPltEntryVA(ctx, ifunc.plt), ctx.arch->irelativeRel, 0, i64(ifunc.resolver)};
}

Vec<Rela> yauld::computeOtherDynRelocs(Ctx &ctx) {
  Vec<Rela> rela;
  for (const DynReloc &rel : ctx.dynRelocs) {
    const u64 secVA = ctx.outs[ctx.outOfClass[rel.sec->osec]].addr + offsetOf(ctx, *rel.sec);
    rela.push({secVA + rel.off, rel.type, slotsOf(ctx, rel.sym).dynsym, rel.addend});
  }
  for (const CopiedSym &copied : ctx.copiedSyms)
    if (!copied.alias)
      rela.push({addressOf(ctx.symVA[copied.id]), ctx.arch->copyRel, slotsOf(ctx, copied.id).dynsym, 0});
  for (u32 i = 0; i < ctx.gotEntries.size; ++i) {
    const GotEntry &entry = ctx.gotEntries[i];
    const u32 type = gotRelType(ctx, entry);
    const bool isPreemptible = ctx.symFlags[entry.id].load(relaxed) & Preempt;
    if (type && type != ctx.arch->relativeRel)
      rela.push(
          {gotEntryVA(ctx, i + 1), type, isPreemptible ? slotsOf(ctx, entry.id).dynsym : 0, i64(gotValue(ctx, entry))});
  }
  return rela;
}

void yauld::writeGot(Ctx &ctx) {
  u8 *header = synAt(ctx, SynGot);
  if (!header)
    return;
  const u32 headerEntries = ctx.arch->gotHeaderEntries;
  const u32 wordSize = ctx.arch->elf.word;
  if (headerEntries)
    writeWord(ctx, header, synAddr(ctx, SynDynamic));
  u8 *got = header + wordSize * headerEntries;
  for (u32 i = 0; i < ctx.gotEntries.size; ++i) {
    const GotEntry &entry = ctx.gotEntries[i];
    const u32 type = gotRelType(ctx, entry);
    const bool isRelative = type == ctx.arch->relativeRel;
    bool hasContents;
    if (entry.use == GotTlsDesc) // The second entry of a TLS descriptor stores the addend.
      hasContents = entry.second && ctx.arg.applyDynamicRelocs;
    else
      hasContents = !type || ctx.arg.applyDynamicRelocs || (isRelative && ctx.arg.relrPack);
    if (hasContents)
      writeWord(ctx, got + wordSize * i, gotValue(ctx, entry));
  }
}

// Writes the relocations of .rela.dyn that are not R_*_RELATIVE, or with --pack-dyn-relocs=android all.
void yauld::writeDynRelocs(Ctx &ctx) {
  u8 *at = synAt(ctx, SynRelaDyn);
  if (ctx.arg.androidPack) {
    if (at) {
      ctx.out.prepare(at - ctx.out.buf, ctx.androidRelocs.size());
      memcpy(at, ctx.androidRelocs.data(), ctx.androidRelocs.size());
    }
    return;
  }
  // The sort below leaves relocations of the same place in an order that depends on the one before, so start from that
  // of the input. The threads have found those of a section one after another.
  std::stable_sort(ctx.dynRelocs.begin(), ctx.dynRelocs.end(), [&](const DynReloc &a, const DynReloc &b) {
    if (a.sec->file == b.sec->file)
      return a.sec < b.sec;
    return ctx.objs[a.sec->file]->pos < ctx.objs[b.sec->file]->pos;
  });
  Vec<Rela> rela = computeOtherDynRelocs(ctx);
  std::sort(rela.begin(), rela.end(),
            [](const Rela &a, const Rela &b) { return a.sym != b.sym ? a.sym < b.sym : a.offset < b.offset; });
  for (const Ifunc &ifunc : ctx.ifuncs)
    rela.push(irelativeOf(ctx, ifunc));
  if (rela.size)
    writeRels(ctx, at + u64(dynRelSize(ctx)) * ctx.numRelative, rela);
}

void yauld::writeRelaPlt(Ctx &ctx) {
  Vec<Rela> rela;
  for (u32 i = 0; i < ctx.pltSyms.size; ++i) {
    const i64 addend = ctx.arg.zMarkPlt ? pltEntryVA(ctx, i + 1) : 0;
    rela.push({gotPltEntryVA(ctx, i + 1), ctx.arch->pltRel, slotsOf(ctx, ctx.pltSyms[i]).dynsym, addend});
  }
  if (sectionOfIrelative(ctx) == SynRelaPlt)
    for (const Ifunc &ifunc : ctx.ifuncs)
      rela.push(irelativeOf(ctx, ifunc));
  if (rela.size)
    writeRels(ctx, synAt(ctx, SynRelaPlt), rela);
}
