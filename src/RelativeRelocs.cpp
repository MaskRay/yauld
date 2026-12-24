//===- RelativeRelocs.cpp - Relative relocations ------------------------===//

// Collects the words that the dynamic loader adds the load base to, for .relr.dyn and .rela.dyn.

#include "Layout.h"
#include "LinkerScript.h"
#include <algorithm>
#include <utility>

using namespace yauld;

static void sortRelative(Ctx &ctx) {
  struct Item {
    u64 key; // class and offset
    const Sec *sec;
    bool operator<(const Item &o) const { return key < o.key; }
  };
  constexpr u32 offsetBits = 40, numRuns = 8;
  const u32 n = ctx.relativeSections.n;
  Item *items = alloc<Item>(n), *merged = alloc<Item>(n);
  auto start = [&](u64 run) { return n * run / numRuns; };
  parallelFor(ctx, numRuns, [&](size_t r) {
    for (u32 i = start(r); i < start(r + 1); ++i) {
      const Sec *s = ctx.relativeSections[i];
      items[i] = {u64(s->osec) << offsetBits | offsetOf(ctx, *s), s};
    }
    std::sort(items + start(r), items + start(r + 1));
  });
  for (u32 width = 1; width < numRuns; width *= 2) {
    parallelFor(ctx, numRuns / width / 2, [&](size_t i) {
      const u64 first = start(2 * i * width), mid = start((2 * i + 1) * width), last = start((2 * i + 2) * width);
      std::merge(items + first, items + mid, items + mid, items + last, merged + first);
    });
    std::swap(items, merged);
  }
  ctx.relativeWords.reserve(n + 1);
  ctx.relativeWords.n = n;
  parallelFor(ctx, n, [&](size_t i) { ctx.relativeWords[i].sec = items[i].sec; }, 1024);
  for (u32 i = 0; i < n;) {
    const u32 first = i, cls = items[i].key >> offsetBits;
    i = std::partition_point(items + i, items + n, [&](const Item &x) { return x.key >> offsetBits == cls; }) - items;
    ctx.relativeParts.push_back({int(cls), 0, first, i, 0});
  }
}

static bool isRelative(Ctx &ctx, const ObjFile &f, const Rela &r) {
  if (r.type != ctx.arch->symbolicRel || !ctx.arg.pic)
    return false;
  if (r.sym >= f.firstGlobal && ctx.symFlags[f.symId[r.sym - f.firstGlobal]].load(relaxed) & Plain)
    return true;
  return targetOf(ctx, f, r.sym).inImage();
}

u32 yauld::gotRelType(Ctx &ctx, const GotEntry &g) {
  const Arch &arch = *ctx.arch;
  const bool preempt = ctx.symFlags[g.id].load(relaxed) & Preempt;
  if (g.second)
    return g.use == GotTlsGd && preempt ? arch.tlsOffsetRel : 0;
  switch (g.use) {
  case GotAddress:
    if (preempt)
      return arch.gotRel;
    return ctx.arg.pic &&
                   (g.id ? targetOf(ctx, g.id) : targetOf(ctx, *ctx.liveObjs[g.local.file], g.local.sym)).inImage()
               ? arch.relativeRel
               : 0;
  case GotTlsDesc:
    return arch.tlsDescRel;
  case GotTlsIe:
    return arch.tlsGotRel;
  case GotTlsGd:
  case GotTlsLd:
    return arch.tlsModuleRel;
  default:
    return 0;
  }
}

void yauld::collectRelative(Ctx &ctx) {
  sortRelative(ctx);
  Vec<RelativeWords> &all = ctx.relativeWords;
  auto count = [&](const RelativeWords &w) {
    if (w.relr.n)
      setFlag(ctx.hasRelr);
    if (w.rela.n)
      ctx.numRelative.fetch_add(w.rela.n, relaxed);
  };
  parallelFor(
      ctx, all.n,
      [&](size_t i) {
        RelativeWords &w = all[i];
        const ObjFile &f = *ctx.objs[w.sec->file];
        const Rela *rels = f.rels(w.sec);
        if (ctx.arg.relrPack)
          w.relr.reserve(w.sec->numRel);
        for (u32 k = 0; k < w.sec->numRel; ++k)
          if (isRelative(ctx, f, rels[k])) {
            if (usesRelr(ctx, *w.sec, rels[k].offset))
              w.relr.push(u64(rels[k].offset)); // may be misaligned
            else
              w.rela.push(k);
          }
        if (!std::is_sorted(w.relr.begin(), w.relr.end()))
          std::sort(w.relr.begin(), w.relr.end());
        std::sort(w.rela.begin(), w.rela.end(), [&](u32 a, u32 b) { return rels[a].offset < rels[b].offset; });
        count(w);
      },
      16);
  RelativeWords got{ctx.synFile->secs + firstSec + SynGot, {}, {}, 0};
  for (u32 i = 0; i < ctx.gotEntries.n; ++i)
    if (gotRelType(ctx, ctx.gotEntries[i]) == ctx.arch->relativeRel) {
      if (ctx.arg.relrPack)
        got.relr.push(8 * i);
      else
        got.rela.push(i);
    }
  if (got.relr.n || got.rela.n) {
    count(got);
    all.push(got);
    ctx.relativeParts.push_back({got.sec->osec, 0, all.n - 1, all.n, 0});
  }
}

// In the order of the addresses
void yauld::orderRelative(Ctx &ctx) {
  auto byOffset = [&](auto &a, auto &b) { return offsetOf(ctx, *a.sec) < offsetOf(ctx, *b.sec); };
  for (RelativePart &p : ctx.relativeParts) {
    p.out = ctx.outOfClass[p.cls];
    if (ctx.outs[p.out].flags & SHF_LINK_ORDER || ctx.script->hasDescriptions) // Their order was not known before.
      if (auto b = ctx.relativeWords.begin() + p.first, e = ctx.relativeWords.begin() + p.last;
          !std::is_sorted(b, e, byOffset))
        std::sort(b, e, byOffset);
  }
  std::stable_sort(
      ctx.relativeParts.begin(), ctx.relativeParts.end(),
      [&](const RelativePart &a, const RelativePart &b) { return ctx.outs[a.out].addr < ctx.outs[b.out].addr; });
  u32 n = 0;
  for (RelativePart &p : ctx.relativeParts)
    for (u32 k = p.first; k < p.last && ctx.numRelative; ++k) {
      ctx.relativeWords[k].firstRela = n;
      n += ctx.relativeWords[k].rela.n;
    }
}

// Returns whether the size changed.
bool yauld::encodeRelr(Ctx &ctx) {
  u32 old = ctx.relr.n;
  u64 moved = 0;
  bool together = old && !ctx.script->hasDescriptions; // whose offsets in output sections may change
  for (RelativePart &p : ctx.relativeParts) {
    u64 addr = ctx.outs[p.out].addr, by = addr - p.addr;
    together &= &p == &ctx.relativeParts[0] || by == moved;
    moved = by;
    p.addr = addr;
  }
  if (together) { // the bitmaps stay
    for (u64 &w : ctx.relr)
      w += w & 1 ? 0 : moved;
    return false;
  }
  ctx.relr.n = 0;
  u64 base = 0, bitmap = 0;
  bool open = false; // words relative to base may follow
  for (RelativePart &p : ctx.relativeParts)
    for (u32 k = p.first; k < p.last; ++k) {
      const RelativeWords &w = ctx.relativeWords[k];
      u64 start = p.addr + offsetOf(ctx, *w.sec);
      for (u64 off : w.relr) {
        u64 a = start + off;
        for (;;) {
          u64 d = a - base;
          if (open && d < 63 * 8 && d % 8 == 0) {
            bitmap |= 1ull << (d / 8);
            break;
          }
          if (open && bitmap) {
            ctx.relr.push(bitmap << 1 | 1);
            bitmap = 0;
            base += 63 * 8;
            continue;
          }
          ctx.relr.push(a);
          base = a + 8;
          open = true;
          break;
        }
      }
    }
  if (bitmap)
    ctx.relr.push(bitmap << 1 | 1);
  while (ctx.relr.n < old)
    ctx.relr.push(1);
  return ctx.relr.n != old;
}
