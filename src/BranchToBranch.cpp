// --branch-to-branch: a call of a function that starts with a jump goes to the target of the jump.
// (lld: applyBranchToBranchOptImpl)
#include "Arch.h"
#include "Layout.h"
#include "MarkLive.h"
#include <algorithm>

using namespace yauld;

namespace {
struct Jump {
  Sec *sec;
  u32 rel;    // of the jump
  i64 addend; // of the address that it goes to
};
} // namespace

static Redirect *findRedirect(Ctx &ctx, const Sec *s, u32 rel) {
  if (!(s->flags & SRedirected))
    return nullptr;
  std::vector<Redirect> &v = ctx.redirects.find(s)->second;
  auto it = std::lower_bound(v.begin(), v.end(), rel, [](const Redirect &r, u32 rel) { return r.index < rel; });
  return it != v.end() && it->index == rel ? &*it : nullptr;
}

// What a relocation refers to at present
static Redirect current(Ctx &ctx, const Sec *s, u32 rel) {
  if (Redirect *r = findRedirect(ctx, s, rel))
    return *r;
  return {rel, s->file, ctx.objs[s->file]->rels(s)[rel]};
}

static bool isSectionSymbol(Ctx &ctx, const Redirect &r) {
  return ctx.objs[r.file]->syms[r.rela.sym].type() == STT_SECTION;
}

// The jump at the symbol of r plus addend, if there is one. Its sec is null if not.
static Jump jumpAt(Ctx &ctx, const Redirect &r, i64 addend) {
  ObjFile &f = *ctx.objs[r.file];
  Sec *s;
  u64 value;
  if (Target t = targetOf(ctx, f, r.rela.sym); t.preempt || t.ifunc || t.undef || t.absolute)
    return {};
  if (r.rela.sym >= f.firstGlobal) {
    u32 id = f.symId[r.rela.sym - f.firstGlobal];
    s = ctx.symSec[id];
    if (!s || kindOf(ctx, id) != KDefined)
      return {};
    value = elfSym(ctx, id).value;
  } else {
    s = &f.secs[f.secOf(f.syms[r.rela.sym])];
    value = f.syms[r.rela.sym].value;
  }
  if ((s->flags & (SExec | SWrite | SPieces | SEh | SNobits)) != SExec)
    return {};
  const ObjFile &g = *ctx.objs[s->file];
  u64 off = value + addend;
  const Rela *rels = g.rels(s);
  if (off >= s->size || !ctx.arch->isJump(g.data + s->off + off))
    return {};
  const u64 field = off + ctx.arch->jumpField;
  const Rela *j = std::partition_point(rels, rels + s->numRel, [&](const Rela &x) { return x.offset < field; });
  while (j != rels + s->numRel && j->offset == field && ctx.arch->classOf(j->type) == CNone)
    ++j;
  if (j == rels + s->numRel || j->offset != field || !ctx.arch->isJumpRel(j->type))
    return {};
  return {s, u32(j - rels), current(ctx, s, j - rels).rela.addend - ctx.arch->branchAddend};
}

// The addend that selects the target of a call or jump: only section symbols have one.
static i64 targetAddend(Ctx &ctx, const Redirect &r) {
  return isSectionSymbol(ctx, r) ? r.rela.addend - ctx.arch->branchAddend : 0;
}

void yauld::redirectBranches(Ctx &ctx) {
  // Only relocations to a jump can change, and few are.
  std::vector<std::vector<std::pair<Sec *, u32>>> candidates(ctx.liveObjs.n);
  parallelFor(ctx, ctx.liveObjs.n, [&](size_t i) {
    ObjFile &f = *ctx.liveObjs[i];
    for (u32 k = firstSec; k < f.numSecs; ++k) {
      Sec &s = f.secs[k];
      if (!(f.state[k].load(relaxed) & Live) || (s.flags & (SAlloc | SPieces | SEh)) != SAlloc)
        continue;
      const Rela *rels = f.rels(&s);
      for (u32 j = 0; j < s.numRel; ++j)
        if (ctx.arch->isBranch(rels, j))
          if (Redirect r{j, f.id, rels[j]}; jumpAt(ctx, r, targetAddend(ctx, r)).sec)
            candidates[i].push_back({&s, j});
    }
  });
  // In order, as a later one sees where earlier ones go now.
  for (auto &v : candidates)
    for (auto [s, rel] : v) {
      Redirect r = current(ctx, s, rel);
      Jump to = jumpAt(ctx, r, targetAddend(ctx, r));
      // Jumps may form a circle.
      for (int i = 0; i < 5; ++i)
        if (Jump next = jumpAt(ctx, current(ctx, to.sec, to.rel), to.addend); next.sec)
          to = next;
        else
          break;
      Redirect last = current(ctx, to.sec, to.rel);
      i64 addend = last.rela.addend;
      if (!isSectionSymbol(ctx, r))
        addend += r.rela.addend - ctx.arch->branchAddend;
      last.index = rel;
      last.rela = {r.rela.offset, last.rela.type, last.rela.sym, addend};
      s->flags |= SRedirected;
      ctx.redirects[s].push_back(last);
    }
}

void yauld::relocateRedirected(Ctx &ctx, const ObjFile &f, const Sec &s, u8 *at, u64 va) {
  const Rela *rels = f.rels(&s), *r = rels;
  for (const Redirect &d : ctx.redirects.find(&s)->second) {
    ctx.arch->relocate(ctx, f, s, r, rels + d.index, at, va);
    ctx.arch->relocate(ctx, *ctx.objs[d.file], s, &d.rela, &d.rela + 1, at, va);
    r = rels + d.index + 1;
  }
  ctx.arch->relocate(ctx, f, s, r, rels + s.numRel, at, va);
}
