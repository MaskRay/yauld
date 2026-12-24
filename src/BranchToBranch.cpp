//===- BranchToBranch.cpp - calls of functions that only jump -------------===//

// --branch-to-branch: a call or jump to a jump goes to the target of the latter. The relocations of the input stay as
// they are; Ctx::redirects has the ones that replace them. (lld: applyBranchToBranchOptImpl)

#include "Arch.h"
#include "Layout.h"
#include "MarkLive.h"
#include <algorithm>

using namespace yauld;

namespace {
struct Jump {
  // Null if there is no jump.
  Sec *sec;
  // The index of the relocation of the jump
  u32 rel;
  // The addend of the address that it goes to
  i64 addend;
};
} // namespace

// Returns what a relocation refers to at present.
static Redirect currentTarget(Ctx &ctx, const Sec *sec, u32 rel) {
  if (sec->flags & SRedirected) {
    std::vector<Redirect> &redirects = ctx.redirects.find(sec)->second;
    auto it = std::lower_bound(redirects.begin(), redirects.end(), rel,
                               [](const Redirect &redirect, u32 rel) { return redirect.index < rel; });
    if (it != redirects.end() && it->index == rel)
      return *it;
  }
  return {rel, sec->file, ctx.objs[sec->file]->rels(sec)[rel]};
}

static bool addendIsOffset(Ctx &ctx, const Redirect &redirect) {
  const ElfSym &sym = ctx.objs[redirect.file]->syms[redirect.rela.sym];
  return ctx.arch->addendIsOffset(redirect.rela.type, sym.type() == STT_SECTION);
}

// Returns the jump at the symbol of a relocation plus addend, if there is one.
static Jump jumpAt(Ctx &ctx, const Redirect &redirect, i64 addend) {
  ObjFile &file = *ctx.objs[redirect.file];
  const Target target = targetOf(ctx, file, redirect.rela.sym);
  if (target.preempt || target.ifunc || target.undef || target.absolute)
    return {};
  if (target.id && (kindOf(ctx, target.id) != KDefined || !ctx.symSec[target.id]))
    return {};

  const ElfSym &sym = target.id ? elfSym(ctx, target.id) : file.syms[redirect.rela.sym];
  Sec *sec = keptOf(ctx, target.id ? ctx.symSec[target.id] : &file.secs[file.secOf(sym)]);
  if ((sec->flags & (SExec | SWrite | SPieces | SEh | SNobits)) != SExec)
    return {};
  const ObjFile &targetFile = *ctx.objs[sec->file];
  const u64 offset = sym.value + addend;
  if (offset >= sec->size || !ctx.arch->isJump(targetFile.data + sec->off + offset))
    return {};

  // Find the relocation of the jump.
  const u64 field = offset + ctx.arch->jumpField;
  const Rela *rels = targetFile.rels(sec), *end = rels + sec->numRel;
  const Rela *rel = std::partition_point(rels, end, [&](const Rela &rel) { return rel.offset < field; });
  while (rel != end && rel->offset == field && ctx.arch->classOf(rel->type) == CNone)
    ++rel;
  if (rel == end || rel->offset != field || !ctx.arch->isJumpRel(rel->type))
    return {};
  const u32 index = rel - rels;
  return {sec, index, currentTarget(ctx, sec, index).rela.addend - ctx.arch->branchAddend};
}

// Returns the addend that selects the target of a call or jump.
static i64 targetAddend(Ctx &ctx, const Redirect &redirect) {
  return addendIsOffset(ctx, redirect) ? redirect.rela.addend - ctx.arch->branchAddend : 0;
}

// Redirects a relocation that refers to a jump.
static void redirect(Ctx &ctx, Sec *sec, u32 rel) {
  const Redirect original = currentTarget(ctx, sec, rel);
  Jump jump = jumpAt(ctx, original, targetAddend(ctx, original));
  // As lld, follow a chain of jumps for some steps only: it may be a circle.
  constexpr int maxSteps = 5;
  for (int i = 0; i < maxSteps; ++i) {
    const Jump next = jumpAt(ctx, currentTarget(ctx, jump.sec, jump.rel), jump.addend);
    if (!next.sec)
      break;
    jump = next;
  }

  Redirect last = currentTarget(ctx, jump.sec, jump.rel);
  i64 addend = last.rela.addend;
  if (!addendIsOffset(ctx, original))
    addend += original.rela.addend - ctx.arch->branchAddend;
  last.index = rel;
  const u32 type = ctx.arch->keepsBranchType ? original.rela.type : last.rela.type;
  last.rela = {original.rela.offset, type, last.rela.sym, addend};
  sec->flags |= SRedirected;
  ctx.redirects[sec].push_back(last);
}

// Finds the branches to a jump, and gives them the relocation of the jump. (lld: applyBranchToBranchOptImpl)
void yauld::redirectBranches(Ctx &ctx) {
  // Only relocations to a jump can change, and few are.
  struct Candidate {
    Sec *sec;
    u32 rel;
  };
  std::vector<std::vector<Candidate>> candidates(ctx.liveObjs.size);
  parallelFor(ctx, ctx.liveObjs.size, [&](size_t pos) {
    ObjFile &file = *ctx.liveObjs[pos];
    for (u32 i = firstSec; i < file.numSecs; ++i) {
      Sec &sec = file.secs[i];
      if (!(file.state[i].load(relaxed) & Live) || (sec.flags & (SAlloc | SPieces | SEh)) != SAlloc)
        continue;
      const Rela *rels = file.rels(&sec);
      for (u32 rel = 0; rel < sec.numRel; ++rel) {
        if (!ctx.arch->isBranch(rels, rel))
          continue;
        const Redirect current{rel, file.id, rels[rel]};
        if (jumpAt(ctx, current, targetAddend(ctx, current)).sec)
          candidates[pos].push_back({&sec, rel});
      }
    }
  });

  // One after another, because a later one sees where earlier ones go now.
  for (const std::vector<Candidate> &list : candidates)
    for (const Candidate &candidate : list)
      redirect(ctx, candidate.sec, candidate.rel);
}

void Arch::relocateRedirected(Ctx &ctx, const ObjFile &file, const Sec &sec, u8 *at, u64 va) const {
  const Rela *rels = file.rels(&sec);
  const Rela *next = rels;
  for (const Redirect &redirect : ctx.redirects.find(&sec)->second) {
    relocate(ctx, file, sec, next, rels + redirect.index, at, va);
    // The symbol is one of another file.
    relocate(ctx, *ctx.objs[redirect.file], sec, &redirect.rela, &redirect.rela + 1, at, va);
    next = rels + redirect.index + 1;
  }
  relocate(ctx, file, sec, next, rels + sec.numRel, at, va);
}
