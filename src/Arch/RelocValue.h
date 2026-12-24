//===- RelocValue.h - What a relocation evaluates to ------------*- C++ -*-===//

// The part of applying a relocation that is the same for all targets

#pragma once
#include "../Arch.h"
#include "../Layout.h"

namespace yauld {
// What a relocation in a section with SHF_ALLOC stands for
struct RelocValue {
  Target target;
  // Whether .rela.dyn has a relocation for the place
  bool hasDynRel;
  // Whether the place keeps its contents, because that relocation has the addend. Then the rest is unset.
  bool isUnused;
  // S + A. For a TLS symbol, S is its offset in the TLS segment.
  u64 value;
  // S + A minus the thread pointer
  i64 tpOffset;
};

// symVA: as in targetVA()
inline RelocValue resolve(Ctx &ctx, const ObjFile &file, const Sec &sec, const Rela &rel, u64 symVA) {
  RelocValue result{};
  const Target target = result.target = targetOf(ctx, file, rel.sym);
  const RelClass cls = ctx.arch->classOf(rel.type);
  if (cls == CWord || (cls == CSize && target.preempt)) {
    if (target.preempt)
      result.hasDynRel = mayHaveDynRel(ctx, sec) && (!target.undef || ctx.arg.pic);
    else
      result.hasDynRel = ctx.arg.pic && target.inImage() && !usesRelr(ctx, sec, rel.offset);
  }
  result.isUnused = result.hasDynRel && !ctx.arg.applyDynamicRelocs;
  if (result.isUnused)
    return result;

  result.value = targetVA(ctx, file, rel, symVA);
  result.tpOffset = rel.addend;
  if (!target.undef) {
    result.tpOffset = result.value - ctx.threadPointer;
    // As in lld, the value of a script's symbol that is not STT_TLS is an offset in the TLS segment.
    if (!target.tls)
      result.tpOffset += ctx.tlsBase;
  }
  if (target.tls && !target.undef)
    result.value -= ctx.tlsBase;
  return result;
}
} // namespace yauld
