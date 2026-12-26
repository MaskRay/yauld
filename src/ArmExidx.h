//===- ArmExidx.h - .ARM.exidx ----------------------------------*- C++ -*-===//

#pragma once
#include "Link.h"

namespace yauld {
// Marks the sections of the input whose contents become part of the table: they have no places of their own.
void collectArmExidx(Ctx &ctx);
// Returns an estimate of the size, which is 0 if the output needs no table.
u64 estimateArmExidx(Ctx &ctx);
// Finds the entries of the table, which are in the order of addresses, and so sets its size.
void layoutArmExidx(Ctx &ctx);
// Writes the entries [begin, end) of Ctx::exidxEntries, and the one at the end after the last of them.
void writeArmExidx(Ctx &ctx, u32 begin, u32 end);
} // namespace yauld
