//===- DebugNames.h - --debug-names -----------------------------*- C++ -*-===//

#pragma once
#include "Link.h"

namespace yauld {
void mergeDebugNames(Ctx &ctx);
u64 sizeOfDebugNames(Ctx &ctx);
// This needs the addresses.
void relocateDebugNames(Ctx &ctx);
u32 numDebugNamesTasks();
void writeDebugNames(Ctx &ctx, u8 *buf, u32 task);
} // namespace yauld
