//===- GdbIndex.h - --gdb-index ---------------------------------*- C++ -*-===//

#pragma once
#include "Link.h"

namespace yauld {
// A size of 0 means that there is no such section in the output. Tasks write it in parallel.
void createGdbIndex(Ctx &ctx);
u64 sizeOfGdbIndex(Ctx &ctx);
u32 numGdbIndexTasks(Ctx &ctx);
void writeGdbIndex(Ctx &ctx, u8 *buf, u32 task);
} // namespace yauld
