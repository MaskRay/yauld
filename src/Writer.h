//===- Writer.h - The contents of the output file ---------------*- C++ -*-===//

#pragma once
#include "Link.h"

namespace yauld {
void writeOutput(Ctx &ctx);
// Gives some output sections without SHF_ALLOC their compressed contents.
void compressSections(Ctx &ctx);
} // namespace yauld
