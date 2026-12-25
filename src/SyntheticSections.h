//===- SyntheticSections.h - The sections of the linker ---------*- C++ -*-===//

#pragma once
#include "Link.h"

namespace yauld {
void createSyntheticSections(Ctx &ctx);
// Adds those that are needed to the output sections.
void addSyntheticSections(Ctx &ctx, u64 ehFrameSize);
// Sets sh_link and sh_info.
void linkSyntheticSections(Ctx &ctx);
} // namespace yauld
