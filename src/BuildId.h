//===- BuildId.h - --build-id -----------------------------------*- C++ -*-===//

#pragma once
#include "Link.h"

namespace yauld {
constexpr u32 buildIdOffset = 16; // of the ID in .note.gnu.build-id
void writeBuildId(Ctx &ctx);
} // namespace yauld
