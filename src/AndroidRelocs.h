//===- AndroidRelocs.h - --pack-dyn-relocs=android --------------*- C++ -*-===//

#pragma once
#include "Link.h"

namespace yauld {
// Computes .rela.dyn for --pack-dyn-relocs=android. Returns whether its size has changed.
bool encodeAndroidRelocs(Ctx &ctx);
} // namespace yauld
