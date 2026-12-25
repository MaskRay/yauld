//===- GotRelax.h - GOT loads that are relaxed ------------------*- C++ -*-===//

#pragma once
#include "Link.h"

namespace yauld {
// Adds GOT entries for relaxed relocations whose symbols are too far away. Returns whether there are new ones.
// (lld: X86_64::relaxOnce)
bool restoreGotLoads(Ctx &ctx);
// Whether all addresses are within 2 GiB, from 0 if the output is not position-independent
bool isSmallImage(Ctx &ctx);
} // namespace yauld
