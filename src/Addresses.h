//===- Addresses.h - Addresses of the output sections -----------*- C++ -*-===//

#pragma once
#include "Link.h"

namespace yauld {
// Assigns addresses, and creates thunks and relaxes code on the way.
void finalizeAddresses(Ctx &ctx);
// Decides whether the headers are in the first segment, or in none.
void allocateHeaders(Ctx &ctx);
} // namespace yauld
