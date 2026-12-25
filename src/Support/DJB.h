#pragma once
#include "Base.h"

namespace yauld {
// Returns the hash of the name after case folding by the rules of DWARF v5. Bytes that are not UTF-8 count as U+FFFD.
// (LLVM: caseFoldingDjbHash)
u32 caseFoldingDjbHash(string_view name, u32 hash = 5381);
} // namespace yauld
