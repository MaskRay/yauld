#pragma once
#include "Base.h"
#include <span>
#include <vector>

namespace yauld::codelayout {
struct Call { // from one function to another one
  u32 from, to;
  u64 count; // not 0
};
// The functions, by index into sizes
std::vector<u32> sort(std::span<const u64> sizes, std::span<const Call> calls);
} // namespace yauld::codelayout
