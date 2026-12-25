//===- DenseMap.cpp - Hash tables -----------------------------------------===//

#include "DenseMap.h"
#define XXH_INLINE_ALL
#include <xxhash.h>

using namespace yauld;

// The seed is that of LLVM without ABI-breaking checks.
u32 DenseHash<string_view>::operator()(string_view key) const {
  return XXH3_64bits(key.data(), key.size()) ^ 0xff51afd7ed558ccd;
}
