//===- ICF.h - Identical code folding ---------------------------*- C++ -*-===//

#pragma once
#include "Link.h"

namespace yauld {
// Folds equal sections, for --icf.
void foldSections(Ctx &ctx);
} // namespace yauld
