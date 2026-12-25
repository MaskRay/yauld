//===- SectionOrder.h - The order of input sections -------------*- C++ -*-===//

#pragma once
#include "Link.h"

namespace yauld {
// --symbol-ordering-file
void readSymbolOrder(Ctx &ctx);
// For --call-graph-profile-sort
void readCallGraph(Ctx &ctx);
// Orders sections within each input section description.
void sortSections(Ctx &ctx);
} // namespace yauld
