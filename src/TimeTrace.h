//===- TimeTrace.h - How long the phases of a link take ---------*- C++ -*-===//

#pragma once
#include "Link.h"

namespace yauld {
void startPhases(Ctx &ctx);
// Tells the end of a phase. If the environment variable YAULD_TIME is set, prints its time.
void phase(Ctx &ctx, const char *name);
void writeTimeTrace(Ctx &ctx);
} // namespace yauld
