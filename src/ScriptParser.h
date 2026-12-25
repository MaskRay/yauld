//===- ScriptParser.h - Reading of linker scripts ---------------*- C++ -*-===//

#pragma once
#include "Link.h"

namespace yauld {
void readLinkerScript(Ctx &ctx, const Arg &arg);
void readDefsym(Ctx &ctx, string_view text);
void readVersionScripts(Ctx &ctx);
} // namespace yauld
