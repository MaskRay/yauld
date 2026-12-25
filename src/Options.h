//===- Options.h - The command line -----------------------------*- C++ -*-===//

#pragma once
#include "InputFiles.h"

namespace yauld {
// Does not return for --help, --version, and -v.
std::vector<Arg> parseCommandLine(Ctx &ctx, int argc, char **argv);
} // namespace yauld
