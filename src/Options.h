//===- Options.h - The command line -----------------------------*- C++ -*-===//

#pragma once
#include "InputFiles.h"

namespace yauld {
// Does not return for --help, --version, and -v.
std::vector<Arg> parseCommandLine(Ctx &ctx, int argc, char **argv);
// Checks options against each other.
void checkOptions(Ctx &ctx);
void setPageSizes(Ctx &ctx);
// Finds Ctx::features.
void combineFeatures(Ctx &ctx);
// Reports what a file lacks.
void reportMissing(Ctx &ctx, Config::Report policy, const string &message);
} // namespace yauld
