//===- Reports.h - Files and messages about the link ------------*- C++ -*-===//

#pragma once
#include "Link.h"

namespace yauld {
// Opens a file, or standard output if the path is "-". A report with the path of another one is appended to it.
// Returns null after an error.
FILE *openReport(Ctx &ctx, const string &path, const char *cannotOpen = "cannot open ");
void closeReport(Ctx &ctx, FILE *file, const string &path);
// Closes the file, and returns whether all writes have succeeded.
bool isWritten(FILE *file);
// --dependency-file, on any thread
void writeDependencyFile(Ctx &ctx);
// For --warn-backrefs, --print-archive-stats and --why-extract
void reportExtractions(Ctx &ctx);
} // namespace yauld
