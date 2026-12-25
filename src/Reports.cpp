//===- Reports.cpp - Files and messages about the link --------------------===//

#include "Reports.h"
#include "Diagnostics.h"
#include <algorithm>
#include <cerrno>
#include <unordered_map>
#include <utility>

using namespace yauld;

// Report files

FILE *yauld::openReport(Ctx &ctx, const string &path, const char *cannotOpen) {
  if (path == "-")
    return stdout;
  const bool isNew = ctx.openedReports.insert(path).second;
  FILE *file = fopen(path.c_str(), isNew ? "w" : "a");
  if (!file)
    error(ctx, cannotOpen + path + ": " + strerror(errno));
  return file;
}

bool yauld::isWritten(FILE *file) {
  // fclose() does not tell whether an earlier write has failed.
  const bool hasFailed = ferror(file);
  const int status = file == stdout ? fflush(file) : fclose(file);
  return !status && !hasFailed;
}

void yauld::closeReport(Ctx &ctx, FILE *file, const string &path) {
  if (!isWritten(file))
    error(ctx, "cannot write " + path + ": " + strerror(errno));
}

// --warn-backrefs
static void warnBackrefs(Ctx &ctx) {
  std::vector<std::pair<u32, Backref>> backrefs(ctx.backrefs.begin(), ctx.backrefs.end());
  std::sort(backrefs.begin(), backrefs.end(), [](auto &a, auto &b) { return a.second.index < b.second.index; });

  for (const auto &[id, backref] : backrefs) {
    const string to = fileName(ctx, backref.file);
    // For example, *.o is for files between --start-lib and --end-lib, and *.a(*.o) for members of archives.
    const std::vector<GlobPattern> &patterns = ctx.arg.warnBackrefsExclude;
    if (std::any_of(patterns.begin(), patterns.end(), [&](const GlobPattern &pattern) { return pattern.match(to); }))
      continue;
    warn(ctx, "backward reference detected: " + str(symName(ctx, id)) + " in " + fileName(ctx, backref.from) +
                  " refers to " + to);
  }
}

// --print-archive-stats
static void printArchiveStats(Ctx &ctx) {
  const string &path = ctx.arg.printArchiveStats;
  FILE *out = openReport(ctx, path, "--print-archive-stats=: cannot open ");
  if (!out)
    return;

  std::unordered_map<string_view, u32> numExtracted;
  for (const ObjFile *file : ctx.liveObjs)
    if (!file->member.empty())
      ++numExtracted[file->path];

  fputs("members\textracted\tarchive\n", out);
  for (const auto &[archive, numMembers] : ctx.archiveUses) {
    // An archive that is listed again has no more members to extract.
    const u32 num = std::exchange(numExtracted[archive], 0);
    fprintf(out, "%u\t%u\t%s\n", numMembers, num, archive.c_str());
  }
  closeReport(ctx, out, path);
}

// --why-extract
static void printExtractions(Ctx &ctx) {
  const string &path = ctx.arg.whyExtract;
  FILE *out = openReport(ctx, path, "cannot open --why-extract= file ");
  if (!out)
    return;
  fputs("reference\textracted\tsymbol\n", out);
  for (const Extraction &extraction : ctx.extractions)
    fprintf(out, "%s\t%s\t%s\n", extraction.from.c_str(), fileName(ctx, extraction.file).c_str(),
            demangleId(ctx, extraction.id).c_str());
  closeReport(ctx, out, path);
}

void yauld::reportExtractions(Ctx &ctx) {
  warnBackrefs(ctx);
  if (!ctx.arg.printArchiveStats.empty())
    printArchiveStats(ctx);
  if (!ctx.arg.whyExtract.empty())
    printExtractions(ctx);
}

// --dependency-file

// Removes "." and ".." components and repeated slashes. (LLVM: sys::path::remove_dots)
static string removeDots(const string &path) {
  const bool isAbsolute = path[0] == '/';
  std::vector<string_view> components;
  for (size_t i = 0; i < path.size();) {
    const size_t end = std::min(path.find('/', i), path.size());
    const string_view component = string_view(path).substr(i, end - i);
    i = end + 1;
    if (component.empty() || component == ".")
      continue;
    if (component == ".." && !components.empty() && components.back() != "..")
      components.pop_back();
    else if (component != ".." || !isAbsolute)
      components.push_back(component);
  }

  string result = isAbsolute ? "/" : "";
  for (size_t i = 0; i < components.size(); ++i) {
    if (i)
      result += "/";
    result += components[i];
  }
  return result;
}

// Quotes a file name for make. (lld: writeDependencyFile)
static string quoteForMake(string path) {
  // As in lld, a backslash becomes a slash, unless there are two. (LLVM: path::native)
  for (size_t i = 0; i < path.size(); ++i)
    if (path[i] == '\\') {
      if (i + 1 < path.size() && path[i + 1] == '\\')
        ++i;
      else
        path[i] = '/';
    }
  path = removeDots(path);

  string result;
  for (size_t i = 0; i < path.size(); ++i) {
    if (path[i] == '#' || path[i] == ' ')
      result += '\\';
    // Backslashes before a space need to be doubled.
    if (path[i] == ' ')
      for (size_t j = i; j > 0 && path[j - 1] == '\\'; --j)
        result += '\\';
    if (path[i] == '$')
      result += '$';
    result += path[i];
  }
  return result;
}

void yauld::writeDependencyFile(Ctx &ctx) {
  FILE *file = ctx.dependencyFile;
  if (!file)
    return;
  string rule = ctx.arg.output + ":";
  // An empty rule for each input, so that make does not fail if one is removed.
  string emptyRules;
  for (const string &path : ctx.dependencies) {
    const string quoted = quoteForMake(path);
    rule += " \\\n " + quoted;
    emptyRules += "\n" + quoted + ":\n";
  }
  fputs((rule + "\n" + emptyRules).c_str(), file);
  if (!isWritten(file))
    diag(ctx, {}, "cannot write " + ctx.arg.dependencyFile + ": " + strerror(errno), /*isWarning=*/false,
         /*always=*/true);
}

// Relocations
