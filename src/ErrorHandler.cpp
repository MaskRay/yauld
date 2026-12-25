//===- ErrorHandler.cpp - Errors and warnings -----------------------------===//

#include "ErrorHandler.h"
#include "Link.h"
#include <algorithm>
#include <unistd.h>
#include <utility>

using namespace yauld;

// The locations of --vs-diagnostics

static constexpr string_view referencedBy = ">>> referenced by ";
static constexpr string_view definedAt = ">>> defined at ";
static constexpr string_view definedIn = ">>> defined in ";

// Returns FILE(LINE) for a string that starts with FILE:LINE, or an empty string. closing: a ) must follow
static string leadingSourceLine(string_view s, bool closing) {
  s = s.substr(0, s.find_first_of(" \t"));
  size_t colon = s.rfind(':');
  while (colon != string_view::npos && colon != 0) {
    const size_t end = std::min(s.find_first_not_of("0123456789", colon + 1), s.size());
    const bool hasNumber = end > colon + 1;
    const bool isClosed = end < s.size() && s[end] == ')';
    if (hasNumber && (!closing || isClosed))
      return str(s.substr(0, colon)) + "(" + str(s.substr(colon + 1, end - colon - 1)) + ")";
    colon = s.rfind(':', colon - 1);
  }
  return "";
}

// Returns FILE(LINE) for the last (FILE:LINE), or an empty string.
static string sourceLineInParens(string_view s) {
  size_t paren = s.rfind('(');
  while (paren != string_view::npos) {
    const string line = leadingSourceLine(s.substr(paren + 1), /*closing=*/true);
    if (!line.empty() || paren == 0)
      return line;
    paren = s.rfind('(', paren - 1);
  }
  return "";
}

// Returns what a message starts with: the name of the program or, for Visual Studio, a location in the source.
// (lld: ErrorHandler::getLocation)
static string locationOf(Ctx &ctx, const string &msg) {
  if (!ctx.e.vsDiagnostics)
    return ctx.e.program;

  const std::vector<string_view> lines = splitLines(msg);
  // The location in a line that starts with the prefix
  auto locationIn = [&](size_t lineIndex, string_view prefix) -> string {
    if (lineIndex >= lines.size() || !lines[lineIndex].starts_with(prefix))
      return "";
    const string_view place = lines[lineIndex].substr(prefix.size());
    const string location = sourceLineInParens(place);
    return location.empty() ? leadingSourceLine(place, /*closing=*/false) : location;
  };

  const string_view first = lines[0];
  string location;
  if (first.starts_with("undefined ")) {
    location = locationIn(1, referencedBy);
    // Without debug information, it is the name of the source file.
    if (location.empty() && first.starts_with("undefined symbol:") && lines.size() > 1 &&
        lines[1].starts_with(referencedBy)) {
      const size_t colon = lines[1].rfind(':');
      if (colon != string_view::npos)
        location = lines[1].substr(referencedBy.size(), colon - referencedBy.size());
    }
  } else if (first.starts_with("duplicate symbol: ")) {
    if (lines.size() > 2 && lines[1].starts_with(definedIn) && lines[2].starts_with(definedIn))
      location = lines[1].substr(definedIn.size());
    else
      location = locationIn(1, definedAt);
  } else if (first.ends_with(": unclosed quote")) {
    location = leadingSourceLine(first, /*closing=*/false);
  }
  for (size_t i = 1; location.empty() && i < lines.size(); ++i)
    if (lines[i].starts_with(definedIn))
      location = locationIn(i + 1, referencedBy);
  return location.empty() ? ctx.e.program : location;
}

// Splits an error about a duplicate symbol into one for each of its two locations. Returns false if it is another
// error, or if the locations have no source lines.
static bool reportDuplicateTwice(Ctx &ctx, const string &msg) {
  const std::vector<string_view> lines = splitLines(msg);
  auto hasLocation = [](string_view line) {
    return line.starts_with(definedAt) && !leadingSourceLine(line.substr(definedAt.size()), /*closing=*/false).empty();
  };
  if (lines.size() != 5 || !lines[0].starts_with("duplicate symbol: ") || !hasLocation(lines[1]) ||
      !hasLocation(lines[3]))
    return false;
  for (int i : {1, 3})
    error(ctx, str(lines[0]) + "\n" + str(lines[i]) + "\n" + str(lines[i + 1]));
  return true;
}

// Diagnostics

// kind: may be empty
static void print(Ctx &ctx, const char *color, const string &kind, const string &msg) {
  string text;
  if (ctx.e.separate)
    text += "\n";
  text += locationOf(ctx, msg) + ": ";
  if (!kind.empty())
    text += ctx.e.color ? color + kind + ": \033[0m" : kind + ": ";
  text += msg + "\n";
  ctx.e.separate = msg.find('\n') != string::npos;
  fwrite(text.data(), 1, text.size(), stderr);
}

[[noreturn]] static void quit(Ctx &ctx) {
  if (!ctx.e.tempFile.empty())
    unlink(ctx.e.tempFile.c_str());
  fflush(stdout);
  _exit(1);
}

void yauld::error(Ctx &ctx, const string &msg) {
  if (ctx.e.vsDiagnostics && reportDuplicateTwice(ctx, msg))
    return;
  constexpr const char *red = "\033[0;31m";
  const bool isTooMany = ctx.e.limit && ctx.e.count == ctx.e.limit;
  ++ctx.e.count;
  if (isTooMany) {
    print(ctx, red, "error", "too many errors emitted, stopping now (use --error-limit=0 to see all errors)");
    quit(ctx);
  }
  print(ctx, red, "error", msg);
}

void yauld::log(Ctx &ctx, const string &msg) {
  if (ctx.e.verbose)
    print(ctx, "", "", msg);
}

void yauld::warn(Ctx &ctx, const string &msg) {
  if (ctx.e.fatalWarnings)
    error(ctx, msg);
  else if (!ctx.e.suppressWarnings)
    print(ctx, "\033[0;35m", "warning", msg);
}

void yauld::fatal(Ctx &ctx, const string &msg) {
  // Another thread is already printing its error and will end the process.
  if (ctx.e.dying.exchange(true))
    for (;;)
      pause();
  error(ctx, msg);
  quit(ctx);
}

void yauld::unsupported(Ctx &ctx, const string &what) { fatal(ctx, what + " is not supported yet"); }

void yauld::errorOrWarn(Ctx &ctx, const string &msg) {
  if (ctx.e.noinhibitExec)
    warn(ctx, msg);
  else
    error(ctx, msg);
}

void yauld::fatalOrWarn(Ctx &ctx, const string &msg) {
  if (!ctx.e.noinhibitExec)
    fatal(ctx, msg);
  ctx.e.mutex.lock();
  warn(ctx, msg);
  ctx.e.mutex.unlock();
}

string yauld::withoutRecovery(Ctx &ctx, const string &msg) {
  if (!ctx.e.noinhibitExec)
    return msg;
  return "--noinhibit-exec after the error '" + msg + "' is not supported yet";
}

bool yauld::isWanted(Ctx &ctx, DiagKey key) {
  if (ctx.e.noinhibitExec || !ctx.e.limit)
    return true;
  ctx.e.mutex.lock();
  const bool isWanted = ctx.e.diags.size() <= ctx.e.limit || key < ctx.e.diags[0].key;
  ctx.e.mutex.unlock();
  return isWanted;
}

void yauld::diag(Ctx &ctx, DiagKey key, const string &msg, bool isWarning, bool always) {
  std::vector<ErrorHandler::Diag> &diags = ctx.e.diags;
  if (ctx.e.noinhibitExec && !always)
    isWarning = true;
  ctx.e.mutex.lock();
  diags.push_back({key, msg, isWarning});
  std::push_heap(diags.begin(), diags.end());
  // One more than the limit, for which error() prints that there are too many.
  if (!isWarning && ctx.e.limit && diags.size() > ctx.e.limit + 1) {
    std::pop_heap(diags.begin(), diags.end());
    diags.pop_back();
  }
  ctx.e.mutex.unlock();
}

void yauld::reportDiags(Ctx &ctx) {
  std::sort(ctx.e.diags.begin(), ctx.e.diags.end());
  for (const ErrorHandler::Diag &diag : ctx.e.diags) {
    if (diag.isWarning)
      warn(ctx, diag.msg);
    else
      error(ctx, diag.msg);
  }
  ctx.e.diags.clear();
}

void yauld::checkErrors(Ctx &ctx) {
  reportDiags(ctx);
  if (ctx.e.count)
    quit(ctx);
}
