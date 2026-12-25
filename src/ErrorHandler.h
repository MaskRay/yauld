//===- ErrorHandler.h - Errors and warnings ---------------------*- C++ -*-===//

#pragma once
#include "Support/Parallel.h"

namespace yauld {
struct Ctx;

// The order of messages from parallel code.
struct DiagKey {
  u64 major, minor = 0;
  auto operator<=>(const DiagKey &) const = default;
};
struct ErrorHandler {
  // Options
  bool color = false;
  bool fatalWarnings = false;
  bool suppressWarnings = false;
  bool vsDiagnostics = false; // print the location of an error in the source as Visual Studio wants it
  bool noinhibitExec = false; // errorOrWarn() and diag() warn
  bool verbose = false;       // log() prints
  u64 limit = 20;             // the number of errors to print, or 0: all
  string program = "yauld";   // the name in messages

  u64 count = 0;         // of errors
  bool separate = false; // the last message had several lines: a blank line follows it
  string tempFile;       // removed if the link fails
  Mutex mutex;
  struct Diag {
    DiagKey key;
    string msg;
    bool isWarning;
    auto operator<=>(const Diag &) const = default;
  };
  // What diag() has collected. If they are errors, a heap of the first limit + 1
  std::vector<Diag> diags;
  atomic<bool> dying{false}; // a thread is in fatal()
};

// Prints an error and ends the link. It may be called from any thread.
[[noreturn]] void fatal(Ctx &ctx, const string &msg);
[[noreturn]] void unsupported(Ctx &ctx, const string &what);
// Prints an error. checkErrors() or fatal() ends the link later.
void error(Ctx &ctx, const string &msg);
void warn(Ctx &ctx, const string &msg);
// Prints a message for --verbose.
void log(Ctx &ctx, const string &msg);
void errorOrWarn(Ctx &ctx, const string &msg);
// Ends the link or, with --noinhibit-exec, prints a warning. It may be called from any thread.
void fatalOrWarn(Ctx &ctx, const string &msg);
// Returns the message of an error that ends the link although lld goes on with --noinhibit-exec.
string withoutRecovery(Ctx &ctx, const string &msg);
// Collects a message of a parallel loop. reportDiags() and checkErrors() print them in the order of their keys. An
// error is a warning with --noinhibit-exec unless it is `always` one.
void diag(Ctx &ctx, DiagKey key, const string &msg, bool isWarning = false, bool always = false);
// Whether diag() would keep the message.
bool isWanted(Ctx &ctx, DiagKey key);
void reportDiags(Ctx &ctx);
// Like reportDiags(), but exits if there has been any error.
void checkErrors(Ctx &ctx);
} // namespace yauld
