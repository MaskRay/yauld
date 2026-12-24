//===- main.cpp - The phases of a link ------------------------------------===//

#include "Arch.h"
#include "LinkerScript.h"
#include <ctime>

using namespace yauld;

// Prints the time since the last call if the environment variable YAULD_TIME is set.
void yauld::phase(Ctx &ctx, const char *name) {
  if (!ctx.arg.time)
    return;
  timespec time;
  clock_gettime(CLOCK_MONOTONIC, &time);
  const double now = time.tv_sec * 1e3 + time.tv_nsec / 1e6;
  if (ctx.lastPhase)
    fprintf(stderr, "%-12s %7.2f ms\n", name, now - ctx.lastPhase);
  ctx.lastPhase = now;
}

int main(int argc, char **argv) {
  arenaInit();
  // They are never freed: exitFast() ends the process.
  Ctx &ctx = *new Ctx;
  ctx.script = new LinkerScript;
  ctx.arg.time = getenv("YAULD_TIME");
  phase(ctx, "");

  // Read the options and the inputs.
  std::vector<Arg> args = parseCommandLine(ctx, argc, argv);
  readSymbolOrder(ctx);
  readRetainedSymbols(ctx);
  readVersionScripts(ctx);
  readFiles(ctx, args);
  checkOptions(ctx);
  phase(ctx, "open");

  // Find the definition of each symbol, which decides about the archive members and section groups that are needed.
  resolveSymbols(ctx);
  phase(ctx, "resolve");
  bindSymbols(ctx);
  if (!ctx.arg.dependencyFile.empty())
    ctx.dependencyFile = openReport(ctx, ctx.arg.dependencyFile);
  yauld::combineFeatures(ctx);
  ctx.arch = ctx.arch->withPltOf(ctx.arg, ctx.features);
  setPageSizes(ctx);
  phase(ctx, "bind");

  // Collect garbage and scan the relocations of what is live.
  markLive(ctx);
  phase(ctx, "mark");
  if (ctx.arg.gcSections && !ctx.arg.whyLive.empty())
    printWhyLive(ctx);
  if (ctx.arg.gcSections && !ctx.arg.printGcSections.empty())
    printGcSections(ctx);

  layoutOutput(ctx);
  writeOutput(ctx);
  exitFast();
}
