#include "Arch.h"
#include "LinkerScript.h"
#include <ctime>

using namespace yauld;

void yauld::phase(Ctx &ctx, const char *name) {
  if (!ctx.arg.time)
    return;
  timespec t;
  clock_gettime(CLOCK_MONOTONIC, &t);
  double now = t.tv_sec * 1e3 + t.tv_nsec / 1e6;
  if (ctx.lastPhase)
    fprintf(stderr, "%-12s %7.2f ms\n", name, now - ctx.lastPhase);
  ctx.lastPhase = now;
}

int main(int argc, char **argv) {
  arenaInit();
  Ctx &ctx = *new Ctx;
  ctx.script = new LinkerScript;
  ctx.arg.time = getenv("YAULD_TIME");
  phase(ctx, "");
  std::vector<Arg> args = parseCommandLine(ctx, argc, argv);
  readVersionScripts(ctx);
  readFiles(ctx, args);
  checkOptions(ctx);
  phase(ctx, "open");
  resolveSymbols(ctx);
  phase(ctx, "resolve");
  bindSymbols(ctx);
  if (!ctx.arg.dependencyFile.empty())
    writeDependencyFile(ctx);
  yauld::combineFeatures(ctx);
  ctx.arch = ctx.arch->withPltOf(ctx.arg, ctx.features);
  setPageSizes(ctx);
  phase(ctx, "bind");
  markLive(ctx);
  if (ctx.arg.branchToBranch)
    yauld::redirectBranches(ctx);
  phase(ctx, "mark");
  if (ctx.arg.gcSections && !ctx.arg.printGcSections.empty())
    printGcSections(ctx);
  layoutOutput(ctx);
  writeOutput(ctx);
  exitFast();
}
