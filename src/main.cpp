//===- main.cpp - The phases of a link ------------------------------------===//

#include "Arch.h"
#include "Binding.h"
#include "InputFiles.h"
#include "Layout.h"
#include "LinkerScript.h"
#include "MarkLive.h"
#include "Options.h"
#include "RISCVAttributes.h"
#include "Reports.h"
#include "Resolve.h"
#include "SectionOrder.h"
#include "SymbolTables.h"
#include "TimeTrace.h"
#include "WhyLive.h"
#include "Writer.h"
#include <cstdlib>

using namespace yauld;

int main(int argc, char **argv) {
  arenaInit();
  // They are never freed: exitFast() ends the process.
  Ctx &ctx = *new Ctx;
  ctx.script = new LinkerScript;
  ctx.arg.time = getenv("YAULD_TIME");
  startPhases(ctx);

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
  ctx.elfFlags = ctx.arch->elfFlags(ctx);
  setPageSizes(ctx);
  if (ctx.arch->machine == EM_RISCV)
    mergeRISCVAttributes(ctx);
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
  if (ctx.arg.timeTrace)
    writeTimeTrace(ctx);
  exitFast();
}
