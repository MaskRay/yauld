//===- main.cpp - The phases of a link ------------------------------------===//

#include "Addresses.h"
#include "Arch.h"
#include "ArmExidx.h"
#include "Binding.h"
#include "BranchToBranch.h"
#include "DebugNames.h"
#include "DynamicSections.h"
#include "EhFrame.h"
#include "GdbIndex.h"
#include "ICF.h"
#include "InputFiles.h"
#include "Layout.h"
#include "LinkerScript.h"
#include "MapFile.h"
#include "MarkLive.h"
#include "Memtag.h"
#include "MergeSections.h"
#include "Options.h"
#include "OutputSections.h"
#include "RISCVAttributes.h"
#include "Relocatable.h"
#include "Relocations.h"
#include "Reports.h"
#include "Resolve.h"
#include "ScriptParser.h"
#include "ScriptSections.h"
#include "SectionOrder.h"
#include "Segments.h"
#include "SymbolTables.h"
#include "SyntheticSections.h"
#include "TimeTrace.h"
#include "WhyLive.h"
#include "Writer.h"
#include <cstdlib>

using namespace yauld;

// Finds the output sections and the places of the input sections in them.
static void layoutInputSections(Ctx &ctx) {
  const bool hasDescriptions = ctx.script->hasDescriptions;
  if (hasDescriptions)
    matchSections(ctx);
  mergeSections(ctx);
  phase(ctx, "merge");
  if (hasDescriptions)
    commitSections(ctx);
  if (ctx.arg.icf)
    foldSections(ctx);
  readCallGraph(ctx);
  if (ctx.arg.branchToBranch)
    redirectBranches(ctx);
  if (!hasDescriptions)
    layoutInputs(ctx);
  phase(ctx, "runs");
}

static void layoutOutput(Ctx &ctx) {
  createSyntheticSections(ctx);
  if (ctx.arg.debugNames)
    mergeDebugNames(ctx);
  if (ctx.arg.gdbIndex)
    createGdbIndex(ctx);
  collectArmExidx(ctx);
  layoutInputSections(ctx);

  if (!ctx.arg.relocatable)
    addSymbolsOfSections(ctx);
  demoteSymbols(ctx);
  defineSymbols(ctx);
  phase(ctx, "demote");
  if (!ctx.arg.relocatable)
    layoutCies(ctx);
  findTaggedSymbols(ctx);
  scanExact(ctx);
  phase(ctx, "exact scan");
  layoutSymbolTables(ctx);
  checkSharedReferences(ctx);
  phase(ctx, "symbols");
  const u64 ehFrameSize = layoutEhFrame(ctx);
  reportDiags(ctx);
  phase(ctx, "eh_frame");

  addSyntheticSections(ctx, ehFrameSize);
  sortOutputs(ctx);
  if (synOut(ctx, SynShstrtab))
    resizeSynthetic(ctx, SynShstrtab, ctx.shstrtab.data.size());
  linkSyntheticSections(ctx);
  const bool hasHeaders = !ctx.arg.oformatBinary;
  if (!ctx.arg.relocatable && hasHeaders) {
    if (ctx.script->phdrs.empty())
      createPhdrs(ctx);
    else
      createDescribedPhdrs(ctx);
    if (ctx.arch->machine == EM_ARM)
      addPhdrForType(ctx, SHT_ARM_EXIDX, PT_ARM_EXIDX);
    if (ctx.attributes)
      addPhdrForType(ctx, SHT_RISCV_ATTRIBUTES, PT_RISCV_ATTRIBUTES);
  }
  ctx.headerSize = hasHeaders ? ctx.arch->elf.ehdr + ctx.phdrs.size() * ctx.arch->elf.phdr : 0;
  // The addresses in .dynamic are not known yet, but its size and .dynstr are.
  if (ctx.hasDynsym) {
    layoutDynamic(ctx);
    resizeSynthetic(ctx, SynDynstr, ctx.dynstr.size());
  }

  placeLinkerSyms(ctx);
  checkCrossRefs(ctx);
  finalizeAddresses(ctx);
  checkScriptConditions(ctx);
  if (ctx.script->hasSections)
    allocateHeaders(ctx);
  removeEmptyLoads(ctx);
  checkExecuteOnly(ctx);
  phase(ctx, "addresses");
  assignValues(ctx);
  if (sizeOfDebugNames(ctx))
    relocateDebugNames(ctx);
  encodeCrels(ctx);
  if (!ctx.e.count)
    compressSections(ctx);
  assignFileOffsets(ctx);
  writeMapAndCref(ctx);
  if (ctx.arg.printMemoryUsage)
    printMemoryUsage(ctx);
  checkSections(ctx);
  checkErrors(ctx);
  checkSupported(ctx);
  if (hasHeaders)
    assignEntry(ctx);
  if (ctx.hasDynsym)
    computeDynamic(ctx);
  if (ctx.arg.oformatBinary)
    dropUnallocated(ctx);
  phase(ctx, "values");
}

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
  ctx.arch = ctx.arch->withAttributesOf(ctx);
  bindSymbols(ctx);
  if (!ctx.arg.dependencyFile.empty())
    ctx.dependencyFile = openReport(ctx, ctx.arg.dependencyFile);
  combineFeatures(ctx);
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
  exitFast(ctx);
}
