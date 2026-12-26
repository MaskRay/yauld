//===- Config.cpp - Options that depend on the inputs ---------------------===//

// What the target and the input files decide about the options, and the checks of options against these and each other.

#include "Arch.h"
#include "LinkerScript.h"
#include <algorithm>
#include <bit>

using namespace yauld;

void yauld::reportMissing(Ctx &ctx, Config::Report policy, const string &message) {
  if (policy == Config::Error)
    error(ctx, message);
  else if (policy == Config::Warning)
    warn(ctx, message);
}

// Returns the bits of the GNU property that a file has or gets by an option. Reports what it lacks.
static u32 featuresOf(Ctx &ctx, const ObjFile &file) {
  const Config &config = ctx.arg;
  u32 features = file.features;
  auto check = [&](Config::Report policy, u32 bit, const char *option, const char *property) {
    if (policy && !(features & bit))
      reportMissing(ctx, policy, file.name() + ": " + option + ": file does not have " + property + " property");
  };
  check(config.zBtiReport, GNU_PROPERTY_AARCH64_FEATURE_1_BTI, config.zBtiReportSource,
        "GNU_PROPERTY_AARCH64_FEATURE_1_BTI");
  check(config.zGcsReport, GNU_PROPERTY_AARCH64_FEATURE_1_GCS, config.zGcsReportSource,
        "GNU_PROPERTY_AARCH64_FEATURE_1_GCS");
  check(config.zCetReport, GNU_PROPERTY_X86_FEATURE_1_IBT, "-z cet-report", "GNU_PROPERTY_X86_FEATURE_1_IBT");
  check(config.zCetReport, GNU_PROPERTY_X86_FEATURE_1_SHSTK, "-z cet-report", "GNU_PROPERTY_X86_FEATURE_1_SHSTK");

  if (config.zForceBti)
    features |= GNU_PROPERTY_AARCH64_FEATURE_1_BTI;
  if (config.zForceIbt && !(features & GNU_PROPERTY_X86_FEATURE_1_IBT)) {
    if (!config.zCetReport)
      warn(ctx, file.name() + ": -z force-ibt: file does not have GNU_PROPERTY_X86_FEATURE_1_IBT property");
    features |= GNU_PROPERTY_X86_FEATURE_1_IBT;
  }
  if (config.zPacPlt && !(features & GNU_PROPERTY_AARCH64_FEATURE_1_PAC)) {
    warn(ctx, file.name() + ": -z pac-plt: file does not have GNU_PROPERTY_AARCH64_FEATURE_1_PAC property and no "
                            "valid PAuth core info present for this link job");
    features |= GNU_PROPERTY_AARCH64_FEATURE_1_PAC;
  }
  return features;
}

// lld: readSecurityNotes. The output has the features that all files have.
void yauld::combineFeatures(Ctx &ctx) {
  const Config &config = ctx.arg;
  u32 common = ~0u;
  bool hasObjects = false;
  for (const ObjFile *file : ctx.liveObjs) {
    if (!file->isObject())
      continue;
    common &= featuresOf(ctx, *file);
    hasObjects = true;
  }
  ctx.features = hasObjects ? common : 0;
  if (config.zShstk)
    ctx.features |= GNU_PROPERTY_X86_FEATURE_1_SHSTK;
  if (config.zGcs == Config::GcsAlways)
    ctx.features |= GNU_PROPERTY_AARCH64_FEATURE_1_GCS;
  else if (config.zGcs == Config::GcsNever)
    ctx.features &= ~GNU_PROPERTY_AARCH64_FEATURE_1_GCS;

  if (!config.zGcsReportDynamic || !(ctx.features & GNU_PROPERTY_AARCH64_FEATURE_1_GCS))
    return;
  for (const DsoFile *file : ctx.liveDsos)
    if (!(file->features & GNU_PROPERTY_AARCH64_FEATURE_1_GCS))
      reportMissing(ctx, config.zGcsReportDynamic,
                    file->name() +
                        ": GCS is required by -z gcs, but this shared library lacks the necessary property note. "
                        "The dynamic loader might not enable GCS or refuse to load the program unless all shared "
                        "library dependencies have the GCS marking.");
}

// Returns the value of -z max-page-size or -z common-page-size.
static u64 pageSize(Ctx &ctx, const char *name, std::optional<u64> value, u64 byDefault) {
  const u64 size = value.value_or(byDefault);
  if (!std::has_single_bit(size)) {
    error(ctx, string(name) + ": value isn't a power of 2");
    return byDefault;
  }
  if (!ctx.arg.nmagic && !ctx.arg.omagic)
    return size;
  if (size != byDefault)
    warn(ctx, string("-z ") + name + " set, but paging disabled by omagic or nmagic");
  return 1;
}

void yauld::setPageSizes(Ctx &ctx) {
  const Config &config = ctx.arg;
  ctx.maxPageSize = pageSize(ctx, "max-page-size", config.maxPageSize, ctx.arch->maxPageSize);
  ctx.commonPageSize = pageSize(ctx, "common-page-size", config.commonPageSize, ctx.arch->commonPageSize);
  ctx.commonPageSize = std::min(ctx.commonPageSize, ctx.maxPageSize);

  ctx.imageBase = config.pic ? 0 : ctx.arch->imageBase;
  if (!config.imageBase)
    return;
  if (!toInteger(*config.imageBase, ctx.imageBase))
    error(ctx, "--image-base: number expected, but got " + *config.imageBase);
  else if (ctx.imageBase % ctx.maxPageSize)
    warn(ctx, "--image-base: address isn't multiple of page size: " + *config.imageBase);
}

// lld: checkOptions. The files may have ENTRY and OUTPUT, so this comes after them.
void yauld::checkOptions(Ctx &ctx) {
  Config &config = ctx.arg;
  config.warnMissingEntry = !config.entry.empty() || (!config.shared && !config.relocatable);
  if (config.entry.empty() && !config.relocatable)
    config.entry = "_start";
  if (config.output.empty())
    config.output = "a.out";

  config.isRela = config.zRela.value_or(!ctx.arch->usesRel);
  config.applyDynamicRelocs |= !config.isRela;
  const bool isAArch64 = ctx.arch->machine == EM_AARCH64;
  const bool isRISCV = ctx.arch->machine == EM_RISCV;
  const bool isX86 = ctx.arch->machine == EM_X86_64;
  const bool isARM = ctx.arch->machine == EM_ARM;
  const std::pair<bool, const char *> wrongOptions[] = {
      {!isARM && config.cmseImplib, "--cmse-implib is only supported on ARM targets"},
      {!isARM && config.outImplib, "--out-implib is only supported on ARM targets"},
      {!isARM && config.fixCortexA8, "--fix-cortex-a8 is only supported on ARM targets"},
      {!isARM && config.be8, "--be8 is only supported on ARM targets"},
      {!isAArch64 && config.executeOnly, "--execute-only is only supported on AArch64 targets"},
      {!isAArch64 && config.fixCortexA53Errata843419, "--fix-cortex-a53-843419 is only supported on AArch64"},
      {!isAArch64 && config.zPacPlt, "-z pac-plt only supported on AArch64"},
      {!isAArch64 && config.zForceBti, "-z force-bti only supported on AArch64"},
      {!isAArch64 && config.zBtiReport, "-z bti-report only supported on AArch64"},
      {!isAArch64 && config.zPauthReport, "-z pauth-report only supported on AArch64"},
      {!isAArch64 && config.zGcsReport, "-z gcs-report only supported on AArch64"},
      {!isAArch64 && config.zGcsReportDynamic, "-z gcs-report-dynamic only supported on AArch64"},
      {!isAArch64 && config.zGcs != Config::GcsImplicit, "-z gcs only supported on AArch64"},
      {!isAArch64 && !isARM && config.zExecuteOnlyReport, "-z execute-only-report only supported on AArch64 and ARM"},
      {config.tocOptimize, "--toc-optimize is only supported on PowerPC64 targets"},
      {config.pcrelOptimize, "--pcrel-optimize is only supported on PowerPC64 targets"},
      {!isRISCV && config.relaxGp, "--relax-gp is only supported on RISC-V targets"},
      {!isRISCV && config.zZicfilpUnlabeledReport, "-z zicfilip-unlabeled-report is only supported on RISC-V targets"},
      {!isRISCV && config.zZicfilpFuncSigReport, "-z zicfilip-func-sig-report is only supported on RISC-V targets"},
      {!isRISCV && config.zZicfissReport, "-z zicfiss-report is only supported on RISC-V targets"},
      {!isRISCV && config.hasZicfilp, "-z zicfilp is only supported on RISC-V targets"},
      {!isRISCV && config.hasZicfiss, "-z zicfiss is only supported on RISC-V targets"},
      {!isX86 && config.zCetReport, "-z cet-report only supported on X86 and X86_64"},
      {!isX86 && config.zMarkPlt, "-z mark-plt only supported on X86_64"},
      {isX86 && config.zMarkPlt && !config.isRela, "-z mark-plt requires -z rela"},
  };
  for (const auto &[isGiven, message] : wrongOptions)
    if (isGiven)
      error(ctx, message);
  if (isARM && (config.cmseImplib || config.outImplib))
    unsupported(ctx, "--cmse-implib and --out-implib");
  if (isARM && config.fixCortexA8)
    unsupported(ctx, "--fix-cortex-a8");
  if (isARM && config.be8)
    unsupported(ctx, "--be8");
  if (config.pie && config.shared)
    error(ctx, "-shared and -pie may not be used together");
  if (!config.shared && !config.filters.empty())
    error(ctx, "-F may not be used without -shared");
  if (!config.shared && !config.auxiliaries.empty())
    error(ctx, "-f may not be used without -shared");
  if (config.stripAll && config.copyRelocs)
    error(ctx, "--strip-all and --emit-relocs may not be used together");
  if (config.zText && config.zIfuncNoplt)
    error(ctx, "-z text and -z ifunc-noplt may not be used together");
  if (config.relocatable) {
    const std::pair<bool, const char *> conflicts[] = {
        {config.shared, "-shared"},
        {config.gdbIndex, "--gdb-index"},
        {config.icf != Config::NoFolding, "--icf"},
        {config.pie, "-pie"},
        {config.exportDynamic, "--export-dynamic"},
        {config.debugNames, "--debug-names"},
        {!config.sectionHeader, "-z nosectionheader"},
    };
    for (const auto &[isGiven, option] : conflicts)
      if (isGiven)
        error(ctx, string("-r and ") + option + " may not be used together");
  }
  if (config.executeOnly && !config.roSegment && !ctx.script->hasSections)
    error(ctx, "--execute-only and --no-rosegment cannot be used together");
  if (config.zRetpolineplt && config.zForceIbt)
    error(ctx, "-z force-ibt may not be used with -z retpolineplt");
  checkErrors(ctx);
  if (isRISCV) {
    const std::pair<bool, const char *> missing[] = {
        {config.copyRelocs && !config.relocatable && config.relax, "--emit-relocs without --no-relax"},
        {config.relaxGp, "--relax-gp"},
        {config.zZicfilpUnlabeledReport || config.zZicfilpFuncSigReport || config.hasZicfilp, "-z zicfilp"},
        {config.zZicfissReport || config.hasZicfiss, "-z zicfiss"},
    };
    for (const auto &[isGiven, option] : missing)
      if (isGiven)
        unsupported(ctx, string(option) + " for RISC-V");
  }
  // ld.lld loses relocations.
  if (config.copyRelocs && config.branchToBranch)
    unsupported(ctx, "--emit-relocs with --branch-to-branch, which -O2 implies,");
  // These need the relocations that ExactScanner drops.
  const std::pair<bool, const char *> readers[] = {
      {config.copyRelocs, "--emit-relocs"},
      {config.applyDynamicRelocs, "--apply-dynamic-relocs"},
      {config.branchToBranch, "--branch-to-branch, which -O2 implies,"},
  };
  for (const auto &[isGiven, option] : readers)
    if (isGiven && config.zIfuncNoplt && !config.relocatable)
      unsupported(ctx, string("-z ifunc-noplt with ") + option);
}
