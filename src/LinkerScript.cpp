//===- LinkerScript.cpp - symbol assignments and values of expressions ----===//

// Symbols that linker scripts and --defsym assign. declareSymbols() tells which are defined, defineSymbols() what they
// are relative to, and assign() gives them their values. (lld: LinkerScript.cpp)

#include "LinkerScript.h"
#include "Arch.h"
#include "Diagnostics.h"
#include "Layout.h"
#include "Names.h"
#include "Resolve.h"
#include <algorithm>

using namespace yauld;

// Values

// Returns the address that the values with this base are relative to. base: a class of output section, or a Base.
static u64 baseAddress(Ctx &ctx, int base) {
  if (!ctx.script->hasAddresses || base == absoluteBase || base == betweenSections)
    return 0;
  if (base == elfHeader || base == programHeaders) {
    // As in lld, with SECTIONS the headers get their addresses last.
    return ctx.script->hasSections ? 0 : ctx.imageBase;
  }
  const OutSec *out = outOf(ctx, base);
  return out ? out->addr : 0;
}

u64 yauld::valueOf(Ctx &ctx, const ExprValue &value) {
  u64 offset = value.offset;
  // In lld, the offset -1 from the start of an output section is its end. (lld: SectionBase::getOffset)
  if (offset == ~0ull && value.base >= 0 && !value.isInInput)
    if (const OutSec *out = outOf(ctx, value.base))
      offset = out->size;
  return alignTo(baseAddress(ctx, value.base) + offset, value.align);
}

u64 yauld::offsetIn(Ctx &ctx, const ExprValue &value) { return valueOf(ctx, value) - baseAddress(ctx, value.base); }

// Returns the value of a symbol in an expression at `loc`. (lld: LinkerScript::getSymbolValue)
ExprValue yauld::symbolValue(Ctx &ctx, string_view name, string_view loc) {
  const LinkerScript &script = *ctx.script;
  if (name == ".") {
    if (script.dotBase != absoluteBase)
      return {script.dotBase, script.dot - baseAddress(ctx, script.dotBase), loc};
    error(ctx, str(loc) + ": unable to get location counter value");
    return 0;
  }

  // Operands of FILL and TYPE are evaluated by the parser, before there are symbols.
  const u32 id = ctx.symBuckets ? findSymbol(ctx, name) : 0;
  const Kind kind = id ? kindOf(ctx, id) : KNone;
  if (kind != KDefined) {
    // A symbol of a shared library may get a copy or a PLT entry later.
    if (kind != KShared || script.hasAddresses)
      error(ctx, str(loc) + ": symbol not found: " + str(name));
    return {absoluteBase, 0, loc};
  }

  ExprValue value{absoluteBase, 0, loc};
  value.type = typeOf(ctx, id);
  const SymDef def = ctx.symDef[id];
  const Sec *sec = ctx.symSec[id];
  if (!def.file) {
    const LinkerSym &sym = ctx.linkerSyms[def.sym];
    value.base = sym.cls;
    value.offset = offsetOf(ctx, sym);
    value.isInInput = sym.isInInput || sym.syn >= 0;
    return value;
  }
  value.isInInput = true;
  if (isOfDso(ctx, id)) {
    const u32 pltSlot = slotsOf(ctx, id).plt;
    if (pltSlot) {
      const Sec &plt = synSec(ctx, ctx.arch->pltSec ? SynPltSec : SynPlt);
      value.base = plt.osec;
      value.offset = pltEntryVA(ctx, pltSlot) - baseAddress(ctx, plt.osec);
      value.type = STT_FUNC;
    } else {
      value.base = sec->osec;
      value.offset = offsetOf(ctx, *sec);
    }
    return value;
  }
  if (!sec) {
    value.offset = elfSym(ctx, id).value;
    return value;
  }
  value.base = sec->osec;
  if (script.hasAddresses)
    value.offset = offsetInOutput(ctx, *ctx.objs[sec->file], *sec, elfSym(ctx, id).value);
  if (value.type == STT_GNU_IFUNC)
    unsupported(ctx, str(loc) + ": the value of the ifunc " + str(name));
  return value;
}

// Which symbols are defined

// Returns whether a PROVIDE defines the symbol: something refers to it, and no input file defines it. The answer must
// not change when a definition is discarded later.
static bool isProvided(Ctx &ctx, string_view name) {
  const u32 id = findSymbol(ctx, name);
  if (!id || !(ctx.symState[id] & Inserted))
    return false;
  if (kindOf(ctx, id) == KDefined)
    ctx.script->unusedProvides.insert(id);
  return !ctx.script->unusedProvides.contains(id);
}

// Returns whether the assignment defines a symbol, rather than setting the location counter or providing nothing.
static bool definesSymbol(Ctx &ctx, const Assignment &assignment) {
  if (assignment.name == ".")
    return false;
  return !assignment.provide || isProvided(ctx, assignment.name);
}

// References in expressions may extract members of archives. Those of a PROVIDE count only if it defines its symbol,
// which another PROVIDE may refer to. (lld: addScriptReferencedSymbolsToSymTable)
void yauld::addReferencedSymbols(Ctx &ctx) {
  LinkerScript &script = *ctx.script;
  auto addReference = [&](string_view name) { ctx.symState[addUndefined(ctx, name)] |= UsedInObj | Referenced; };
  for (string_view name : script.referencedSymbols)
    addReference(name);

  std::unordered_map<string_view, std::vector<string_view>> referencesOf;
  for (auto [name, reference] : script.provides)
    referencesOf[name].push_back(reference);

  std::unordered_set<string_view> added;
  std::vector<string_view> worklist;
  auto addProvided = [&](string_view name) {
    if (referencesOf.contains(name) && isProvided(ctx, name) && added.insert(name).second)
      worklist.push_back(name);
  };
  for (auto [name, reference] : script.provides)
    addProvided(name);
  while (!worklist.empty()) {
    const string_view provided = worklist.back();
    worklist.pop_back();
    for (string_view name : referencesOf[provided]) {
      addReference(name);
      script.referencedSymbols.push_back(name); // for --gc-sections
      addProvided(name);
    }
  }
}

static LinkerSym &linkerSymOf(Ctx &ctx, const Assignment &assignment) {
  return ctx.linkerSyms[ctx.symDef[assignment.id].sym];
}

// Makes the assignment the definition of the symbol, in place of one in an input file.
static void define(Ctx &ctx, Assignment &assignment, u32 id) {
  const string_view name = assignment.name;
  const std::vector<VersionDef> &versions = ctx.arg.versions;
  if (const size_t at = name.find("@@"); at != string_view::npos)
    if (std::any_of(versions.begin(), versions.end(),
                    [&](const VersionDef &version) { return version.name == name.substr(at + 2); }))
      unsupported(ctx, "a linker script that assigns to " + str(name));

  assignment.id = id;
  const bool isDefined = kindOf(ctx, id) == KDefined;
  if (!isDefined)
    ctx.script->definedAt.try_emplace(id, assignment.order);
  if (!isDefined || ctx.symDef[id].file) {
    ctx.symDef[id] = {0, u32(ctx.linkerSyms.size())};
    ctx.linkerSyms.push_back({id, LinkerSym::Assigned, absoluteBase, "", true});
  }

  u32 state = mergeVisibility(ctx.symState[id], assignment.hidden ? STV_HIDDEN : STV_DEFAULT);
  state &= ~(KindMask | BindingMask | TypeMask | IsCommon);
  ctx.symState[id] = state | KDefined | UsedInObj;
  ctx.symSec[id] = nullptr;
  ctx.symFlags[id].store(0, relaxed);
}

// Calls fn with each assignment. all: also with those in the braces of an output section that depends on ONLY_IF_RO or
// ONLY_IF_RW.
template <class F> static void forEachAssignment(LinkerScript &script, bool all, F fn) {
  for (Command command : script.commands) {
    if (auto *assignment = getAs<Assignment>(command)) {
      fn(*assignment);
      continue;
    }
    OutputDesc &out = *std::get<OutputDesc *>(command);
    if (all || out.when == OutputDesc::Always)
      forEachOf<Assignment>(out.commands, fn);
  }
}

// Defines the symbols, whose values are not known yet. (lld: LinkerScript::declareSymbols)
void yauld::declareSymbols(Ctx &ctx) {
  forEachAssignment(*ctx.script, /*all=*/false, [&](Assignment &assignment) {
    if (!definesSymbol(ctx, assignment))
      return;
    define(ctx, assignment, insertSymbol(ctx, assignment.name));
    traceSymbol(ctx, assignment.id, ctx.symState[assignment.id], 0, "definition of");
  });
}

static void assignSymbol(Ctx &ctx, const Assignment &assignment) {
  const ExprValue value = assignment.expr();
  LinkerSym &sym = linkerSymOf(ctx, assignment);
  if (value.isAbsolute()) {
    sym.cls = absoluteBase;
    sym.offset = valueOf(ctx, value);
  } else {
    sym.cls = value.base;
    sym.offset = offsetIn(ctx, value);
    sym.isInInput = value.isInInput;
  }
  ctx.symState[assignment.id] = withType(ctx.symState[assignment.id], value.type);
}

// Runs an assignment. out: the output section whose braces contain it, or null. (lld: LinkerScript::assignSymbol,
// setDot)
void yauld::assign(Ctx &ctx, Assignment &assignment, const OutSec *out) {
  LinkerScript &script = *ctx.script;
  assignment.addr = script.dot;
  if (assignment.name == ".") {
    const u64 value = valueOf(ctx, assignment.expr());
    if (out && value < script.dot)
      script.recordedErrors.push_back(str(assignment.loc) + ": unable to move location counter (" + hex(script.dot) +
                                      ") backward to " + hex(value) + " for section '" + str(out->name) + "'");
    script.dot = value;
  } else if (assignment.id) {
    assignSymbol(ctx, assignment);
  }
  assignment.size = script.dot - assignment.addr;
}

// Finds out which section each symbol is relative to, once it is known which input sections are in which output
// sections. (lld: LinkerScript::processSymbolAssignments)
void yauld::defineSymbols(Ctx &ctx) {
  LinkerScript &script = *ctx.script;
  script.dotBase = betweenSections;
  forEachAssignment(script, /*all=*/true, [&](Assignment &assignment) {
    // These are in an output section whose ONLY_IF_RO or ONLY_IF_RW is true.
    if (!assignment.id && definesSymbol(ctx, assignment)) {
      define(ctx, assignment, insertSymbol(ctx, assignment.name));
      ctx.rescan = true;
    }
    if (!assignment.id)
      return;
    // As in lld, --wrap=foo changes foo to __wrap_foo.
    const u32 id = findSymbol(ctx, assignment.name);
    if (id != assignment.id)
      define(ctx, assignment, id);

    assignSymbol(ctx, assignment);
    LinkerSym &sym = linkerSymOf(ctx, assignment);
    sym.script = assignment.loc;
    sym.isAbsolute = sym.cls == absoluteBase;
    // As in lld, the offset is not known yet.
    if (!sym.isAbsolute)
      sym.offset = 0;
    if (unlikely(ctx.symState[assignment.id] & Traced))
      puts((str(assignment.loc) + ": definition of " + str(fullName(ctx, assignment.id))).c_str());
  });
}

SymbolValues yauld::linkerSymValues(Ctx &ctx) {
  SymbolValues values;
  for (const LinkerSym &sym : ctx.linkerSyms)
    values.push_back({sym.cls, sym.offset});
  return values;
}

// Returns the symbol with the first name of those whose values are not the old ones, or 0.
u32 yauld::changedSymbol(Ctx &ctx, const SymbolValues &old) {
  u32 changed = 0;
  for (size_t i = 0; i < old.size(); ++i) {
    const LinkerSym &sym = ctx.linkerSyms[i];
    if (old[i] == std::pair(sym.cls, sym.offset))
      continue;
    if (!changed || symName(ctx, sym.id) < symName(ctx, changed))
      changed = sym.id;
  }
  return changed;
}

// lld: checkMemoryRegions
static void checkRegions(Ctx &ctx) {
  for (const OutSec &out : ctx.outs) {
    auto check = [&](const MemoryRegion *region, u64 addr) {
      if (!region)
        return;
      const u64 regionEnd = valueOf(ctx, region->origin()) + valueOf(ctx, region->length());
      const u64 end = addr + out.size;
      if (end > regionEnd)
        error(ctx, "section '" + str(out.name) + "' will not fit in region '" + str(region->name) +
                       "': overflowed by " + std::to_string(end - regionEnd) + " bytes");
    };
    check(out.desc->region, out.addr);
    check(out.desc->lmaRegion, loadAddress(ctx, out));
  }
}

// lld: LinkerScript::checkFinalScriptConditions
void yauld::checkScriptConditions(Ctx &ctx) {
  if (ctx.e.count)
    return;
  for (const string &message : ctx.script->recordedErrors)
    errorOrWarn(ctx, message);
  checkRegions(ctx);
}

MemoryRegion *yauld::findRegion(Ctx &ctx, string_view name) {
  for (auto &[key, region] : ctx.script->regions)
    if (key == name)
      return region;
  return nullptr;
}
