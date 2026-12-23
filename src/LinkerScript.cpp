// Symbols that linker scripts and --defsym assign, and the values of expressions.
#include "LinkerScript.h"
#include "Layout.h"
#include <algorithm>

using namespace yauld;

// Values

static u64 baseAddress(Ctx &ctx, int base) {
  if (!ctx.script->hasAddresses || base == absoluteBase || base == betweenSections)
    return 0;
  if (base < 0) // As in lld, with SECTIONS the headers get their addresses last.
    return ctx.script->hasSections ? 0 : ctx.imageBase;
  const OutSec *o = outOf(ctx, base);
  return o ? o->addr : 0;
}
u64 yauld::valueOf(Ctx &ctx, const ExprValue &v) { return alignTo(baseAddress(ctx, v.base) + v.offset, v.align); }
u64 yauld::offsetIn(Ctx &ctx, const ExprValue &v) { return valueOf(ctx, v) - baseAddress(ctx, v.base); }

ExprValue yauld::symbolValue(Ctx &ctx, string_view name, string_view loc) {
  const LinkerScript &script = *ctx.script;
  if (name == ".") {
    if (script.dotBase != absoluteBase)
      return {script.dotBase, script.dot - baseAddress(ctx, script.dotBase), loc};
    error(ctx, str(loc) + ": unable to get location counter value");
    return 0;
  }
  const u32 id = ctx.symBuckets ? findSymbol(ctx, name) : 0; // Operands of FILL and TYPE are evaluated at once.
  const Kind kind = id ? kindOf(ctx, id) : KNone;
  if (kind != KDefined) {
    if (kind != KShared || script.hasAddresses)
      error(ctx, str(loc) + ": symbol not found: " + str(name));
    return {absoluteBase, 0, loc};
  }
  ExprValue v{absoluteBase, 0, loc};
  v.type = typeOf(ctx, id);
  const SymDef def = ctx.symDef[id];
  const Sec *s = ctx.symSec[id];
  if (!def.file) {
    const LinkerSym &l = ctx.linkerSyms[def.sym];
    v.base = l.cls;
    v.offset = offsetOf(ctx, l);
  } else if (isOfDso(ctx, id)) {
    if (ctx.slots[id].plt) {
      const Sec &plt = synSec(ctx, ctx.arch->pltSec ? SynPltSec : SynPlt);
      v = {plt.osec, pltEntryVA(ctx, ctx.slots[id].plt) - baseAddress(ctx, plt.osec), loc};
      v.type = STT_FUNC;
    } else {
      v = {s->osec, offsetOf(ctx, *s), loc};
      v.type = typeOf(ctx, id);
    }
  } else if (!s)
    v.offset = elfSym(ctx, id).value;
  else {
    v.base = s->osec;
    if (script.hasAddresses)
      v.offset = offsetInOutput(ctx, *ctx.objs[s->file], *s, elfSym(ctx, id).value);
    if (v.type == STT_GNU_IFUNC)
      unsupported(ctx, str(loc) + ": the value of the ifunc " + str(name));
  }
  return v;
}

// Which symbols are defined

// Whether a PROVIDE defines the symbol: something refers to it, and no input file defines it. The answer must not
// change when a definition is discarded later.
static bool isProvided(Ctx &ctx, string_view name) {
  const u32 id = findSymbol(ctx, name);
  if (!id || !(ctx.symState[id] & Inserted))
    return false;
  if (kindOf(ctx, id) == KDefined)
    ctx.script->unusedProvides.insert(id);
  return !ctx.script->unusedProvides.contains(id);
}

// lld: addScriptReferencedSymbolsToSymTable. References may extract members of archives.
void yauld::addReferencedSymbols(Ctx &ctx) {
  LinkerScript &script = *ctx.script;
  auto reference = [&](string_view name) { ctx.symState[addUndefined(ctx, name)] |= UsedInObj | Referenced; };
  for (string_view name : script.referencedSymbols)
    reference(name);
  std::unordered_map<string_view, std::vector<string_view>> refs;
  for (auto [name, ref] : script.provides)
    refs[name].push_back(ref);
  std::unordered_set<string_view> added;
  std::vector<string_view> work;
  auto add = [&](string_view name) {
    if (refs.contains(name) && isProvided(ctx, name) && added.insert(name).second)
      work.push_back(name);
  };
  for (auto [name, ref] : script.provides)
    add(name);
  while (!work.empty()) {
    string_view provided = work.back();
    work.pop_back();
    for (string_view name : refs[provided]) {
      reference(name);
      script.referencedSymbols.push_back(name); // for --gc-sections
      add(name);
    }
  }
}

static LinkerSym &linkerSymOf(Ctx &ctx, const Assignment &a) { return ctx.linkerSyms[ctx.symDef[a.id].sym]; }

static void define(Ctx &ctx, Assignment &a, u32 id) {
  a.id = id;
  const u32 st = ctx.symState[id];
  const bool isDefined = kindOf(ctx, id) == KDefined;
  if (!isDefined)
    ctx.script->definedAt.try_emplace(id, a.order);
  if (!isDefined || ctx.symDef[id].file) {
    ctx.symDef[id] = {0, u32(ctx.linkerSyms.size())};
    ctx.linkerSyms.push_back({id, LinkerSym::Assigned, absoluteBase, "", true});
  }
  ctx.symState[id] =
      (mergeVisibility(st, a.hidden ? STV_HIDDEN : STV_DEFAULT) & ~(KindMask | BindingMask | TypeMask | IsCommon)) |
      KDefined | UsedInObj;
  ctx.symSec[id] = nullptr;
  ctx.symFlags[id].store(0, relaxed);
}

// all: also those in the braces of an output section with ONLY_IF_RO or ONLY_IF_RW
template <class F> static void forEachAssignment(LinkerScript &script, bool all, F fn) {
  for (Command c : script.commands)
    if (auto *a = getAs<Assignment>(c))
      fn(*a);
    else if (OutputDesc &o = *std::get<OutputDesc *>(c); all || o.when == OutputDesc::Always)
      forEachOf<Assignment>(o.commands, fn);
}

// Defines the symbols, whose values are not known yet.
void yauld::declareSymbols(Ctx &ctx) {
  forEachAssignment(*ctx.script, false, [&](Assignment &a) {
    if (a.name != "." && !(a.provide && !isProvided(ctx, a.name))) {
      define(ctx, a, insertSymbol(ctx, a.name));
      traceSymbol(ctx, a.id, ctx.symState[a.id], 0, "definition of");
    }
  });
}

static void assignSymbol(Ctx &ctx, const Assignment &a) {
  const ExprValue v = a.expr();
  LinkerSym &s = linkerSymOf(ctx, a);
  s.cls = v.isAbsolute() ? absoluteBase : v.base;
  s.offset = v.isAbsolute() ? valueOf(ctx, v) : offsetIn(ctx, v);
  ctx.symState[a.id] = withType(ctx.symState[a.id], v.type);
}

// lld: LinkerScript::assignSymbol, setDot
void yauld::assign(Ctx &ctx, Assignment &a, const OutSec *in) {
  LinkerScript &script = *ctx.script;
  a.addr = script.dot;
  if (a.name == ".") {
    const u64 v = valueOf(ctx, a.expr());
    if (in && v < script.dot)
      script.recordedErrors.push_back(str(a.loc) + ": unable to move location counter (" + hex(script.dot) +
                                      ") backward to " + hex(v) + " for section '" + str(in->name) + "'");
    script.dot = v;
  } else if (a.id)
    assignSymbol(ctx, a);
  a.size = script.dot - a.addr;
}

// lld: processSymbolAssignments
void yauld::defineSymbols(Ctx &ctx) {
  LinkerScript &script = *ctx.script;
  script.dotBase = betweenSections;
  forEachAssignment(script, true, [&](Assignment &a) {
    if (!a.id && a.name != "." && !(a.provide && !isProvided(ctx, a.name))) { // ONLY_IF_RO or ONLY_IF_RW is true
      define(ctx, a, insertSymbol(ctx, a.name));
      ctx.rescan = true;
    }
    if (!a.id)
      return;
    if (u32 id = findSymbol(ctx, a.name); id != a.id) // as in lld, --wrap=foo changes foo to __wrap_foo
      define(ctx, a, id);
    assignSymbol(ctx, a);
    LinkerSym &s = linkerSymOf(ctx, a);
    s.script = a.loc;
    s.isAbsolute = s.cls == absoluteBase;
    if (!s.isAbsolute)
      s.offset = 0; // unknown, as in lld
    if (unlikely(ctx.symState[a.id] & Traced))
      puts((str(a.loc) + ": definition of " + str(fullName(ctx, a.id))).c_str());
  });
}

SymbolValues yauld::linkerSymValues(Ctx &ctx) {
  SymbolValues v;
  for (const LinkerSym &s : ctx.linkerSyms)
    v.push_back({s.cls, s.offset});
  return v;
}

u32 yauld::changedSymbol(Ctx &ctx, const SymbolValues &old) {
  u32 changed = 0;
  for (size_t i = 0; i < old.size(); ++i)
    if (const LinkerSym &s = ctx.linkerSyms[i];
        old[i] != std::pair(s.cls, s.offset) && (!changed || symName(ctx, s.id) < symName(ctx, changed)))
      changed = s.id;
  return changed;
}

// The addresses of all sections, which precede the assignments, are known.
u32 yauld::assignSymbols(Ctx &ctx, u64 dot) {
  LinkerScript &script = *ctx.script;
  if (script.commands.empty())
    return 0;
  script.hasAddresses = true;
  script.recordedErrors.clear();
  script.dot = dot;
  script.dotBase = ctx.outs.empty() ? betweenSections : ctx.outs.back().cls;
  const SymbolValues old = linkerSymValues(ctx);
  forEachAssignment(script, true, [&](Assignment &a) { assign(ctx, a, nullptr); });
  return changedSymbol(ctx, old);
}

void yauld::checkScriptConditions(Ctx &ctx) {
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
