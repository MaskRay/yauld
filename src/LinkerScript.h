// Linker scripts and --defsym: what ScriptParser.cpp reads and LinkerScript.cpp evaluates.
#pragma once
#include "InputFiles.h"
#include <array>
#include <functional>
#include <variant>

namespace yauld {
// The value of an expression. A forward reference to a symbol or a section is resolved when it is evaluated.
struct ExprValue {
  int base = absoluteBase; // see Base
  u64 offset = 0;          // from base
  string_view loc = {};    // "file:line" of the token that it comes from
  bool forceAbsolute = false;
  u8 type = STT_NOTYPE; // of a symbol. The result of an operation has none
  u64 align = 1;        // that valueOf() applies
  ExprValue(u64 v) : offset(v) {}
  ExprValue(int base, u64 offset, string_view loc, bool forceAbsolute = false)
      : base(base), offset(offset), loc(loc), forceAbsolute(forceAbsolute) {}
  bool isAbsolute() const { return forceAbsolute || base == absoluteBase; }
};
using Expr = std::function<ExprValue()>;

// `symbol = expr` or `. = expr`. ASSERT(...) is an assignment of `.` to itself.
struct Assignment {
  string_view name;
  Expr expr;
  u32 order;             // among all assignments and DEFINED(), for the latter
  string_view loc, text; // text: for the map file
  bool provide = false, hidden = false;
  bool isRelroEnd = false; // has DATA_SEGMENT_RELRO_END
  u32 id = 0;              // of the symbol, or 0: `.`, or a PROVIDE without a use
  u64 addr = 0, size = 0;  // of `.` before the assignment, and by how much it moves
};

// BYTE(expr), SHORT(expr), LONG(expr) or QUAD(expr)
struct DataCommand {
  Expr expr;
  u32 size;
  string_view text; // for the map file
  u64 offset = 0;   // in the output section
};

struct NamePattern {
  string_view text;
  bool isExact; // in quotes
  GlobPattern glob;
  bool match(string_view s) const { return isExact ? s == text : glob.match(s); }
};
// EXCLUDE_FILE(a.o) .text .text.*
struct SectionPattern {
  std::vector<NamePattern> excludedFiles, names;
  SortBy outer = SortBy::Default, inner = SortBy::Default;
};
// *(.text .text.*), in an output section
struct InputDesc {
  enum { AnyFile, Archive /* a.a: */, NoArchive /* :a.o */ } fileKind = AnyFile;
  NamePattern file;
  u64 withFlags = 0, withoutFlags = 0; // SHF_*
  bool keep = false;
  bool isOverwritten = false; // OVERWRITE_SECTIONS replaces the output section. As in lld, KEEP still counts
  std::vector<SectionPattern> patterns;
  std::vector<RunRef> sections; // before the order of the output sections is known, then in Ctx::classRuns
  u32 first = 0, num = 0;       // elements of Ctx::classRuns
};

// name (attributes) : ORIGIN = origin, LENGTH = length
struct MemoryRegion {
  string_view name;
  Expr origin, length;
  struct Attributes {
    u64 set = 0, clear = 0; // SHF_*
    bool matchesAny(u64 flags) const { return flags & set || ~flags & clear; }
  } allowed, forbidden;
  u64 pos = 0; // the end of what is in it so far
};
// name PT_LOAD FILEHDR PHDRS AT(lma) FLAGS(flags);
struct PhdrDesc {
  string_view name;
  u32 type;
  bool hasFileHeader = false, hasPhdrs = false;
  std::optional<u32> flags;
  Expr lma;
};

// .text : { *(.text) }, or what holds input sections that no description matches
struct OutputDesc {
  string_view name, loc;
  int cls;
  Expr addr, lma, align, subalign;
  std::optional<u32> type;
  bool nonAlloc = false;                                 // (COPY), (INFO), (OVERLAY)
  enum { Always, IfReadOnly, IfWritable } when = Always; // ONLY_IF_RO, ONLY_IF_RW
  std::optional<std::array<u8, 4>> filler;
  bool mayBeRelro = false; // between DATA_SEGMENT_ALIGN and DATA_SEGMENT_RELRO_END
  bool usesSymbols = false, inOverlay = false, startsOverlay = false;
  string_view regionName, lmaRegionName; // > and AT>
  MemoryRegion *region = nullptr, *lmaRegion = nullptr;
  std::vector<string_view> phdrs; // names. Without any, those of the previous one with SHF_ALLOC count
  std::vector<std::variant<Assignment *, InputDesc *, DataCommand *>> commands;
  bool isOrphan = true;   // no command that is in effect describes it
  bool hasInputs = false; // as in lld, also if the linker does not need them
};
using Command = std::variant<Assignment *, OutputDesc *>;
template <class T, class... Ts> T *getAs(const std::variant<Ts...> &c) { // or null
  auto *p = std::get_if<T *>(&c);
  return p ? *p : nullptr;
}
template <class T, class V, class F> void forEachOf(const V &commands, F fn) {
  for (auto &c : commands)
    if (auto *p = getAs<T>(c))
      fn(*p);
}

// SECTIONS { ... } INSERT AFTER .text;
struct Insertion {
  std::vector<string_view> names;
  bool isAfter;
  string_view where;
};
// NOCROSSREFS(.a .b) or NOCROSSREFS_TO(.a .b), where only references to the first one are prohibited
struct NoCrossRefs {
  std::vector<string_view> names;
  bool toFirst = false;
};

struct LinkerScript {
  std::vector<Command> commands;
  bool hasSections = false;             // SECTIONS without INSERT, which replaces the default layout
  bool hasDescriptions = false;         // or another command that takes part in the layout
  std::vector<OutputDesc *> overwrites; // OVERWRITE_SECTIONS
  std::vector<Insertion> insertions;
  std::vector<NoCrossRefs> noCrossRefs;
  bool keeps = false; // has KEEP, which matters
  std::vector<PhdrDesc> phdrs;
  std::vector<std::pair<string_view, MemoryRegion *>> regions; // by name, of which REGION_ALIAS adds more
  bool seenDataAlign = false, seenRelroEnd = false;
  std::unordered_set<int> describedClasses, usedClasses; // of OutputDesc::cls; used: in an expression, by a symbol
  std::vector<std::pair<InputDesc *, const SectionPattern *>> patterns;    // all, in the order in which they are tried
  PerThread<std::unordered_map<string_view, std::vector<u32>>> patternsOf; // indices in patterns, by section name
  std::vector<std::pair<const Sec *, string>> orphans;                     // with the message of --orphan-handling
  std::vector<string_view> referencedSymbols;
  std::vector<std::pair<string_view, string_view>> provides; // a symbol of a PROVIDE, one that its value refers to
  std::unordered_set<u32> unusedProvides;                    // the inputs define the symbol
  std::unordered_map<u32, u32> definedAt;                    // Assignment::order by symbol id
  u32 numOrdered = 1;

  // While addresses are being assigned
  int dotBase = absoluteBase; // the output section that `.` is in, or absoluteBase: there is no `.`
  u64 dot = 0;
  bool hasAddresses = false;          // false: only whether a value is absolute matters yet
  std::vector<string> recordedErrors; // of the last pass. An earlier one may see values that are not final
};

void readLinkerScript(Ctx &ctx, const Arg &a);
void readDefsym(Ctx &ctx, string_view text);
void collectPatterns(Ctx &ctx);                       // after the last script
MemoryRegion *findRegion(Ctx &ctx, string_view name); // or null

u64 valueOf(Ctx &ctx, const ExprValue &v);
u64 offsetIn(Ctx &ctx, const ExprValue &v); // in its section
ExprValue symbolValue(Ctx &ctx, string_view name, string_view loc);

void addReferencedSymbols(Ctx &ctx);
void declareSymbols(Ctx &ctx);
void defineSymbols(Ctx &ctx);                           // decides which of them are absolute
void assign(Ctx &ctx, Assignment &a, const OutSec *in); // in: the output section whose braces it is in, or null
void checkScriptConditions(Ctx &ctx);                   // reports recordedErrors
using SymbolValues = std::vector<std::pair<int, u64>>;  // LinkerSym::cls, offset
SymbolValues linkerSymValues(Ctx &ctx);
u32 changedSymbol(Ctx &ctx, const SymbolValues &old); // the first one by name, or 0

// The layout with descriptions, in ScriptSections.cpp
bool isKept(Ctx &ctx, const ObjFile &f, string_view name, u64 flags); // by KEEP
void matchSections(Ctx &ctx);                 // sets the classes of all input sections, and Ctx::outs
void commitSections(Ctx &ctx);                // sets the attributes of Ctx::outs, after merging
void addSection(Ctx &ctx, ObjFile &f, u32 i); // for a copy relocation
void orderOutputs(Ctx &ctx);
void describeOutputs(Ctx &ctx);                // the same for the default layout
std::pair<int, u32> assignAddresses(Ctx &ctx); // the output section and the symbol that have changed, or -1 and 0
void createDescribedPhdrs(Ctx &ctx);           // by PHDRS
void allocateHeaders(Ctx &ctx);
void checkRegions(Ctx &ctx);
void checkCrossRefs(Ctx &ctx); // for NOCROSSREFS
void printMemoryUsage(Ctx &ctx);
} // namespace yauld
