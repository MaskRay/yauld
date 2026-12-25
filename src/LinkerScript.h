//===- LinkerScript.h -------------------------------------------*- C++ -*-===//

// Linker scripts and --defsym. ScriptParser.cpp reads them, LinkerScript.cpp evaluates expressions and assigns symbols,
// and ScriptSections.cpp does the layout.

#pragma once

#include "InputFiles.h"
#include <array>
#include <functional>
#include <variant>

namespace yauld {
// The value of an expression. A forward reference to a symbol or a section is resolved when it is evaluated.
struct ExprValue {
  int base = absoluteBase;    // see Base
  u64 offset = 0;             // from base
  string_view loc = {};       // "file:line" of the token that it comes from
  bool forceAbsolute = false; // ABSOLUTE(...)
  bool isInInput = false;     // It is relative to an input section in the output section `base`.
  u8 type = STT_NOTYPE;       // of a symbol. The result of an operation has none
  u64 align = 1;              // that valueOf() applies

  ExprValue(u64 v) : offset(v) {}
  ExprValue(int base, u64 offset, string_view loc, bool forceAbsolute = false)
      : base(base), offset(offset), loc(loc), forceAbsolute(forceAbsolute) {}
  // Returns the result of an operation that has the base of this operand.
  ExprValue withOffset(u64 newOffset, bool isForcedAbsolute) const {
    ExprValue result(base, newOffset, loc, isForcedAbsolute);
    result.isInInput = isInInput;
    return result;
  }
  bool isAbsolute() const { return forceAbsolute || base == absoluteBase; }
};
using Expr = std::function<ExprValue()>;

// `symbol = expr` or `. = expr`. ASSERT(...) is an assignment of `.` to itself.
struct Assignment {
  string_view name;
  Expr expr;
  // The position among all assignments and uses of DEFINED(), which looks only at the assignments before it
  u32 order;
  string_view loc;
  string_view text; // for the map file
  bool provide = false;
  bool hidden = false;
  bool isRelroEnd = false; // has DATA_SEGMENT_RELRO_END
  u32 id = 0;              // of the symbol, or 0: `.`, or a PROVIDE without a use
  // For the map file: `.` before the assignment, and by how much it moves
  u64 addr = 0;
  u64 size = 0;
};

// BYTE(expr), SHORT(expr), LONG(expr) or QUAD(expr)
struct DataCommand {
  Expr expr;
  u32 size;
  string_view text; // for the map file
  u64 offset = 0;   // in the output section
};

// A pattern for the name of a file or a section
struct NamePattern {
  string_view text;
  bool isExact; // in quotes
  GlobPattern glob;
  bool match(string_view s) const { return isExact ? s == text : glob.match(s); }
};

// EXCLUDE_FILE(a.o) .text .text.*
struct SectionPattern {
  std::vector<NamePattern> excludedFiles;
  std::vector<NamePattern> names;
  // SORT_BY_NAME(SORT_BY_ALIGNMENT(...))
  SortBy outer = SortBy::Default;
  SortBy inner = SortBy::Default;
};

// *(.text .text.*), in an output section
struct InputDesc {
  enum {
    AnyFile,
    Archive,  // a.a:
    NoArchive // :a.o
  } fileKind = AnyFile;
  NamePattern file;
  // SHF_* of INPUT_SECTION_FLAGS
  u64 withFlags = 0;
  u64 withoutFlags = 0;
  bool keep = false;
  // OVERWRITE_SECTIONS replaces the output section. As in lld, KEEP still counts.
  bool isOverwritten = false;
  std::vector<SectionPattern> patterns;
  // The sections that match. Once the order of the output sections is known, they are the `num` elements of
  // Ctx::classRuns from `first` on.
  std::vector<RunRef> sections;
  u32 first = 0;
  u32 num = 0;
};

// name (attributes) : ORIGIN = origin, LENGTH = length
struct MemoryRegion {
  string_view name;
  Expr origin;
  Expr length;
  struct Attributes {
    // SHF_*
    u64 set = 0;
    u64 clear = 0;
    bool matchesAny(u64 flags) const { return flags & set || ~flags & clear; }
  };
  Attributes allowed;
  Attributes forbidden;
  u64 pos = 0; // the end of what is in it so far
};

// name PT_LOAD FILEHDR PHDRS AT(lma) FLAGS(flags);
struct PhdrDesc {
  string_view name;
  u32 type;
  bool hasFileHeader = false;
  bool hasPhdrs = false;
  std::optional<u32> flags;
  Expr lma;
};

// .text : { *(.text) }, or what holds input sections that no description matches
struct OutputDesc {
  string_view name;
  string_view loc;
  int cls;
  // name addr : AT(lma) ALIGN(align) SUBALIGN(subalign)
  Expr addr;
  Expr lma;
  Expr align;
  Expr subalign;
  std::optional<u32> type;                               // TYPE=
  bool nonAlloc = false;                                 // (COPY), (INFO), (OVERLAY)
  enum { Always, IfReadOnly, IfWritable } when = Always; // ONLY_IF_RO, ONLY_IF_RW
  std::optional<std::array<u8, 4>> filler;
  bool mayBeRelro = false;  // between DATA_SEGMENT_ALIGN and DATA_SEGMENT_RELRO_END
  bool usesSymbols = false; // one of its expressions does
  bool inOverlay = false;
  bool startsOverlay = false;
  string_view regionName;    // >
  string_view lmaRegionName; // AT>
  MemoryRegion *region = nullptr;
  MemoryRegion *lmaRegion = nullptr;
  // Names of segments. Without any, those of the previous output section with SHF_ALLOC count.
  std::vector<string_view> phdrs;
  std::vector<std::variant<Assignment *, InputDesc *, DataCommand *>> commands;
  bool isOrphan = true;   // no command that is in effect describes it
  bool hasInputs = false; // as in lld, also if the linker does not need them
};

// A command outside of output sections
using Command = std::variant<Assignment *, OutputDesc *>;

// Returns the command if it is a T, or null.
template <class T, class... Ts> T *getAs(const std::variant<Ts...> &command) {
  T *const *p = std::get_if<T *>(&command);
  return p ? *p : nullptr;
}

template <class T, class Commands, class Fn> void forEachOf(const Commands &commands, Fn fn) {
  for (const auto &command : commands)
    if (T *t = getAs<T>(command))
      fn(*t);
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

// All scripts of a link, and the state of the layout with them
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
  bool seenDataAlign = false;
  bool seenRelroEnd = false;

  // OutputDesc::cls of the output sections that are described, and of those that an expression or a symbol uses
  std::unordered_set<int> describedClasses;
  std::unordered_set<int> usedClasses;
  // All patterns, in the order in which they are tried, and the indices of those that match a section name
  std::vector<std::pair<InputDesc *, const SectionPattern *>> patterns;
  PerThread<std::unordered_map<string_view, std::vector<u32>>> patternsOf;
  // Sections that no pattern matches, with the message of --orphan-handling
  std::vector<std::pair<const Sec *, string>> orphans;

  std::vector<string_view> referencedSymbols;
  // A symbol of a PROVIDE, and one that its value refers to
  std::vector<std::pair<string_view, string_view>> provides;
  std::unordered_set<u32> unusedProvides; // the inputs define the symbol
  std::unordered_map<u32, u32> definedAt; // Assignment::order by symbol id
  u32 numOrdered = 1;                     // the next Assignment::order

  // While addresses are being assigned
  int dotBase = absoluteBase; // the output section that `.` is in, or absoluteBase: there is no `.`
  u64 dot = 0;
  bool hasAddresses = false;          // false: only whether a value is absolute matters yet
  std::vector<string> recordedErrors; // of the last pass. An earlier one may see values that are not final
};

void readLinkerScript(Ctx &ctx, const Arg &arg);
void readDefsym(Ctx &ctx, string_view text);
void readVersionScripts(Ctx &ctx);
// Fills in LinkerScript::patterns after the last script.
void collectPatterns(Ctx &ctx);
// Returns null if there is no such region.
MemoryRegion *findRegion(Ctx &ctx, string_view name);

u64 valueOf(Ctx &ctx, const ExprValue &value);
// Returns the offset in the output section that the value is relative to.
u64 offsetIn(Ctx &ctx, const ExprValue &value);
ExprValue symbolValue(Ctx &ctx, string_view name, string_view loc);

void addReferencedSymbols(Ctx &ctx);
void declareSymbols(Ctx &ctx);
// Decides which symbols are absolute.
void defineSymbols(Ctx &ctx);
// in: the output section whose braces the assignment is in, or null
void assign(Ctx &ctx, Assignment &assignment, const OutSec *in);
void checkScriptConditions(Ctx &ctx);
// LinkerSym::cls and offset of each symbol of the linker
using SymbolValues = std::vector<std::pair<int, u64>>;
SymbolValues linkerSymValues(Ctx &ctx);
// Returns the id of the first symbol by name whose value is not the old one, or 0.
u32 changedSymbol(Ctx &ctx, const SymbolValues &old);

// ScriptSections.cpp

// Whether KEEP matches the section.
bool isKept(Ctx &ctx, const ObjFile &file, string_view name, u64 flags);
// Sets the classes of all input sections, and Ctx::outs.
void matchSections(Ctx &ctx);
// Sets the attributes of Ctx::outs, after merging.
void commitSections(Ctx &ctx);
// Updates the attributes of an output section for a section that it gets. (lld: OutputSection::commitSection)
void commitSection(Ctx &ctx, OutSec &out, const ObjFile &file, const Sec &sec);
// Adds a section for copy relocations.
void addSection(Ctx &ctx, ObjFile &file, u32 secIndex);
void orderOutputs(Ctx &ctx);
// Does the same for the default layout.
void describeOutputs(Ctx &ctx);
// Returns the output section and the symbol that have changed, or -1 and 0.
std::pair<int, u32> assignAddresses(Ctx &ctx);
// Creates the segments of PHDRS.
void createDescribedPhdrs(Ctx &ctx);
void allocateHeaders(Ctx &ctx);
void checkRegions(Ctx &ctx);
// Reports the references that NOCROSSREFS prohibits.
void checkCrossRefs(Ctx &ctx);
void checkExecuteOnly(Ctx &ctx);
void printMemoryUsage(Ctx &ctx);

// Returns the merge sections in the order of input section descriptions.
std::vector<Merge *> mergesInOrder(Ctx &ctx);
} // namespace yauld
