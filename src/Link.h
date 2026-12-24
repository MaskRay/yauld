// The data model shared by all phases.
#pragma once
#include "Base.h"
#include "Glob.h"
#include "OutputFile.h"
#include <optional>
#include <unordered_map>
#include <unordered_set>

namespace yauld {
// Section flags. Everything later phases ask about an input section.
enum : u16 {
  SAlloc = 1 << 0,
  SWrite = 1 << 1,
  SExec = 1 << 2,
  STls = 1 << 3,
  SNobits = 1 << 4,
  SMerge = 1 << 5,   // SHF_MERGE
  SStrings = 1 << 6, // SHF_STRINGS
  SPieces = 1 << 7,  // merged piece by piece
  SEh = 1 << 8,      // .eh_frame
  SRoot = 1 << 9,    // kept by --gc-sections
  SRetain = 1 << 10, // SHF_GNU_RETAIN
  SLarge = 1 << 11,  // SHF_X86_64_LARGE
  SLinkOrder = 1 << 12,
  SHasDependents = 1 << 13, // see Dependent
  SRedirected = 1 << 15,    // has relocations in Ctx::redirects
  SCompressed = 1 << 14,    // size and p2align are those without compression
};

struct Sec {
  u32 off, size; // in the file
  // Relocations. For SPieces relOff is the index in ObjFile::merges, for SHT_RELA the one in ObjFile::secs that they
  // apply to
  u32 relOff, numRel;
  u32 file;
  u32 group; // next section of the section group, a cycle; 0: none
  u16 osec, entsize, flags;
  u8 p2align, type; // type: SHT_*, see secType()
};
static_assert(sizeof(Sec) == 32);

constexpr u64 shfLarge = 0x10000000; // SHF_X86_64_LARGE, unused on the other targets
// The usual sh_flags. SectionDigester::addUnusualFlags() is for the others.
constexpr u64 usualFlags =
    SHF_WRITE | SHF_ALLOC | SHF_EXECINSTR | SHF_MERGE | SHF_STRINGS | SHF_INFO_LINK | SHF_GROUP | SHF_TLS;
// Section types that elf.h lacks
constexpr u32 shtCrel = 0x40000014;
constexpr u32 shtLlvmAddrsig = 0x6fff4c03;
constexpr u32 shtLlvmDependentLibraries = 0x6fff4c04;
constexpr u32 shtLlvmCallGraphProfile = 0x6fff4c09;
constexpr u32 shtLlvmLto = 0x6fff4c0c;
constexpr u32 shtLlvmCfiJumpTable = 0x6fff4c0e;
constexpr u32 shtLlvmDyndbg = 0x6fff4c10;
// Sec::type is the type, or 0xc0 | n for SHT_LLVM_*, 0xe0 | n for processor-specific types and 0xf0 | n for SHT_GNU_*.
inline u32 secType(u8 t) {
  if (likely(t < 0xc0))
    return t;
  return t >= 0xf0 ? 0x6fffff00 | t : t >= 0xe0 ? SHT_LOPROC | (t & 15) : 0x6fff4c00 | (t & 31);
}
inline u8 secTypeCode(u32 type) {
  return likely(type < SHT_LOOS) ? type : type | (type >= SHT_LOPROC ? 0xe0 : type >> 8 == 0x6fff4c ? 0xc0 : 0);
}
// ObjFile::state bits.
// Orphan: still without an output section, while matchSections() runs
// KeepUnique: not to be folded
// Folded: equal to an earlier section, whose place it has if it is Live; relOff is the index in Ctx::folded
enum : u8 { Live = 1, Discarded = 2, Orphan = 4, KeepUnique = 8, Folded = 16 };

// Indices into ObjFile::secs that name no section: symbols in them are absolute or undefined.
constexpr u32 noSec = 0, discardedSec = 1, firstSec = 2;

struct Group {
  u32 sig; // symbol id; 0 if it is not a COMDAT group
  bool kept;
  u32 off, n; // section header indices in the file
};

// A section whose contents are merged with others.
struct Merge {
  Sec *sec;
  const u8 *data;
  u32 numPieces, parent; // parent: index into mergedSecs
  u32 *off;              // input offsets of the pieces
  atomic<u32> *hash;     // hash of a piece; the lowest bit tells whether it is live
  u32 *out;              // offsets in the merged section, 0 for dropped pieces
  u64 key;               // sections with equal keys are merged
  u8 p2align;
};

struct EhPiece {
  u32 off, size;
  u32 rel; // index of the first relocation, or noRel
  u32 cie; // for an FDE the index of its CIE, for a CIE the output offset of the first equal one
  u32 out; // offset in the output section, or dead
};
constexpr u32 noRel = ~0u, dead = ~0u;

struct EhSec {
  Sec *sec;
  Vec<EhPiece> cies, fdes;
  u32 end = 0; // of the pieces; a terminator may follow
};

// ObjFile::symInfo
enum : u8 { IVis = 3, IWeak = 4, IUnique = 8, IDefined = 16, ITls = 32, ICommon = 64 };

namespace dwarf {
class DWARFCache;
}

// A SHF_LINK_ORDER section and the section its sh_link refers to, or a section with relocations for the output and
// the section that they apply to. Indices in ObjFile::secs
struct Dependent {
  u32 on, sec;
};

enum DigestState : u8 { DigestNone, DigestClaimed, DigestDone, DigestIncompatible /* with the target */ };

struct ObjFile {
  const u8 *data;
  u64 size;
  string_view path, member; // member: name in the archive `path`
  u32 id;
  u32 order; // files in one group have the same number
  bool extracted;
  bool justSymbols;  // from --just-symbols: no sections, so all symbols are absolute
  bool isBinary;     // made of a file for --format=binary
  bool thin;         // a member of a thin archive; digest() maps it
  bool checkGlobals; // bindFile() checks the type and binding of each global symbol
  bool definesTls;   // a global STT_TLS symbol
  bool definesIfunc; // a global STT_GNU_IFUNC symbol
  atomic<u8> digestState;
  const char *problem;    // what makes the file unsupported
  u32 features;           // Arch::featureAnd
  u32 pos;                // in liveObjs
  u32 addrsig, callGraph; // section header indices of .llvm_addrsig and .llvm.call-graph-profile, or 0

  const Shdr *shdrs;  // null for the files of the linker, which have
  string_view *names; // the names of secs instead
  const char *shstrtab;
  u32 numShdrs, numSecs;
  const u32 *shndxTable;  // of the SHT_SYMTAB_SHNDX section: section header indices of the symbols with SHN_XINDEX
  u32 *headers = nullptr; // with copyRelocs, by index in secs: that of the section header
  u32 *secIdx;            // section header index -> index into secs
  Sec *secs;              // in section header order, from firstSec on
  atomic<u8> *state;
  u64 *secOff; // offset in the output section

  const ElfSym *syms;
  const char *strtab;
  u64 strtabSize;
  u32 numSyms, firstGlobal;
  u32 *symId;          // per global: symbol id
  u8 *symInfo;         // per global
  u16 *localLen;       // per local: name length, or noName if it never goes to .symtab
  u64 *localVA;        // per local: address with the flag bits of symVA
  string_view fileSym; // the name of the STT_FILE symbol that -r adds
  u32 *localIndex;     // with copyRelocs, per local: index in .symtab, or 0

  Vec<Group> groups;
  Vec<Merge> merges;
  Vec<EhSec> ehs;
  Vec<Dependent> dependents; // sorted
  Vec<u32> startStop;        // sections that __start_ and __stop_ symbols keep
  u32 ehSize, numFdes;       // of the live FDEs
  bool hasFile;              // has an STT_FILE symbol
  bool hasDependentLibraries, needsExecStack;

  u32 numLocals, localStart, localName; // .symtab: number of locals, their first index, their first offset in .strtab
  u64 localNameSize;

  string name() const {
    return member.empty() ? str(path)
                          : str(path) + "(" + str(thin ? member : member.substr(member.rfind('/') + 1)) + ")";
  }
  const Rela *rels(const Sec *s) const { return (const Rela *)(data + s->relOff); }
  u32 indexOf(const Sec *s) const { return u32(s - secs); }
  u8 stateOf(const Sec *s) const { return state[indexOf(s)].load(relaxed); }
  // The section header index of an element of syms, or 0.
  u32 headerOf(const ElfSym &s) const {
    return likely(s.shndx < SHN_LORESERVE) ? s.shndx : s.shndx == SHN_XINDEX ? shndxTable[&s - syms] : 0;
  }
  u32 secOf(const ElfSym &s) const { return secIdx[headerOf(s)]; }
  u32 headerOf(const Sec *s) const; // section header index
  string secName(const Sec *s) const;
  string place(const Sec *s) const { return name() + ":(" + secName(s) + ")"; }
  bool isObject() const { return shdrs && !isBinary; } // in lld's objectFiles
};
constexpr u16 noName = 0xffff;
// Of an element of .gnu.version. The other bit means that the version is hidden.
constexpr u16 versionMask = 0x7fff;

struct DsoFile {
  const u8 *data;
  u64 size;
  string_view path, soname;
  atomic<u8> digestState;
  atomic<bool> needed;
  bool asNeeded;
  u32 id;
  u32 order; // as in ObjFile
  const ElfSym *syms;
  const char *strtab;
  u32 numSyms, firstGlobal;
  u32 *symId;       // per global; 0 if only versioned references can see it
  u32 *versionedId; // per global: the id of name@version, or 0
  const u16 *versym;
  Vec<const char *> verdefs, verneeds, dtNeeded; // version names by index
  // Output
  u32 *vernaux; // version index -> identifier in the output, 0 if not used

  string name() const { return str(path); }
  u16 versionOf(u32 sym) const { return versym ? read<u16>((const u8 *)versym + 2 * sym) : VER_NDX_GLOBAL; }
};

// Symbols are ids into parallel arrays. Id 0 means none.
enum Kind : u32 { KNone, KLazy, KUndef, KShared, KDefined };
enum : u32 {
  KindMask = 7,
  Weak = 1 << 3,   // STB_WEAK
  Unique = 1 << 4, // STB_GNU_UNIQUE; neither: STB_GLOBAL
  BindingMask = Weak | Unique,
  VisShift = 5,
  VisMask = 3 << VisShift,
  Inserted = 1 << 7,   // in symVector
  UsedInObj = 1 << 8,  // lld: isUsedInRegularObj
  Referenced = 1 << 9, // undefined in some object
  Exported = 1 << 10,
  ComdatKept = 1 << 11, // signature of a kept COMDAT group
  Traced = 1 << 12,     // --trace-symbol
  DsoDefined = 1 << 13, // in some shared library
  TypeShift = 14,       // STT_* of the last weak reference to a KLazy symbol, or of an undefined one without a file
  TypeMask = 15 << TypeShift,
  IsCommon = 1 << 18,        // KDefined, by a common symbol; until addCommonSections()
  VersionLocal = 1 << 19,    // VER_NDX_LOCAL, by a version script or --exclude-libs
  VersionAssigned = 1 << 20, // by a pattern of a version script that is no glob
  InDynamicList = 1 << 21,
  Versioned = 1 << 22, // inserted with a name that contains '@'
};
struct Common {
  u64 align, size;
  u32 type;
};
struct SymKey {
  u64 name; // pointer; hash bits 48-63 on top
  u32 len;
  atomic<u32> next;
};
struct SymDef {
  u32 file; // index into objs, or dsoBit | index into dsos; 0: of the linker
  u32 sym;  // of the file; an index into linkerSyms if the linker defines the symbol
};
constexpr u32 dsoBit = 1u << 31;

// What a GOT entry is for, in the order of the entries of one symbol. All but GotAddress and GotTlsIe take two entries.
enum GotUse : u8 { GotAddress, GotTlsDesc, GotTlsGd, GotTlsIe, GotTlsLd /* needs no symbol */ };

// symFlags, and LocalNeed::flags
enum : u16 {
  Marked = 1, // referenced by a live section
  Plain = 2,  // defined in a section of an object, no TLS, no ifunc, not preemptible
  Preempt = 4,
  NeedPlt = 8,
  NeedGot = 16,                   // << GotUse
  NeedCopy = NeedGot << GotTlsLd, // a copy relocation
  NeedAddress = NeedCopy << 1,    // of a function: its PLT entry has to be its address
  NeedMask = NeedPlt | (NeedCopy - NeedGot) | NeedCopy | NeedAddress,
};

// Flag bits of symVA and localVA.
// Section symbol of a merge section: the addend selects the piece. Undefined or preemptible symbol: calls use its PLT
// entry, if it has one.
constexpr u64 slowVA = 1ull << 63;
constexpr u64 pcOnlyVA = 1ull << 62; // good for PC-relative use only
constexpr u64 vaMask = pcOnlyVA - 1;
inline u64 addressOf(u64 sva) { return i64(sva << 2) >> 2; } // an absolute symbol may be negative

// Output section classes: input sections of one class make one output section.
enum OutClass : u16 {
  OText,
  ORodata,
  ODataRelRo,
  OData,
  OBss,
  OBssRelRo,
  OTbss,
  OTdata,
  OInitArray,
  OFiniArray,
  OPreinitArray,
  OGccExceptTable,
  OEhFrame,
  OComment,
  OStripped, // has no output section: symbols become absolute
  OInit,
  OFini,
  OCtors,
  ODtors,
  numKnownClasses
};

// Against a preemptible symbol: Arch::symbolicRel, or its size
struct DynReloc {
  u32 sym, type;
  const Sec *sec;
  u64 off; // in the section
  i64 addend;
};
struct LocalSym {
  u32 file, sym; // file: position in liveObjs
  auto operator<=>(const LocalSym &) const = default;
};
struct Slots {
  u32 got[GotTlsLd], plt, dynsym; // index + 1
};
// A local symbol that needs GOT entries or, for an ifunc, a PLT entry.
struct LocalNeed {
  LocalSym local;
  u16 flags; // Need*
  Slots slots;
};

enum Synthetic {
  SynInterp,
  SynBss, // SynBss and SynBssRelRo tell where copy relocations go, and are never needed
  SynBssRelRo,
  SynBuildId,
  SynDynsym,
  SynVersym,
  SynVerdef,
  SynVerneed,
  SynGnuHash,
  SynHash,
  SynDynamic,
  SynDynstr,
  SynRelaDyn,
  SynRelrDyn,
  SynEhFrameHdr,
  SynEhFrame,
  SynPackageNote,
  SynGot,
  SynGotPlt,
  SynRelroPadding,
  SynRelaPlt,
  SynPlt,
  SynPltSec, // what calls use with IBT
  SynIplt,
  SynGnuProperty,
  SynDebugNames,
  SynGdbIndex,
  SynGnuStack,
  SynSymtab,
  SynShstrtab,
  SynStrtab,
  numSynthetics
};
// Where a section of the linker is in the output. Its size is that of synSec().
struct SynPlace {
  int out = -1; // index into outs; -1: is not needed
  u64 va = 0, off = 0;
  u8 *discarded = nullptr; // what to write to if SECTIONS discards it
};

struct Compression {
  u32 type, level; // ELFCOMPRESS_*, or 0; level 0 is the default
};
// For --branch-to-branch: the relocation that replaces the one with this index
struct Redirect {
  u32 index, file; // file: the object whose symbols rela refers to
  Rela rela;
};
struct OutputDesc;
struct OutSec {
  string_view name;
  int cls = -1; // of its input sections
  u32 type = 0, align = 1, rank = 0, link = 0, info = 0, shName = 0;
  u64 flags = 0, entsize = 0, addr = 0, off = 0, size = 0;
  int load = -1;                       // index into phdrs
  bool relro = false;                  // see isRelro()
  OutputDesc *desc = nullptr;          // from orderOutputs() or describeOutputs() on
  const u64 *startVA = nullptr;        // from --section-start
  std::vector<string_view> compressed; // the contents, if it has SHF_COMPRESSED
};

// A segment
struct OutPhdr {
  // What `first` and `last` may be instead of an index into outs
  enum : int { FileHeader = -1, ProgramHeaders = -2, Empty = -3, Removed = -4 };

  u32 type;
  u32 flags;
  u64 align;
  int first;
  int last;
  u64 lmaOffset = 0;      // PT_LOAD: load address minus address
  std::optional<u64> lma; // p_paddr if PHDRS has AT
};

// The sections of one file in one output section. Its size depends on where it starts only until the largest alignment
// so far is reached, hence the segments.
struct Run {
  u32 cls;
  u32 numSegs;
  // Indices of its first and last section in ObjFile::secs
  u32 first;
  u32 last;
  struct {
    u64 size;
    u32 p2align;
  } segs[8];
  u64 start;
};
struct RunRef {
  ObjFile *file;
  u64 end;
  u32 first, last;  // indices of its first and last section in ObjFile::secs
  u32 linkedTo = 0; // of a single section with SHF_LINK_ORDER: index in ObjFile::secs
};

struct Shard {
  struct Piece {
    const u8 *p;
    u32 len, off;
  };
  Vec<Piece> pieces;
  u64 off, size;
};
struct Merged {
  u8 p2align;
  Sec *leader;
  u64 size;
  Vec<Merge *> members;
  Shard shards[32];
};

struct GotEntry {
  u32 id;         // or
  LocalSym local; // if id is 0
  GotUse use;
  bool second; // of the two entries
};
// An ifunc that is not preemptible. It has a PLT entry in .iplt, whose .got.plt entry the resolver fills.
struct Ifunc {
  u32 id;
  LocalSym local;   // if id is 0
  bool isCanonical; // The address of the symbol is the PLT entry. .symtab has another local symbol for the resolver.
  u32 plt;          // slot, after those of pltSyms
  u64 resolver = 0; // address
};
// A symbol of a shared library that the output defines, in .bss or .bss.rel.ro.
struct CopiedSym {
  u32 id;
  u32 sec;    // index in Ctx::copyFile
  bool alias; // of the previous one, which has the relocation
};
struct DynSym {
  u32 id, name;
};

// Range of .symtab and .strtab that a chunk of symVector owns.
struct SymChunk {
  u32 localized, global; // first indices in .symtab
  u64 name;
};
// What the value of a symbol or an expression is relative to, if it is not a class of output section
enum Base : int { absoluteBase = -1, betweenSections = -2 /* `.` */, elfHeader = -3, programHeaders = -4 };
struct LinkerSym {
  u32 id;
  enum Kind {
    Header,
    GotPlt,
    Bss,
    End,
    Etext,
    Edata,
    Dynamic,
    ClassStart,
    ClassEnd,
    TlsBase,
    RelaDyn,
    RelaDynEnd,
    Assigned // by a linker script or --defsym
  } kind;
  int cls;                 // see Base, below
  string_view script = {}; // Assigned: where
  bool isAbsolute = false; // Assigned: before there are addresses. This decides about relocations.
  int syn = -1;            // a Synthetic
  bool end = false;        // at the end of the section
  u64 offset = 0;          // otherwise, from its start
};

// The words of one section that the dynamic loader adds the load base to.
struct RelativeWords {
  const Sec *sec; // may be .got
  Vec<u64> relr;  // offsets in the section, for .relr.dyn
  Vec<u32> rela;  // indices of relocations or GOT entries, for .rela.dyn
  u32 firstRela;  // index in .rela.dyn
};
// Those of one output section, as consecutive elements of Ctx::relativeWords.
struct RelativePart {
  int cls, out;
  u32 first, last;
  u64 addr;
};
struct FdeEntry {
  i32 pc, fde;
};

// Positional options that apply to an input file.
struct InputState {
  bool asNeeded = false, wholeArchive = false, isStatic = false, isBinary = false;
};
struct Arg;
struct LinkerScript;

enum class SortBy : u8 { Default, None, Alignment, Name, Priority, Reverse }; // of SECTIONS, --sort-section
enum class Unresolved : u8 { Error, Warn, Ignore };
// Matches the names of symbols, in a version script or a dynamic list.
struct SymbolPattern {
  string_view name;
  bool isCpp, isGlob; // isCpp: matches demangled names
  SymbolPattern(string_view s, bool isCpp, bool mayBeGlob);
};
struct VersionDef {
  string_view name;
  std::vector<SymbolPattern> globals, locals;
};
struct Config {
  string emulation, bfdName; // from -m and OUTPUT_FORMAT
  string output, chroot, interp, rpath, dependencyFile, sysroot, entry, init = "_init", fini = "_fini", soname;
  std::vector<string> searchPaths, undefined, undefinedGlobs, keepUnique, tracedSymbols, wrap, filters, auxiliaries,
      excludeLibs, versionScripts, dynamicLists;
  std::vector<VersionDef> versions = {{"local", {}, {}}, {"global", {}, {}}}; // by version index
  std::vector<SymbolPattern> dynamicList;
  InputState lastState; // at the end of the command line, for dependent libraries
  bool lastInLib = false, dependentLibraries = true;
  string errorHandlingScript;
  bool pie = false, shared = false, pic = false /* either */, exportDynamic = false, warnMissingEntry = true,
       undefinedVersion = false, newDtags = true, gnuUnique = true, applyDynamicRelocs = false, zNow = false,
       relax = true, zText = true, zCombreloc = true, zCopyreloc = true;
  // The definitions of a shared library that its own references bind to.
  enum : u8 { None, NonWeakFunctions, Functions, NonWeak, All } symbolic = None;
  bool nostdlib = false;     // SEARCH_DIR has no effect
  bool symbolicList = false; // --dynamic-list: as All for symbols that are not in the list
  // The layout
  std::vector<std::pair<string, u64>> sectionStarts; // --section-start
  SortBy sortSection = SortBy::Default;
  enum : u8 { PlaceOrphans, WarnOrphans, RejectOrphans } orphanHandling = PlaceOrphans;
  std::optional<string> imageBase; // null: the default of the target, also of the page sizes
  std::optional<u64> maxPageSize, commonPageSize;
  u64 stackSize = 0;
  u8 startStopVisibility = STV_PROTECTED;
  bool nmagic = false, omagic = false, roSegment = true, checkSections = true, zRelro = true, zLrodataAfterBss = true,
       zStartStopGC = true, zKeepTextPrefix = false, zKeepDataPrefix = false;
  enum : u8 { NoSeparate, SeparateCode, SeparateLoadable } separate = NoSeparate;
  enum : u8 { NoExecStack, ExecStack, NoGnuStack } gnuStack = NoExecStack;
  enum : u8 { DiscardDefault, DiscardNone, DiscardLocals, DiscardAll } discard = DiscardDefault;
  enum : u8 { NoHash, XXH3, BLAKE3 } buildIdHash = NoHash;
  Compression debugCompression{};
  std::vector<std::pair<GlobPattern, Compression>> compressSections;
  string mapFile;
  bool cref = false;
  std::vector<std::pair<GlobPattern, u64>> deadRelocValues; // -z dead-reloc-in-nonalloc
  string packageMetadata;
  std::optional<string> buildId; // to be overwritten if there is a hash
  bool stripDebug = false, stripAll = false /* implies stripDebug */, sectionHeader = true;
  int zDynamicUndefined = -1; // -1: for dynamic linking only
  u32 dtFlags = 0, dtFlags1 = 0;
  int optimize = 1; // -O
  enum Report { NoReport, Warning, Error } zCetReport = NoReport;
  // Whether a PLT entry or a copy may stand in for a protected function or variable of a shared library.
  bool ignoreFunctionAddress = false, ignoreDataAddress = false;
  enum { NoFolding, FoldSafe, FoldAll } icf = NoFolding;
  bool printIcfSections = false;
  enum { NoCallGraphSort, Hfsort, Cdsort } callGraphSort = Cdsort;
  string callGraphFile, symbolOrderingFile, symbolOrderOutput;
  std::vector<std::pair<GlobPattern, u32>> shuffleSections; // with the seeds
  bool warnSymbolOrdering = true;
  bool bigEndian = false, littleEndian = false; // which of three names in OUTPUT_FORMAT to use
  bool zRodynamic = false, zForceIbt = false, zShstk = false, zRetpolineplt = false;
  bool branchToBranch = false;
  bool gdbIndex = false, debugNames = false;
  bool relocatable = false, copyRelocs = false; // -r; either -r or --emit-relocs
  bool resolveGroups = true;                    // section groups are not in the output
  bool gnuHash = true, sysvHash = true, ehFrameHdr = false, gcSections = false, trace = false, relrPack = false,
       relrGlibc = false, tagAll = false, time = false, demangle = true, allowMultipleDefinition = false,
       warnCommon = false, warnBackrefs = false;
  std::vector<GlobPattern> warnBackrefsExclude;
  bool printMemoryUsage = false, unique = false;
  string printArchiveStats, printGcSections, whyExtract;
  u32 numGroups = 0; // --start-group and GROUP
  Unresolved unresolved, unresolvedInShlib;
  int threads = 0;
};

struct StringTable {
  string data = string(1, '\0');
  std::unordered_map<string, u32> offsets;
  u32 add(string_view s) {
    auto [it, inserted] = offsets.try_emplace(string(s), data.size());
    if (inserted)
      data.append(s) += '\0';
    return it->second;
  }
};

// The inputs in lld's order. Members of an archive that is listed twice appear twice, but are digested once.
struct InputItem {
  enum { Obj, Lazy, Dso } kind;
  u32 id;
};

// An object whose references are being resolved, or a lazy one whose names are being inserted.
struct ResolveFrame {
  ObjFile *file;
  u32 next; // global symbol
  bool isLazy;
  // An object is extracted for the symbol `cause`, or 0, that is undefined in the file `from` (see SymDef::file).
  u32 cause;
  u32 from;
};

// For --why-extract
struct Extraction {
  string from;
  u32 file;
  u32 id;
};

// For --warn-backrefs: the file with an undefined symbol, and an earlier one that is extracted for it
struct Backref {
  u32 from;
  u32 file;
  u32 index; // in the order of the extractions
};

// The calls from one section to another one, from a call graph profile.
struct Call {
  const Sec *from, *to;
  u64 count;
};

// Everything that belongs to a link. Phases fill it in order.
struct Ctx {
  ErrorHandler e;
  ThreadPool pool;
  Config arg;
  const Arch *arch = nullptr; // from -m or the first file
  LinkerScript *script;
  double lastPhase = 0;

  std::unordered_map<const ObjFile *, dwarf::DWARFCache *> dwarfCaches; // for messages; guarded by e.mutex

  // Input files
  std::vector<InputItem> items;
  std::vector<ObjFile *> objs{nullptr};
  std::vector<DsoFile *> dsos;
  std::unordered_map<string, std::vector<u32>> archives; // lazy members by path
  std::vector<std::pair<string, u32>> archiveUses;       // path and number of members
  std::vector<Extraction> extractions;
  std::unordered_set<string> openedReports;
  std::unordered_map<u32, Backref> backrefs; // by symbol id
  u32 nextBackref = 0;
  std::vector<Arg> dependentLibraries; // of extracted files, not in items yet
  std::vector<string> dependencies;
  FILE *dependencyFile = nullptr;
  std::unordered_set<string> seenDependencies;
  u64 inputBytes = 0;
  u32 lastOrder = 0, lastGroup = 0; // of the files so far
  u8 osabi = ELFOSABI_NONE;

  // Written by several threads
  alignas(64) atomic<u32> nextDigest{0};
  atomic<u32> nextSymId{1};
  Mutex classMutex;
  std::vector<string_view> classNames;
  std::unordered_map<string_view, u32> classOf;
  PerThread<std::unordered_map<string_view, u32>> classCache; // of classOf
  struct IdRange {
    u32 next, end;
  };
  PerThread<IdRange> freeSymIds;

  // Symbols: the hash table of names, and arrays by id. One cache line that no thread writes after readFiles().
  alignas(64) atomic<u32> *symBuckets = nullptr;
  u32 symBucketMask = 0, symBound = 0;
  SymKey *symKeys = nullptr;
  u32 *symState = nullptr;
  SymDef *symDef = nullptr;
  atomic<u16> *symFlags = nullptr;
  Sec **symSec = nullptr;
  u64 *symVA = nullptr;

  u16 *symVersion = nullptr; // index into Config::versions with the hidden bit, 0 for VER_NDX_GLOBAL
  std::unordered_map<u32, string_view> versionedNames; // in objects, by symbol id. foo@@v has the key foo

  // Resolution, on the main thread while others digest files
  alignas(64) Vec<ResolveFrame> resolveStack;
  Vec<u32> symVector;
  Vec<ObjFile *> liveObjs; // in the order of extraction, between those of the linker
  Vec<DsoFile *> liveDsos;
  std::unordered_map<string_view, DsoFile *> sonames;
  bool hasBinary = false;                  // some ObjFile::isBinary
  std::unordered_map<u32, Common> commons; // by symbol id
  Vec<u32> commonSyms;                     // with a section in the first of liveObjs, in this order
  struct Wrapped {
    u32 sym, real, wrap;
  };
  Vec<Wrapped> wrapped;                    // --wrap
  std::unordered_map<u32, u32> redirected; // by symbol id, for --wrap. findSymbol() follows it

  // Scan
  std::unordered_map<u32, Vec<Sec *>> startStop; // the sections that a reference to an undefined symbol keeps
  PerThread<Vec<Sec *>> tagged;                  // left to the exact scan
  PerThread<Vec<Sec *>> relative;                // gathered in relativeSections
  Vec<Sec *> relativeSections;                   // sections with relocations that become relative, unordered
  Vec<DynReloc> dynRelocs;                       // unordered
  std::vector<LocalNeed> localNeeds;             // by symbol
  atomic<bool> needsTlsLd{false}, definesShared{false}, needsGotBase{false};
  atomic<bool> gotRelaxed{false};                        // some CGotRelaxed relocation does not use its GOT slot
  atomic<bool> hasStartStop{false}, hasLinkOrder{false}; // some file has ObjFile::startStop, dependents
  atomic<bool> rescan{false};                            // sections or symbols have changed since the scan
  bool hasDynsym = false;
  bool dynamicUndefined = false; // lld: zDynamicUndefined, undefined symbols are preemptible

  // Layout
  struct FoldedSec {
    Sec *sec, *kept;
  };
  std::vector<string_view> symbolOrder;    // --symbol-ordering-file
  struct GdbIndex *gdbIndex = nullptr;     // --gdb-index
  struct DebugNames *debugNames = nullptr; // --debug-names
  std::vector<Call> calls;                 // the call graph profile
  Vec<FoldedSec> folded;                   // --icf, by the position of kept in the input
  std::vector<OutSec> outs;
  std::vector<OutPhdr> phdrs;
  // By class, in address order. Has one section per entry if that is not the order of the input.
  std::vector<Vec<RunRef>> classRuns;
  std::vector<int> outOfClass;   // class -> index into outs
  std::vector<u32> shndxOfClass; // class -> section index of symbols
  ObjFile *commonFile = nullptr; // of the sections of commonSyms
  ObjFile *synFile = nullptr;    // has the synthetic sections
  ObjFile *copyFile = nullptr;   // has the sections for copy relocations
  SynPlace syn[numSynthetics];
  std::unordered_map<const Sec *, u64> largeSizes; // of sections with the size UINT32_MAX
  Vec<Merged *> mergedSecs;
  std::vector<LinkerSym> linkerSyms;
  u64 tlsBase = 0, threadPointer = 0, headerSize = 0, shdrOff = 0, fileSize = 0, imageBase = 0, entryVA = 0;
  u64 maxPageSize = 0, commonPageSize = 0;

  // Contents of synthetic sections
  u32 *slotsOfSym = nullptr; // by symbol id: index into slots
  Vec<Slots> slots;          // the first element is for symbols that have none
  Vec<GotEntry> gotEntries;
  Vec<CopiedSym> copiedSyms;
  Vec<u32> pltSyms;
  Vec<Ifunc> ifuncs;
  u32 numResolvers = 0, firstResolver = 0, resolverNames = 0; // .symtab: of canonical ifuncs; offset in .strtab
  u32 numGotPlt = 0; // entries of .got.plt for the dynamic linker: the header and pltSyms
  Vec<DynSym> dynSyms;
  StringTable dynstr, shstrtab;
  Vec<std::pair<i64, u64>> dynamicEntries;
  Vec<u8> verdef, verneed;
  Vec<u32> gnuHash, sysvHash;
  u32 numVerneed = 0, features = 0;
  // .relr.dyn, and R_*_RELATIVE relocations in .rela.dyn
  std::unordered_map<const Sec *, std::vector<Redirect>> redirects; // sorted
  Vec<RelativeWords> relativeWords;                                 // by class and start
  std::vector<RelativePart> relativeParts;
  atomic<bool> hasRelr{false};
  atomic<u32> numRelative{0}; // in .rela.dyn
  Vec<u64> relr;
  // .eh_frame
  u32 numFdes = 0;
  Vec<u32> firstFde; // by position in liveObjs
  FdeEntry *fdeEntries = nullptr;
  std::unordered_map<u32, u8> fdeEncodings; // DW_EH_PE_* by the output offset of the CIE
  // .symtab
  Vec<SymChunk> symChunks;
  std::vector<u32> sectionSyms; // with copyRelocs: the classes of the output sections that have a symbol
  std::vector<u32> localOrder;  // the final indices of the local symbols, if they differ
  u32 *symIndex = nullptr;      // with copyRelocs, by symbol id: index, or 0
  u32 numLocalSyms = 0, numSymtab = 0;
  u64 strtabSize = 0;
  bool hasFileSym = false;

  OutputFile out;
};

inline bool mayHaveDynRel(Ctx &ctx, const Sec &s) { return s.flags & SWrite || !(ctx.arg.zText || s.flags & SEh); }
// Whether .relr.dyn, instead of .rela.dyn, has the relative relocation at the offset in a section.
inline bool usesRelr(Ctx &ctx, const Sec &s, u64 off) { return ctx.arg.relrPack && s.p2align && !(off & 1); }

// Without the version
inline string_view symName(Ctx &ctx, u32 id) {
  string_view s{(const char *)(ctx.symKeys[id].name << 16 >> 16), ctx.symKeys[id].len};
  return unlikely(ctx.symState[id] & Versioned) ? s.substr(0, s.find('@')) : s;
}
string_view fullName(Ctx &ctx, u32 id); // with the version
string demangleId(Ctx &ctx, u32 id);    // of a symbol, with the version
inline Kind kindOf(Ctx &ctx, u32 id) { return Kind(ctx.symState[id] & KindMask); }
inline u32 visOf(Ctx &ctx, u32 id) { return (ctx.symState[id] & VisMask) >> VisShift; }
// lld: computeBinding() == STB_LOCAL
inline bool isLocalized(u32 st) {
  return st & VersionLocal || (st & VisMask) == STV_HIDDEN << VisShift || (st & VisMask) == STV_INTERNAL << VisShift;
}
inline u32 mergeVisibility(u32 st, u32 vis) {
  u32 old = (st & VisMask) >> VisShift;
  return vis && (!old || vis < old) ? (st & ~VisMask) | vis << VisShift : st;
}

template <class F> void parallelRun(Ctx &ctx, F &&f) {
  ctx.pool.run([](void *a) { (*(std::remove_reference_t<F> *)a)(); }, &f);
}
template <class F> void parallelFor(Ctx &ctx, size_t n, F &&f, size_t grain = 1) {
  if (ctx.pool.numThreads == 1 || n <= grain) {
    for (size_t i = 0; i < n; ++i)
      f(i);
    return;
  }
  atomic<size_t> next{0};
  parallelRun(ctx, [&] {
    for (size_t i; (i = next.fetch_add(grain, relaxed)) < n;)
      for (size_t e = i + grain < n ? i + grain : n; i < e; ++i)
        f(i);
  });
}
constexpr u32 symChunkSize = 4096;
template <class F> void parallelForSymbols(Ctx &ctx, F &&f) {
  parallelFor(ctx, ctx.symVector.n, [&](size_t i) { f(ctx.symVector[i]); }, symChunkSize);
}
// problem: starts with ":(" if it names a section
template <class T> [[noreturn]] void failFile(Ctx &ctx, const T &f, const char *problem) {
  fatal(ctx, f.name() + (problem[0] == ':' ? "" : ": ") + problem);
}
string fileName(Ctx &ctx, u32 file); // of SymDef
inline u32 orderOf(Ctx &ctx, u32 file) {
  return !file ? 0 : file & dsoBit ? ctx.dsos[file & ~dsoBit]->order : ctx.objs[file]->order;
}
string fileOf(Ctx &ctx, u32 id); // that defines the symbol, or the first one that refers to it
void errorWithScript(Ctx &ctx, const string &msg, const char *tag, const string &name); // for --error-handling-script
string demangle(string_view name);
string demangle(Ctx &ctx, string_view name); // as it is with --no-demangle

// For --trace-symbol. st: the state of the symbol; file: as in SymDef.
[[gnu::cold]] void printTraced(Ctx &ctx, u32 id, u32 file, const char *what);
inline void traceSymbol(Ctx &ctx, u32 id, u32 st, u32 file, const char *what) {
  if (unlikely(st & Traced))
    printTraced(ctx, id, file, what);
}

// The symbol is KShared or, if the output has a copy or a canonical PLT entry of it, KDefined.
inline bool isOfDso(Ctx &ctx, u32 id) { return kindOf(ctx, id) >= KShared && ctx.symDef[id].file & dsoBit; }
inline DsoFile &dsoOf(Ctx &ctx, u32 id) { return *ctx.dsos[ctx.symDef[id].file & ~dsoBit]; }

// The file, symbol table entry and type of a symbol that an object or a shared library defines or references.
const ElfSym &elfSym(Ctx &ctx, u32 id);
inline u32 withType(u32 st, u32 type) { return (st & ~TypeMask) | type << TypeShift; }
inline u32 typeOf(Ctx &ctx, u32 id) {
  return ctx.symDef[id].file ? elfSym(ctx, id).type() : (ctx.symState[id] & TypeMask) >> TypeShift;
}

// Threads take this many symbol ids at a time.
constexpr u32 symIdBatch = 256;

void addKnownClasses(Ctx &ctx);
u32 numClasses(Ctx &ctx);
string_view className(Ctx &ctx, u32 c);
u32 internClass(Ctx &ctx, string_view name);
u32 newClass(Ctx &ctx, string_view name); // another one of the name
u64 outFlags(Ctx &ctx, const ObjFile &f, const Sec &s);
inline u64 mergeKey(const Sec &s) {
  return u64(s.osec) << 48 | u64(s.entsize) << 32 |
         (s.flags & (SAlloc | SWrite | SExec | STls | SStrings | SRetain)) << 8 | (s.flags & SStrings ? s.p2align : 0);
}
inline u64 outFlags(u16 flags) { // SHF_*
  return (flags & SAlloc ? SHF_ALLOC : 0) | (flags & SWrite ? SHF_WRITE : 0) | (flags & SExec ? SHF_EXECINSTR : 0) |
         (flags & STls ? SHF_TLS : 0) | (flags & SMerge ? SHF_MERGE : 0) | (flags & SStrings ? SHF_STRINGS : 0) |
         (flags & SRetain ? SHF_GNU_RETAIN : 0) | (flags & SLarge ? shfLarge : 0) |
         (flags & SLinkOrder ? SHF_LINK_ORDER : 0);
}
inline void setSize(Ctx &ctx, Sec &s, u64 size) { // of a section in a file of the linker
  s.size = std::min<u64>(size, UINT32_MAX);
  if (unlikely(s.size == UINT32_MAX))
    ctx.largeSizes[&s] = size;
}
// Adds a reference, as from -u, and extracts what defines the symbol.
u32 addUndefined(Ctx &ctx, string_view name, u8 info = 0);
// Adds a file of the linker.
ObjFile *addInternalObj(Ctx &ctx, u32 numSections);

// Phases
u32 intern(Ctx &ctx, string_view name);
u32 insertSymbol(Ctx &ctx, string_view name); // interns and appends to symVector
u32 findSymbol(Ctx &ctx, string_view name);   // 0 if there is none
void resolveSymbols(Ctx &ctx);
void addSymbolsOfLinker(Ctx &ctx);
void redirectSymbols(Ctx &ctx);
// lld: replaceCommonSymbols. Gives the common symbols sections of a file that precedes all others.
void addCommonSections(Ctx &ctx);
void assignVersions(Ctx &ctx);
void writeDependencyFile(Ctx &ctx); // on any thread
void bindSymbols(Ctx &ctx);
void markLive(Ctx &ctx);
void printGcSections(Ctx &ctx);
void foldSections(Ctx &ctx);    // --icf
void readSymbolOrder(Ctx &ctx); // --symbol-ordering-file
void readCallGraph(Ctx &ctx);   // for --call-graph-profile-sort
void sortSections(Ctx &ctx);    // within each input section description

// --gdb-index. A size of 0 means that there is no such section in the output. Tasks write it in parallel.
void createGdbIndex(Ctx &ctx);
u64 sizeOfGdbIndex(Ctx &ctx);
u32 numGdbIndexTasks(Ctx &ctx);
void writeGdbIndex(Ctx &ctx, u8 *buf, u32 task);

// --debug-names
void mergeDebugNames(Ctx &ctx);
u64 sizeOfDebugNames(Ctx &ctx);
void relocateDebugNames(Ctx &ctx); // needs the addresses
u32 numDebugNamesTasks();
void writeDebugNames(Ctx &ctx, u8 *buf, u32 task);

void checkSharedReferences(Ctx &ctx);
void layoutOutput(Ctx &ctx);
void writeOutput(Ctx &ctx);

void combineFeatures(Ctx &ctx);
void redirectBranches(Ctx &ctx);
void relocateRedirected(Ctx &ctx, const ObjFile &f, const Sec &s, u8 *at, u64 va);
void writeBuildId(Ctx &ctx);
void writeMapAndCref(Ctx &ctx);
// Reports go to standard output if the path is "-". One with the path of another is appended to it. openReport()
// returns null after an error.
FILE *openReport(Ctx &ctx, const string &path, const char *cannotOpen = "cannot open ");
void closeReport(Ctx &ctx, FILE *f, const string &path);
bool isWritten(FILE *f);          // closes it
void reportExtractions(Ctx &ctx); // for --warn-backrefs, --print-archive-stats and --why-extract

void phase(Ctx &ctx, const char *name); // with YAULD_TIME: reports the time since the last call
} // namespace yauld
