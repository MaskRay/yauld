//===- Config.h - Options ---------------------------------------*- C++ -*-===//

#pragma once
#include "ELFTypes.h"
#include "Support/DenseMap.h"
#include "Support/Glob.h"
#include <optional>

namespace yauld {
struct Ctx;

// Positional options that apply to an input file
struct InputState {
  bool asNeeded = false;
  bool wholeArchive = false;
  bool isStatic = false; // -Bstatic
  bool isBinary = false; // --format=binary
};

// Of input section descriptions and --sort-section
enum class SortBy : u8 { Default, None, Alignment, Name, Priority, Reverse };

enum class Unresolved : u8 { Error, Warn, Ignore };

struct Compression {
  u32 type;  // ELFCOMPRESS_*, or 0
  u32 level; // 0: the default
};

// Matches the names of symbols, in a version script or a dynamic list.
struct SymbolPattern {
  string_view name;
  bool isCpp; // matches demangled names
  bool isGlob;
  SymbolPattern(string_view name, bool isCpp, bool mayBeGlob);
};

struct VersionDef {
  string_view name;
  std::vector<SymbolPattern> globals;
  std::vector<SymbolPattern> locals;
};

// The options, by their names where possible. parseCommandLine() and linker scripts fill this in.
struct Config {
  // The target
  string emulation; // -m
  string bfdName;   // OUTPUT_FORMAT
  // Which of three names in OUTPUT_FORMAT to use
  bool bigEndian = false;
  bool littleEndian = false;

  // Files
  string output;
  string chroot;
  string sysroot;
  string dependencyFile;
  string retainSymbolsFile;
  DenseMap<string, string> remappedInputs;                   // --remap-inputs
  std::vector<std::pair<GlobPattern, string>> remappedGlobs; // the same for patterns; the first match counts
  std::vector<string> searchPaths;
  bool nostdlib = false; // SEARCH_DIR has no effect
  bool dependentLibraries = true;
  // At the end of the command line, for dependent libraries
  InputState lastState;
  bool lastInLib = false;
  u32 numGroups = 0; // --start-group and GROUP

  // The kind of output
  bool pie = false;
  bool shared = false;
  bool pic = false; // either
  bool relocatable = false;
  bool copyRelocs = false;   // either -r or --emit-relocs
  bool resolveGroups = true; // section groups are not in the output

  // Symbols
  string entry;
  bool warnMissingEntry = true;
  std::vector<string> undefined;
  std::vector<string> undefinedGlobs;
  std::vector<string> tracedSymbols;
  std::vector<string> wrap;
  std::vector<string> excludeLibs;
  std::vector<string> versionScripts;
  std::vector<string> dynamicLists;
  std::vector<VersionDef> versions = {{"local", {}, {}}, {"global", {}, {}}}; // by version index
  std::vector<SymbolPattern> dynamicList;
  bool undefinedVersion = false;
  bool exportDynamic = false;
  // The definitions of a shared library that its own references bind to
  enum : u8 { None, NonWeakFunctions, Functions, NonWeak, All } symbolic = None;
  bool symbolicList = false; // --dynamic-list: as All for symbols that are not in the list
  bool gnuUnique = true;
  bool allowMultipleDefinition = false;
  Unresolved unresolved;
  Unresolved unresolvedInShlib;
  int zDynamicUndefined = -1; // -1: for dynamic linking only
  // Whether a PLT entry or a copy may stand in for a protected function or variable of a shared library
  bool ignoreFunctionAddress = false;
  bool ignoreDataAddress = false;

  // Dynamic linking
  string interp;
  string soname;
  string rpath;
  bool newDtags = true;
  std::vector<string> filters;
  std::vector<string> auxiliaries;
  string init = "_init";
  string fini = "_fini";
  u32 dtFlags = 0;
  u32 dtFlags1 = 0;
  bool gnuHash = true;
  bool sysvHash = true;
  bool zNow = false;
  bool zMarkPlt = false; // The addend of a JUMP_SLOT relocation is the address of the PLT entry.
  bool zText = true;
  bool zIfuncNoplt = false; // The dynamic linker resolves relocations to ifuncs in place.
  bool zCombreloc = true;
  bool zCopyreloc = true;
  bool zRodynamic = false;
  bool zNoBtCfi = false;  // An OpenBSD program violates the checks of branch targets,
  bool zWxneeded = false; // or needs memory that is writable and executable.
  int memtagMode = 0;     // NT_MEMTAG_LEVEL_*
  bool memtagHeap = false;
  bool memtagStack = false;
  bool androidMemtagNote = false;
  bool relrPack = false;
  bool androidPack = false;
  bool androidRelrTags = false;
  bool relrGlibc = false;
  bool applyDynamicRelocs = false;
  bool rejectMismatch = true; // --no-warn-mismatch: unknown section types are no errors.
  std::optional<bool> zRela;
  bool isRela;                // whether dynamic relocations have addends

  // Sections
  bool gcSections = false;
  bool zStartStopGC = true;
  std::vector<string> keepUnique;
  enum { NoFolding, FoldSafe, FoldAll } icf = NoFolding;
  int optimize = 1; // -O
  bool tagAll = false;
  bool unique = false;
  bool zKeepTextPrefix = false;
  bool zKeepDataPrefix = false;
  enum : u8 { PlaceOrphans, WarnOrphans, RejectOrphans } orphanHandling = PlaceOrphans;
  std::vector<std::pair<GlobPattern, u64>> deadRelocValues; // -z dead-reloc-in-nonalloc

  // The order of sections
  SortBy sortSection = SortBy::Default;
  string symbolOrderingFile;
  bool warnSymbolOrdering = true;
  string callGraphFile;
  enum { NoCallGraphSort, Hfsort, Cdsort } callGraphSort = Cdsort;
  string symbolOrderOutput;
  std::vector<std::pair<GlobPattern, u32>> shuffleSections; // with the seeds

  // The layout
  std::vector<std::pair<string, u64>> sectionStarts; // --section-start
  std::optional<string> imageBase;                   // null: the default of the target, also of the page sizes
  std::optional<u64> maxPageSize;
  std::optional<u64> commonPageSize;
  bool nmagic = false;
  bool omagic = false;
  bool roSegment = true;
  bool xoSegment = false; // for code that is not readable
  bool fixCortexA53Errata843419 = false;
  bool picVeneer = false; // position-independent thunks also in an executable
  bool zRelro = true;
  bool zLrodataAfterBss = true;
  enum : u8 { NoSeparate, SeparateCode, SeparateLoadable } separate = NoSeparate;
  enum : u8 { NoExecStack, ExecStack, NoGnuStack } gnuStack = NoExecStack;
  u64 stackSize = 0;
  bool checkSections = true;

  // Code
  bool relax = true;
  bool branchToBranch = false;
  bool executeOnly = false; // Code is not readable.
  bool zForceIbt = false;
  bool zShstk = false;
  bool zForceBti = false;
  bool zPacPlt = false;
  enum : u8 { GcsImplicit, GcsNever, GcsAlways } zGcs = GcsImplicit;
  bool zRetpolineplt = false;
  // What to do about files without a feature
  enum Report { NoReport, Warning, Error };
  Report zCetReport = NoReport;
  // For ARM. The first four are not supported.
  bool cmseImplib = false;
  bool outImplib = false;
  bool fixCortexA8 = false;
  bool be8 = false;
  bool mergeExidx = true;
  // The relocation types that R_ARM_TARGET1 and R_ARM_TARGET2 stand for
  u32 target1 = 0;
  u32 target2 = 0;
  // For machines that are not supported
  bool tocOptimize = false;
  bool pcrelOptimize = false;
  bool relaxGp = false;
  bool hasZicfilp = false;
  bool hasZicfiss = false;
  Report zZicfilpUnlabeledReport = NoReport;
  Report zZicfilpFuncSigReport = NoReport;
  Report zZicfissReport = NoReport;
  Report zBtiReport = NoReport;
  Report zGcsReport = NoReport;
  Report zGcsReportDynamic = NoReport; // for shared libraries
  Report zPauthReport = NoReport;
  Report zExecuteOnlyReport = NoReport;
  // The options that have asked for them
  const char *zBtiReportSource = "";
  const char *zGcsReportSource = "";

  // Sections of the linker
  bool ehFrameHdr = false;
  bool gdbIndex = false;
  bool debugNames = false;
  string packageMetadata;
  std::optional<string> buildId; // to be overwritten if there is a hash
  enum : u8 { NoHash, XXH3, BLAKE3 } buildIdHash = NoHash;

  // .symtab and what else is in the output
  u8 startStopVisibility = STV_PROTECTED;
  enum : u8 { DiscardDefault, DiscardNone, DiscardLocals, DiscardAll } discard = DiscardDefault;
  bool stripDebug = false;
  bool stripAll = false; // implies stripDebug
  bool sectionHeader = true;
  bool oformatBinary = false; // the output is only the contents of the sections with SHF_ALLOC
  Compression debugCompression{};
  std::vector<std::pair<GlobPattern, Compression>> compressSections;

  // Messages and reports
  string errorHandlingScript;
  bool demangle = true;
  bool warnCommon = false;
  bool warnBackrefs = false;
  std::vector<GlobPattern> warnBackrefsExclude;
  std::vector<GlobPattern> whyLive;
  bool trace = false;
  bool cref = false;
  string mapFile;
  string whyExtract;
  string printArchiveStats;
  string printGcSections;
  bool printIcfSections = false;
  bool printMemoryUsage = false;

  int threads = 0;
  bool time = false;               // YAULD_TIME
  bool fork = true;                // a helper process frees the memory after the exit
  std::optional<string> timeTrace; // --time-trace, empty: next to the output
  bool fatLtoObjects = false;      // .llvm.lto matters
  u64 timeTraceGranularity = 500;  // shorter phases are left out
};

// Checks options against each other.
void checkOptions(Ctx &ctx);
void setPageSizes(Ctx &ctx);
// Finds Ctx::features.
void combineFeatures(Ctx &ctx);
// Reports what a file lacks.
void reportMissing(Ctx &ctx, Config::Report policy, const string &message);
} // namespace yauld
