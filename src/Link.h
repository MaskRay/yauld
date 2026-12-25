//===- Link.h - The data model shared by all phases -------------*- C++ -*-===//

#pragma once
#include "Base.h"
#include "Config.h"
#include "OutputFile.h"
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
  SMerge = 1 << 5,    // SHF_MERGE
  SStrings = 1 << 6,  // SHF_STRINGS
  SPieces = 1 << 7,   // merged piece by piece
  SEh = 1 << 8,       // .eh_frame
  SRoot = 1 << 9,     // kept by --gc-sections
  SRetain = 1 << 10,  // SHF_GNU_RETAIN
  SMachine = 1 << 11, // see Arch::machineFlag
  SLinkOrder = 1 << 12,
  SHasDependents = 1 << 13, // see Dependent
  SRedirected = 1 << 15,    // has relocations in ObjFile::redirects
  SCompressed = 1 << 14,    // size and p2align are those without compression
};

// Values of Sec::type, see secTypeOfCode()
constexpr u8 androidRelCode = 0xdc;
constexpr u8 androidRelaCode = 0xdd;
constexpr u8 androidRelrCode = 0xde;
constexpr u8 crelCode = 0xdf;

// An input section, or one of the linker
struct Sec {
  // Contents in the file
  u32 off;
  u32 size; // UINT32_MAX: see Ctx::largeSizes
  // Relocations. For SPieces relOff is the index in ObjFile::merges, for SHT_RELA the one in ObjFile::secs that they
  // apply to, and for Folded the one in Ctx::folded.
  u32 relOff;
  u32 numRel;
  u32 file;            // index in Ctx::objs
  u32 group;           // next section of the section group, a cycle; 0: none
  u32 osec : 24;       // OutClass, or another class
  u32 entsizeCode : 8; // see entsizeOf()
  u16 flags;
  u8 p2align;
  u8 type; // SHT_*, see secType()

  bool isRelocs() const { return type == SHT_RELA || type == crelCode; }
};
static_assert(sizeof(Sec) == 32);

// Sec::entsizeCode is sh_entsize or, from here on, the index in Ctx::largeEntsizes plus this.
constexpr u32 firstLargeEntsize = 240;
constexpr u32 maxLargeEntsizes = 256 - firstLargeEntsize;

// The usual sh_flags. SectionDigester::addUnusualFlags() is for the others.
constexpr u64 usualFlags =
    SHF_WRITE | SHF_ALLOC | SHF_EXECINSTR | SHF_MERGE | SHF_STRINGS | SHF_INFO_LINK | SHF_GROUP | SHF_TLS;

// Sec::type is the type, or one of the constants above, 0xc0 | n for SHT_LLVM_*, 0xe0 | n for processor-specific types
// and 0xf0 | n for SHT_GNU_*. From firstOtherType on, it is the index in Ctx::otherTypes plus that.
constexpr u8 firstOtherType = 0x80;
constexpr u32 maxOtherTypes = 32;
inline u32 secTypeOfCode(u8 code) {
  if (code == crelCode)
    return SHT_CREL;
  if (code == androidRelCode)
    return SHT_ANDROID_REL;
  if (code == androidRelaCode)
    return SHT_ANDROID_RELA;
  if (code == androidRelrCode)
    return SHT_ANDROID_RELR;
  if (code >= 0xf0)
    return 0x6fffff00 | code;
  if (code >= 0xe0)
    return SHT_LOPROC | (code & 15);
  return 0x6fff4c00 | (code & 31);
}
// Returns the code of a type that is not in Ctx::otherTypes.
inline u8 secTypeCode(u32 type) {
  if (type == SHT_CREL)
    return crelCode;
  if (type >= SHT_LOPROC)
    return type | 0xe0;
  return type >> 8 == 0x6fff4c ? type | 0xc0 : type;
}
inline bool isRelocType(u32 type) { return type == SHT_RELA || type == SHT_CREL; }

// ObjFile::state bits
enum : u8 {
  Live = 1,
  Discarded = 2,
  Orphan = 4,     // still without an output section, while matchSections() runs
  KeepUnique = 8, // not to be folded
  Folded = 16,    // equal to an earlier section, whose place it has if it is Live
};

// Indices into ObjFile::secs that name no section: symbols in them are absolute or undefined.
constexpr u32 noSec = 0;
constexpr u32 discardedSec = 1;
constexpr u32 firstSec = 2;

// A section group. Its members are section header indices.
struct Group {
  u32 signature; // symbol id; 0 if it is not a COMDAT group
  bool kept;
  u32 off; // of the members in the file
  u32 numMembers;
};

// A section whose contents are merged with others
struct Merge {
  Sec *sec;
  const u8 *data;
  u32 numPieces;
  u32 parent;        // index in Ctx::mergedSecs
  u32 *off;          // input offsets of the pieces
  atomic<u32> *hash; // hash of a piece; the lowest bit tells whether it is live
  u32 *out;          // offsets in the merged section, 0 for dropped pieces
  u64 key;           // sections with equal keys are merged
  u8 p2align;
  u32 entsize;
  u32 *buckets = nullptr; // for debug strings: the piece at each multiple of 1 << bucketShift
  u8 bucketShift = 0;
};

constexpr u32 noRel = ~0u;
constexpr u32 dead = ~0u;

// A CIE or an FDE
struct EhPiece {
  u32 off;
  u32 size;
  u32 rel; // index of the first relocation, or noRel
  u32 cie; // for an FDE the index of its CIE, for a CIE the output offset of the first equal one
  u32 out; // offset in the output section, or dead
};

// An .eh_frame section
struct EhSec {
  Sec *sec;
  Vec<EhPiece> cies;
  Vec<EhPiece> fdes;
  u32 end = 0; // of the pieces; a terminator may follow
};

// ObjFile::symInfo
enum : u8 {
  IVis = 3, // STV_*
  IWeak = 4,
  IUnique = 8,
  IDefined = 16,
  ITls = 32,
  ICommon = 64,
};

namespace dwarf {
class DWARFCache;
}

// A relocation that replaces one of the input: for --branch-to-branch, or because the branch goes to a thunk
struct Redirect {
  u32 sec;   // index in ObjFile::secs
  u32 index; // of the relocation in the section
  u32 file;  // the object whose symbols rela refers to
  Rela rela;
};

// A SHF_LINK_ORDER section and the section its sh_link refers to, or a section with relocations for the output and
// the section that they apply to. Indices in ObjFile::secs
struct Dependent {
  u32 on;
  u32 sec;
};

enum DigestState : u8 { DigestNone, DigestClaimed, DigestDone, DigestIncompatible /* with the target */ };

struct RelaxedSection;
// A relocatable object file, or a file of the linker
struct ObjFile {
  const u8 *data;
  const u8 *relBase; // what Sec::relOff is relative to: data, or the array of decodeCrels()
  u64 size;
  string_view path;
  string_view member; // name in the archive `path`, or empty
  u32 id;             // index in Ctx::objs
  u32 order;          // files in one group have the same number
  bool extracted;
  bool justSymbols;  // from --just-symbols: no sections, so all symbols are absolute
  bool isBinary;     // made of a file for --format=binary
  bool thin;         // a member of a thin archive, which mapThin() maps
  bool isOther;      // an archive member that is no object file
  bool checkGlobals; // bindFile() checks the type and binding of each global symbol
  bool definesTls;   // a global STT_TLS symbol
  bool hasBadHeader; // a section type or alignment that lld rejects
  bool definesIfunc; // a global STT_GNU_IFUNC symbol
  atomic<u8> digestState;
  const char *problem; // what makes the file unsupported
  u32 features;        // Arch::featureAnd
  u32 pos;             // index in Ctx::liveObjs
  // Section header indices of .llvm_addrsig and .llvm.call-graph-profile, or 0
  u32 addrsig;
  u32 callGraph;

  // Sections
  const Shdr *shdrs;  // null for the files of the linker, which have
  string_view *names; // the names of secs instead
  const char *shstrtab;
  u32 numShdrs;
  u32 numSecs;           // including those before firstSec
  const u32 *shndxTable; // of the SHT_SYMTAB_SHNDX section: section header indices of the symbols with SHN_XINDEX
  u32 *headers;          // with copyRelocs, by index in secs: that of the section header
  u32 *secIdx;           // section header index -> index in secs
  Sec *secs;             // in section header order, from firstSec on
  atomic<u8> *state;     // by index in secs
  u64 *secOff;           // by index in secs: offset in the output section
  RelaxedSection **relaxedSecs; // by index in secs, or null

  // Symbols. "Per global" means by index in syms minus firstGlobal.
  const ElfSym *syms;
  const char *strtab;
  u64 strtabSize;
  u32 numSyms;
  u32 firstGlobal;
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
  Vec<Redirect> redirects;   // sorted
  Vec<u32> startStop;        // sections that __start_ and __stop_ symbols keep
  // Of the live FDEs
  u32 ehSize;
  u32 numFdes;
  bool hasFile; // has an STT_FILE symbol
  bool hasDependentLibraries;
  bool needsExecStack;
  bool hasCrel; // has relocations in SHT_CREL sections

  // The local symbols in the output .symtab: their number, the index of the first one, and the offset and size of
  // their names in .strtab
  u32 numLocals;
  u32 localStart;
  u32 localName;
  u64 localNameSize;

  string name() const {
    if (member.empty())
      return str(path);
    return str(path) + "(" + str(thin ? member : member.substr(member.rfind('/') + 1)) + ")";
  }
  const Rela *rels(const Sec *sec) const { return (const Rela *)(relBase + sec->relOff); }
  u32 indexOf(const Sec *sec) const { return u32(sec - secs); }
  u8 stateOf(const Sec *sec) const { return state[indexOf(sec)].load(relaxed); }
  // Returns the section header index of an element of syms, or 0.
  u32 headerOf(const ElfSym &sym) const {
    if (likely(sym.shndx < SHN_LORESERVE))
      return sym.shndx;
    return sym.shndx == SHN_XINDEX ? read<u32>(shndxTable + (&sym - syms)) : 0;
  }
  u32 secOf(const ElfSym &sym) const { return secIdx[headerOf(sym)]; }
  // Returns the section header index of a section.
  u32 headerOf(const Sec *sec) const;
  string secName(const Sec *sec) const;
  string place(const Sec *sec) const { return name() + ":(" + secName(sec) + ")"; }
  // Whether it is in lld's objectFiles
  bool isObject() const { return shdrs && !isBinary; }
};
constexpr u16 noName = 0xffff;
// Of an element of .gnu.version. The other bit means that the version is hidden.
constexpr u16 versionMask = 0x7fff;

// A shared library
struct DsoFile {
  const u8 *data;
  u64 size;
  string_view path;
  string_view soname;
  atomic<u8> digestState;
  atomic<bool> needed;
  bool asNeeded;
  u32 id;    // index in Ctx::dsos
  u32 order; // as in ObjFile
  const ElfSym *syms;
  const char *strtab;
  u32 numSyms;
  u32 firstGlobal;
  u32 *symId;       // per global; 0 if only versioned references can see it
  u32 *versionedId; // per global: the id of name@version, or 0
  const u16 *versym;
  // Version names by index
  Vec<const char *> verdefs;
  Vec<const char *> verneeds;
  Vec<const char *> dtNeeded; // sonames
  // Version index -> identifier in the output, 0 if not used
  u32 *vernaux;
  u32 features; // as in ObjFile

  string name() const { return str(path); }
  // Returns the element of .gnu.version, which may be unaligned.
  u16 versionOf(u32 symIndex) const {
    return versym ? read<u16>((const u8 *)versym + sizeof(u16) * symIndex) : VER_NDX_GLOBAL;
  }
};

// Symbols are ids into parallel arrays. Id 0 means none.
enum Kind : u32 { KNone, KLazy, KUndef, KShared, KDefined };

// Ctx::symState. The lowest bits are the Kind.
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

// The largest of the common symbols of one name
struct Common {
  u64 align;
  u64 size;
  u32 type; // STT_*
};

// An element of the hash table of names
struct SymKey {
  u64 name; // pointer; hash bits 48-63 on top
  u32 len;
  atomic<u32> next;
};

// Where a symbol is defined or, if it is not, referred to
struct SymDef {
  u32 file; // index in Ctx::objs, or dsoBit | index in Ctx::dsos; 0: of the linker
  u32 sym;  // of the file; an index in Ctx::linkerSyms if the linker defines the symbol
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
  NeedLanding = NeedAddress << 1, // an indirect branch may go to the PLT entry
  NeedMask = NeedPlt | (NeedCopy - NeedGot) | NeedCopy | NeedAddress | NeedLanding,
};

// Flag bits of symVA and localVA.
// Section symbol of a merge section: the addend selects the piece. Undefined or preemptible symbol: calls use its PLT
// entry, if it has one.
constexpr u64 slowVA = 1ull << 63;
constexpr u64 pcOnlyVA = 1ull << 62; // good for PC-relative use only
constexpr u64 vaMask = pcOnlyVA - 1;
// The other bits are sign-extended: a value is less than 2^61, or from 2^64 - 2^61 on, as in a kernel.
inline u64 addressOf(u64 symVA) { return i64(symVA << 2) >> 2; }
// Returns the symVA of an address. A high one gets pcOnlyVA, as an instruction of all others can store symVA itself.
inline u64 symVAOf(u64 address) { return address & ~slowVA; }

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

// A dynamic relocation against a preemptible symbol
struct DynReloc {
  u32 sym;
  u32 type; // Arch::symbolicRel, or its size
  const Sec *sec;
  u64 off; // in the section
  i64 addend;
};

struct LocalSym {
  u32 file; // index in Ctx::liveObjs
  u32 sym;
  auto operator<=>(const LocalSym &) const = default;
};

// The places of a symbol in sections of the linker, each as index + 1. 0: it has none
struct Slots {
  u32 got[GotTlsLd];
  u32 plt;
  u32 dynsym;
};

// A local symbol that needs GOT entries or, for an ifunc, a PLT entry
struct LocalNeed {
  LocalSym local;
  u16 flags; // Need*
  Slots slots;
};

// The sections of the linker
enum Synthetic {
  SynInterp,
  SynBss, // SynBss and SynBssRelRo tell where copy relocations go, and are never needed
  SynBssRelRo,
  SynBuildId,
  SynMemtagNote,
  SynMemtagGlobals,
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
  SynSymtabShndx,
  SynShstrtab,
  SynStrtab,
  numSynthetics
};

// Where a section of the linker is in the output. Its size is that of synSec().
struct SynPlace {
  int out = -1; // index in Ctx::outs; -1: is not needed
  u64 va = 0;
  u64 off = 0;             // in the file
  u8 *discarded = nullptr; // what to write to if SECTIONS discards it
};

struct OutputDesc;
class ThunkCreator;
class TarWriter;

struct OutSec {
  string_view name;
  int cls = -1; // of its input sections
  u32 type = 0;
  u32 align = 1;
  u32 rank = 0;
  u32 link = 0;
  u32 info = 0;
  u32 shName = 0; // offset in .shstrtab
  u64 flags = 0;
  u64 entsize = 0;
  u64 addr = 0;
  u64 off = 0;
  u64 size = 0;
  int load = -1;        // the index of its PT_LOAD in Ctx::phdrs
  bool relro = false;   // see isRelro()
  bool isMoved = false; // thunks or relaxation change the offsets of the input sections
  // isMoved: the size of all input sections and the address for which it is right, unless a section has changed
  std::optional<u64> placedSize;
  u64 placedAddr = 0;
  OutputDesc *desc = nullptr;       // from orderOutputs() or describeOutputs() on
  const u64 *startVA = nullptr;     // from --section-start
  std::vector<string_view> encoded; // the contents, if it has SHF_COMPRESSED or is an SHT_CREL section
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
  u64 start; // the offset in the output section for which ObjFile::secOff is right
};

// A Run that has its place
struct RunRef {
  ObjFile *file;
  u64 end;
  // Indices of its first and last section in ObjFile::secs
  u32 first;
  u32 last;
  u32 linkedTo = 0;       // of a single section with SHF_LINK_ORDER: index in ObjFile::secs
  Run *summary = nullptr; // null if it is not that of all these sections
};

// The part of a merged section for some hashes
struct Shard {
  struct Piece {
    const u8 *data;
    u32 len;
    u32 off;
  };
  Vec<Piece> pieces;
  u64 off;
  u64 size;
};

// The sections that are merged into one
struct Merged {
  u8 p2align;
  Sec *leader; // the section that has the place of all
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

// A definition whose memory gets a tag
struct TaggedGlobal {
  const u64 *va; // in Ctx::symVA or ObjFile::localVA
  string_view name;
  u64 size;
};

// An ifunc that is not preemptible. It has a PLT entry in .iplt, whose .got.plt entry the resolver fills.
struct Ifunc {
  u32 id;
  LocalSym local;   // if id is 0
  bool isCanonical; // The address of the symbol is the PLT entry. .symtab has another local symbol for the resolver.
  u32 plt;          // slot, after those of pltSyms
  u64 resolver = 0; // address
};

// A symbol of a shared library that the output defines, in .bss or .bss.rel.ro
struct CopiedSym {
  u32 id;
  u32 sec;    // index in Ctx::copyFile
  bool alias; // of the previous one, which has the relocation
};

struct DynSym {
  u32 id;
  u32 name; // offset in .dynstr
};

// The places in .symtab and .strtab of the global symbols in a chunk of symVector
struct SymChunk {
  // The first indices in .symtab
  u32 localized;
  u32 global;
  u64 name; // the first offset in .strtab
};

// What the value of a symbol or an expression is relative to, if it is not a class of output section
enum Base : int {
  absoluteBase = -1,
  betweenSections = -2, // the location counter
  elfHeader = -3,
  programHeaders = -4,
};

// A symbol that the linker defines
struct LinkerSym {
  u32 id;
  enum Kind {
    Header,
    GotBase, // _GLOBAL_OFFSET_TABLE_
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
  int cls;                 // or a Base
  string_view script = {}; // Assigned: where
  bool isAbsolute = false; // Assigned: before there are addresses. This decides about relocations.
  int syn = -1;            // a Synthetic
  bool end = false;        // at the end of the section
  u64 offset = 0;          // otherwise, from its start
  bool isInInput = false;  // Assigned: see ExprValue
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
  int cls;
  int out; // index in Ctx::outs
  u32 first;
  u32 last;
  u64 addr;
};

// An entry of the table in .eh_frame_hdr. Both are relative to the start of the section.
struct FdeEntry {
  i32 pc;
  i32 fde;
};

struct Arg;
struct LinkerScript;

// The contents of a section with strings, each of which it has once
struct StringTable {
  string data = string(1, '\0');
  std::unordered_map<string, u32> offsets;
  // Returns the offset of the string.
  u32 add(string_view s) {
    const auto [it, isNew] = offsets.try_emplace(string(s), data.size());
    if (isNew)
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

// The calls from one section to another one, from a call graph profile
struct Call {
  const Sec *from;
  const Sec *to;
  u64 count;
};

struct Phase {
  const char *name;
  double start;
  double end;
};

// Everything that belongs to a link. Phases fill it in order.
struct Ctx {
  ErrorHandler e;
  ThreadPool pool;
  Config arg;
  const Arch *arch = nullptr; // from -m or the first file
  LinkerScript *script;
  // In milliseconds
  double startTime;
  double lastPhase;
  std::vector<Phase> phases; // for --time-trace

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
  std::optional<std::unordered_set<string_view>> retainedSymbols; // the names in --retain-symbols-file
  FILE *dependencyFile = nullptr;
  TarWriter *tar = nullptr;           // for --reproduce
  std::vector<ObjFile *> thinMembers; // for `tar`, which does not have them yet
  std::unordered_set<string> seenDependencies;
  u64 inputBytes = 0;
  // Of the files so far
  u32 lastOrder = 0;
  u32 lastGroup = 0;
  u8 osabi = ELFOSABI_NONE;

  // Written by several threads
  alignas(64) atomic<u32> nextDigest{0};
  atomic<u32> nextSymId{1};
  Mutex classMutex;
  std::vector<string_view> classNames;
  std::unordered_map<string_view, u32> classOf;
  PerThread<std::unordered_map<string_view, u32>> classCache; // of classOf
  struct IdRange {
    u32 next;
    u32 end;
  };
  PerThread<IdRange> freeSymIds;

  // Symbols: the hash table of names, and arrays by id. One cache line that no thread writes after readFiles().
  alignas(64) atomic<u32> *symBuckets = nullptr;
  u32 symBucketMask = 0;
  u32 symBound = 0; // the size of the arrays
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
    u32 sym;
    u32 real; // __real_sym
    u32 wrap; // __wrap_sym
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
  atomic<bool> needsTlsLd{false};
  atomic<bool> definesShared{false}; // the scan needs a copy relocation or a canonical PLT entry
  atomic<bool> needsGotBase{false};
  bool hasOldValues = false;        // symVA and localVA are from before the last change of addresses.
  atomic<bool> hasFarBranch{false}; // A branch may leave the output sections: it needs thunks at any image size.
  atomic<bool> gotRelaxed{false};   // some CGotRelaxed relocation does not use its GOT slot
  atomic<bool> hasStartStop{false}; // some file has ObjFile::startStop
  atomic<bool> hasLinkOrder{false}; // some section has SHF_LINK_ORDER
  atomic<bool> rescan{false};       // sections or symbols have changed since the scan
  bool hasDynsym = false;
  bool dynamicUndefined = false; // lld: zDynamicUndefined, undefined symbols are preemptible

  // Layout
  struct FoldedSec {
    Sec *sec;
    Sec *kept;
  };
  std::vector<string_view> symbolOrder;    // --symbol-ordering-file
  struct GdbIndex *gdbIndex = nullptr;     // --gdb-index
  struct DebugNames *debugNames = nullptr; // --debug-names
  std::vector<Call> calls;                 // the call graph profile
  Vec<FoldedSec> folded;                   // --icf. With -Map, by the position of kept in the input
  std::vector<OutSec> outs;
  std::vector<OutPhdr> phdrs;
  // By class, in address order. Has one section per entry if that is not the order of the input.
  std::vector<Vec<RunRef>> classRuns;
  std::vector<int> outOfClass;   // class -> index in outs
  std::vector<u32> shndxOfClass; // class -> section index of symbols, or reservedShndx()
  ObjFile *commonFile = nullptr; // of the sections of commonSyms
  ObjFile *synFile = nullptr;    // has the synthetic sections
  ObjFile *copyFile = nullptr;   // has the sections for copy relocations
  ObjFile *thunkFile = nullptr;  // has the range extension thunks
  ThunkCreator *thunks = nullptr;
  SynPlace syn[numSynthetics];
  std::unordered_map<const Sec *, u64> largeSizes; // of sections with the size UINT32_MAX
  atomic<u32> otherTypes[maxOtherTypes]{};         // see Sec::type
  // Set by AlignSynthesizer: how many bytes of nops stand before a section in place of an alignment, and relocations to
  // write instead of those of a section
  std::unordered_map<const Sec *, u32> nopsBefore;
  std::unordered_map<const Sec *, std::vector<Rela>> extendedRels;
  atomic<u32> largeEntsizes[maxLargeEntsizes]{}; // see Sec::entsizeCode
  Vec<Merged *> mergedSecs;
  std::vector<LinkerSym> linkerSyms;
  u64 tlsBase = 0;
  u64 threadPointer = 0;
  bool hasTlsSegment = false; // whether both are set
  u32 elfFlags = 0;           // e_flags
  u64 headerSize = 0;         // of the ELF header and the program headers
  u64 shdrOff = 0;
  u64 fileSize = 0;
  u64 imageBase = 0;
  u64 entryVA = 0;
  u64 maxPageSize = 0;
  u64 commonPageSize = 0;

  // Contents of synthetic sections
  u32 *slotsOfSym = nullptr; // by symbol id: index into slots
  Vec<Slots> slots;          // the first element is for symbols that have none
  Vec<GotEntry> gotEntries;
  std::unordered_set<u64> taggedSyms; // see findTaggedSymbols()
  std::vector<TaggedGlobal> taggedGlobals;
  Sec *attributes = nullptr; // in the place of all .riscv.attributes sections, with these contents
  string attributeContents;
  std::unordered_set<const Rela *> usesGot; // the CGotRelaxed relocations that restoreGotLoads() has found
  Vec<CopiedSym> copiedSyms;
  Vec<u32> pltSyms;
  Vec<Ifunc> ifuncs;
  // The symbols in .symtab for the resolvers of canonical ifuncs, and the offset of their names in .strtab
  u32 numResolvers = 0;
  u32 firstResolver = 0;
  u32 resolverNames = 0;
  u32 numGotPlt = 0; // entries of .got.plt for the dynamic linker: the header and pltSyms
  Vec<DynSym> dynSyms;
  StringTable dynstr;
  StringTable shstrtab;
  Vec<std::pair<i64, u64>> dynamicEntries;
  Vec<u8> verdef;
  Vec<u8> verneed;
  Vec<u32> gnuHash;
  Vec<u32> sysvHash;
  u32 numVerneed = 0;
  u32 features = 0; // for .note.gnu.property
  // .relr.dyn, and R_*_RELATIVE relocations in .rela.dyn
  Vec<RelativeWords> relativeWords; // by class and start
  std::vector<RelativePart> relativeParts;
  atomic<bool> hasRelr{false};
  atomic<u32> numRelative{0}; // in .rela.dyn
  u32 relaCount = 0;          // DT_RELACOUNT. As in lld, it lacks what restoreGotLoads() adds.
  Vec<u64> relr;
  string androidRelocs; // contents of .rela.dyn with --pack-dyn-relocs=android
  // .eh_frame
  u32 ciesSize = 0;
  u32 numFdes = 0;
  Vec<u32> firstFde; // by position in liveObjs
  FdeEntry *fdeEntries = nullptr;
  bool isEhFrameHdrWide = false;            // Its fields have 64 bits.
  std::unordered_map<u32, u8> fdeEncodings; // DW_EH_PE_* by the output offset of the CIE
  // .symtab
  Vec<SymChunk> symChunks;
  std::vector<u32> sectionSyms;     // with copyRelocs: the classes of the output sections that have a symbol
  std::vector<u32> sectionSymFiles; // the ids of the files that they belong to
  std::vector<u32> thunkSymFiles;   // the same for the symbols of thunkFile
  std::vector<u32> symtabShndx;     // contents of .symtab_shndx, if it is needed
  std::vector<u32> localOrder;      // the final indices of the local symbols, if they differ
  u32 *symIndex = nullptr;          // with copyRelocs, by symbol id: index, or 0
  u32 numLocalSyms = 0;
  u32 numSymtab = 0;
  u64 strtabSize = 0;
  bool hasFileSym = false;

  OutputFile out;
};

inline bool mayHaveDynRel(Ctx &ctx, const Sec &sec) {
  return sec.flags & SWrite || !(ctx.arg.zText || sec.flags & SEh);
}
// Whether .relr.dyn, instead of .rela.dyn, has the relative relocation at the offset in a section
inline bool usesRelr(Ctx &ctx, const Sec &sec, u64 off) { return ctx.arg.relrPack && sec.p2align && !(off & 1); }

// Returns the name without the version.
inline string_view symName(Ctx &ctx, u32 id) {
  const SymKey &key = ctx.symKeys[id];
  const string_view name((const char *)(key.name << 16 >> 16), key.len);
  return unlikely(ctx.symState[id] & Versioned) ? name.substr(0, name.find('@')) : name;
}
// These have the version.
string_view fullName(Ctx &ctx, u32 id);
string demangleId(Ctx &ctx, u32 id);

// Parts of an element of symState
inline Kind kindOf(Ctx &ctx, u32 id) { return Kind(ctx.symState[id] & KindMask); }
inline u32 visOf(Ctx &ctx, u32 id) { return (ctx.symState[id] & VisMask) >> VisShift; }
// lld: computeBinding() == STB_LOCAL
inline bool isLocalized(u32 state) {
  const u32 vis = state & VisMask;
  return state & VersionLocal || vis == STV_HIDDEN << VisShift || vis == STV_INTERNAL << VisShift;
}
// Returns the state with the stricter visibility.
inline u32 mergeVisibility(u32 state, u32 vis) {
  if (!vis)
    return state;
  const u32 old = (state & VisMask) >> VisShift;
  return !old || vis < old ? (state & ~VisMask) | vis << VisShift : state;
}

// Runs fn() on all threads.
template <class F> void parallelRun(Ctx &ctx, F &&fn) {
  ctx.pool.run([](void *arg) { (*(std::remove_reference_t<F> *)arg)(); }, &fn);
}
// Calls fn(i) for each i < n. Threads take `grain` of them at a time.
template <class F> void parallelFor(Ctx &ctx, size_t n, F &&fn, size_t grain = 1) {
  if (ctx.pool.numThreads == 1 || n <= grain) {
    for (size_t i = 0; i < n; ++i)
      fn(i);
    return;
  }
  atomic<size_t> next{0};
  parallelRun(ctx, [&] {
    for (size_t i; (i = next.fetch_add(grain, relaxed)) < n;) {
      const size_t end = std::min(i + grain, n);
      for (; i < end; ++i)
        fn(i);
    }
  });
}
// A branch may leave the output sections if its addend, in either direction, or the value of a symbol beyond the end of
// its section is this large.
constexpr u64 farAddend = 1 << 20;
constexpr u32 symChunkSize = 4096;
template <class F> void parallelForSymbols(Ctx &ctx, F &&fn) {
  parallelFor(ctx, ctx.symVector.size, [&](size_t i) { fn(ctx.symVector[i]); }, symChunkSize);
}

// Ends the link because of a file. problem: starts with ":(" if it names a section
template <class T> [[noreturn]] void failFile(Ctx &ctx, const T &file, const char *problem) {
  fatal(ctx, file.name() + (problem[0] == ':' ? "" : ": ") + problem);
}

// Ends the link if the file, which is being digested, is a part of it. what: is not supported yet
void setUnsupported(ObjFile &file, const string &what);

// file: as in SymDef
string fileName(Ctx &ctx, u32 file);
inline u32 orderOf(Ctx &ctx, u32 file) {
  if (!file)
    return 0;
  return file & dsoBit ? ctx.dsos[file & ~dsoBit]->order : ctx.objs[file]->order;
}
// Returns the name of the file that defines the symbol, or of the first one that refers to it.
string fileOf(Ctx &ctx, u32 id);
// Reports an error, and runs --error-handling-script.
void errorWithScript(Ctx &ctx, const string &msg, const char *tag, const string &name);
string demangle(string_view name);
// Returns the name as it is with --no-demangle.
string demangle(Ctx &ctx, string_view name);

// For --trace-symbol. state: that of the symbol; file: as in SymDef
// Returns foo for __real_foo after redirectSymbols() has made the latter a copy, for messages. (lld: SymbolTable::wrap)
u32 wrappedOf(Ctx &ctx, u32 id);
[[gnu::cold]] void printTraced(Ctx &ctx, u32 id, u32 file, const char *what);
inline void traceSymbol(Ctx &ctx, u32 id, u32 state, u32 file, const char *what) {
  if (unlikely(state & Traced))
    printTraced(ctx, id, file, what);
}

// The symbol is KShared or, if the output has a copy or a canonical PLT entry of it, KDefined.
inline bool isOfDso(Ctx &ctx, u32 id) { return kindOf(ctx, id) >= KShared && ctx.symDef[id].file & dsoBit; }
inline DsoFile &dsoOf(Ctx &ctx, u32 id) { return *ctx.dsos[ctx.symDef[id].file & ~dsoBit]; }

// The symbol table entry and type of a symbol that an object or a shared library defines or references
const ElfSym &elfSym(Ctx &ctx, u32 id);
inline u32 withType(u32 state, u32 type) { return (state & ~TypeMask) | type << TypeShift; }
inline u32 typeOf(Ctx &ctx, u32 id) {
  if (ctx.symDef[id].file)
    return elfSym(ctx, id).type();
  return (ctx.symState[id] & TypeMask) >> TypeShift;
}

// Names.cpp

// Threads take this many symbol ids at a time.
constexpr u32 symIdBatch = 256;

void addKnownClasses(Ctx &ctx);
u32 numClasses(Ctx &ctx);
string_view className(Ctx &ctx, u32 cls);
u32 internClass(Ctx &ctx, string_view name);
// Returns another class with the name.
u32 newClass(Ctx &ctx, string_view name);
// Returns the id of a name.
u32 intern(Ctx &ctx, string_view name);
// Returns 0 if there is none.
u32 findSymbol(Ctx &ctx, string_view name);

// Properties of sections

// Sections with equal keys are merged.
inline u64 mergeKey(const Sec &sec) {
  const u64 flags = sec.flags & (SAlloc | SWrite | SExec | STls | SStrings | SRetain);
  const u32 p2align = sec.flags & SStrings ? sec.p2align : 0;
  return u64(sec.osec) << 40 | u64(sec.entsizeCode) << 32 | flags << 8 | p2align;
}
// Returns the SHF_* for flags of a section.
u64 outFlags(Ctx &ctx, u16 flags);
u64 outFlags(Ctx &ctx, const ObjFile &file, const Sec &sec);
// code: Sec::entsizeCode
inline u32 entsizeOf(Ctx &ctx, u32 code) {
  return likely(code < firstLargeEntsize) ? code : ctx.largeEntsizes[code - firstLargeEntsize].load(relaxed);
}
// Returns the SHT_* for Sec::type.
inline u32 secType(Ctx &ctx, u8 code) {
  if (likely(code < firstOtherType))
    return code;
  if (code < firstOtherType + maxOtherTypes)
    return ctx.otherTypes[code - firstOtherType].load(relaxed);
  return secTypeOfCode(code);
}
// Sets the size of a section of the linker.
inline void setSize(Ctx &ctx, Sec &sec, u64 size) {
  sec.size = std::min<u64>(size, UINT32_MAX);
  if (unlikely(sec.size == UINT32_MAX))
    ctx.largeSizes[&sec] = size;
}

// Resolve.cpp

// Interns the name and appends it to symVector.
u32 insertSymbol(Ctx &ctx, string_view name);
void resolveSymbols(Ctx &ctx);
// Applies --wrap and versions in names to the symbols of all files.
void redirectSymbols(Ctx &ctx);
// Adds a reference, as from -u, and extracts what defines the symbol.
u32 addUndefined(Ctx &ctx, string_view name, u8 info = 0);
// Adds a file of the linker.
ObjFile *addInternalObj(Ctx &ctx, u32 numSections);
// lld: replaceCommonSymbols. Gives the common symbols sections of a file that precedes all others.
void addCommonSections(Ctx &ctx);
void checkSharedReferences(Ctx &ctx);

// Other phases

void addSymbolsOfLinker(Ctx &ctx);
void assignVersions(Ctx &ctx);
void bindSymbols(Ctx &ctx);
void markLive(Ctx &ctx);
void printGcSections(Ctx &ctx);
void printWhyLive(Ctx &ctx);
// --icf
void foldSections(Ctx &ctx);
void layoutOutput(Ctx &ctx);
void writeOutput(Ctx &ctx);
void writeBuildId(Ctx &ctx);

// TimeTrace.cpp

void startPhases(Ctx &ctx);
// Tells the end of a phase. If the environment variable YAULD_TIME is set, prints its time.
void phase(Ctx &ctx, const char *name);
void writeTimeTrace(Ctx &ctx);

// SectionOrder.cpp

// --symbol-ordering-file
void readSymbolOrder(Ctx &ctx);
void readRetainedSymbols(Ctx &ctx);
// For --call-graph-profile-sort
void readCallGraph(Ctx &ctx);
// Orders sections within each input section description.
void sortSections(Ctx &ctx);

// --gdb-index. A size of 0 means that there is no such section in the output. Tasks write it in parallel.

void createGdbIndex(Ctx &ctx);
u64 sizeOfGdbIndex(Ctx &ctx);
u32 numGdbIndexTasks(Ctx &ctx);
void writeGdbIndex(Ctx &ctx, u8 *buf, u32 task);

// --debug-names

void mergeDebugNames(Ctx &ctx);
u64 sizeOfDebugNames(Ctx &ctx);
// This needs the addresses.
void relocateDebugNames(Ctx &ctx);
u32 numDebugNamesTasks();
void writeDebugNames(Ctx &ctx, u8 *buf, u32 task);

// Features and --branch-to-branch

void combineFeatures(Ctx &ctx);
void mergeRISCVAttributes(Ctx &ctx);
// Reports what a file lacks.
void reportMissing(Ctx &ctx, Config::Report policy, const string &message);
void redirectBranches(Ctx &ctx);

// Reports

void writeMapAndCref(Ctx &ctx);
// --dependency-file, on any thread
void writeDependencyFile(Ctx &ctx);
// Opens a file, or standard output if the path is "-". A report with the path of another one is appended to it.
// Returns null after an error.
FILE *openReport(Ctx &ctx, const string &path, const char *cannotOpen = "cannot open ");
void closeReport(Ctx &ctx, FILE *file, const string &path);
// Closes the file, and returns whether all writes have succeeded.
bool isWritten(FILE *file);
// For --warn-backrefs, --print-archive-stats and --why-extract
void reportExtractions(Ctx &ctx);
} // namespace yauld
