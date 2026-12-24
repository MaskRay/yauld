//===- Thunks.h - Range extension thunks ------------------------*- C++ -*-===//

#pragma once
#include "Layout.h"
#include <memory>
#include <set>
#include <unordered_map>

namespace yauld {
struct InputDesc;
struct ThunkSection;
struct Patch;

// Whether a branch whose relocation has this range reaches the address. (lld: AArch64::inBranchRange)
inline bool isInRange(u64 range, u64 src, u64 dst) { return dst > src ? dst - src <= range - 4 : src - dst <= range; }
// Calls fn with the index of each section of a run.
void forEachSection(Ctx &ctx, const OutSec &out, const RunRef &run, auto fn) {
  for (u32 i = run.first; i <= run.last; ++i)
    if (run.file->secs[i].osec == out.cls && hasPlace(ctx, *run.file, i))
      fn(i);
}

// What a branch goes to: a symbol of a file, plus an addend
struct Destination {
  const ObjFile *file;
  u32 sym;
  i64 addend;
};

// Code that a branch goes to because its destination is out of range
struct Thunk {
  enum Kind : u8 {
    AbsLong,    // loads the address from the thunk
    AbsXOLong,  // the same for code that is not readable
    Adrp,       // position-independent
    LandingPad, // a BTI instruction before the destination, for the indirect branches of the others
    ErratumPatch,
  };
  Kind kind;
  // Whether one instruction may do. Once it does not, the thunk stays long.
  bool mayBeShort = true;
  // Whether the destination does not start with an instruction that an indirect branch may go to
  bool mayNeedLandingPad = false;
  u8 p2align = 2;
  u32 size = 0;
  u32 sym = 0; // its function symbol, an index in Ctx::thunkFile
  Destination destination;
  ThunkSection *section = nullptr;
  u64 offset = 0; // in the section
  const Thunk *landingPad = nullptr;
  const Patch *patch = nullptr; // of ErratumPatch, which has no destination
};

// Has an instruction of an input section, for --fix-cortex-a53-843419
struct Patch {
  Thunk thunk;
  const ObjFile *file;
  u32 sec;
  u32 rel; // that of the instruction, or a number after those of the section
  u64 offset;
  string name;
};

// Consecutive thunks
struct ThunkSection {
  OutSec *out;
  u64 startOffset; // in the output section, until it has an index
  u32 pass;        // that has created it
  u32 index = 0;   // in ObjFile::secs of Ctx::thunkFile
  u8 p2align = 2;
  bool takesPages = false; // so that the page offsets of the code after it do not change
  u64 size = 0;
  std::vector<Thunk *> thunks;
  bool isPatch() const { return thunks[0]->kind == Thunk::ErratumPatch; }
  u64 sizeInOutput() const { return takesPages ? alignTo(size, 4096) : size; }
};

// Creates thunks for the branches that need one, in passes between which the caller assigns addresses. A pass only uses
// the addresses from before it. (lld: ThunkCreator)
class ThunkCreator {
public:
  explicit ThunkCreator(Ctx &ctx) : ctx(ctx) {}
  // Runs a pass. Returns whether the size of a section has changed.
  bool run();
  // Makes patches for the instructions that need one at the present addresses. Returns whether there are new ones.
  bool patchErrata();
  // Adds the symbols of the thunks to .symtab.
  void finish();
  // Writes the thunks to the contents of Ctx::thunkFile. This needs the offsets in the output.
  void writeContents();

private:
  // The input sections of a description, of an output section with code
  struct Range {
    OutSec *out;
    InputDesc *in;
    std::vector<ThunkSection *> sections;
  };
  // A branch that has a thunk, or that may need one in this pass or a later one
  struct Branch {
    u32 sec;
    u32 rel;
    u32 type;
    u32 key = 0;            // that of its destination, if it needs a thunk: an index in Part::keys
    u64 src = 0;            // its address
    Thunk *thunk = nullptr; // the last one, whose destination is that of the branch
    bool goesToThunk = false;
    bool isSettled = false; // Nothing changes in this pass unless a thunk moves far.
  };
  // What thunks can be shared for: a place in a section, or a symbol if it has none. The pointer tells them apart.
  struct Key {
    const void *base;
    u64 value;
    i64 addend;
    bool operator==(const Key &) const = default;
  };
  struct KeyHash {
    size_t operator()(const Key &key) const;
  };
  // The sections of a file in a range
  struct Part {
    Range *range;
    RunRef run;
    std::vector<Branch> branches; // in the order of the relocations
    std::vector<Key> keys;
  };
  // A symbol of a thunk
  struct ThunkSym {
    enum Kind : u8 { Function, Code, Data, Section };
    Thunk *thunk;
    Kind kind;
    // For Section, the start of an input section that has no section symbol
    const ObjFile *file = nullptr;
    u32 sec = 0;
  };
  // A mapping symbol, or a section symbol
  struct MappingSym {
    enum Kind : u8 { Section, Code, Data };
    const Sec *sec;
    u64 value;
    Kind kind;
  };
  struct ErratumSite {
    enum Kind : u8 { NoSectionSym, Sequence };
    Kind kind;
    u32 sec;
    u64 start; // where the search for the sequence began
    u64 patchee;
  };

  void findRanges();
  void createInitialSections(Range &range);
  Destination destinationOf(const Redirect &redirect) const;
  Destination destinationOf(const ObjFile &file, const Branch &branch) const;
  bool needsScan();
  void findBranches(Part &part);
  void checkBranches(Part &part);
  void redirectBranches(Part &part);
  void setRedirects();
  bool addLandingPads();

  Thunk *findThunk(const std::vector<Thunk *> &candidates, const OutSec &out, u64 reach, u64 src);
  Thunk *createThunk(const OutSec &out, const Destination &destination);
  void addThunk(ThunkSection &section, Thunk &thunk);
  ThunkSection *createSection(Range &range, u64 offset);
  ThunkSection *sectionInReach(const Part &part, const Branch &branch, i64 addend);
  ThunkSection *sectionBefore(const Sec &sec);
  bool assignOffsets(ThunkSection &section);
  void sortByDestination(ThunkSection &section);
  void insertNewSections();
  void insertSections(const std::vector<std::vector<ThunkSection *>> &added);
  void insertInto(const Range &range, std::span<ThunkSection *const> added, Vec<RunRef> &runs);
  void resizeSymtab();

  void readMappingSymbols();
  void scanForErrata(const Part &part, bool isFirst, std::vector<ErratumSite> &sites) const;
  ThunkSection *createPatch(const Part &part, u32 secIndex, u64 start, u64 offset);
  void placePatches(const Range &range, std::span<ThunkSection *const> added);
  void checkPatches();

  Key keyOf(const Destination &destination);
  bool isLandingPad(const Destination &destination);
  bool isShort(Thunk &thunk);
  u32 sizeOf(Thunk &thunk);
  void addSymbol(Thunk &thunk, ThunkSym::Kind kind);
  string nameOf(const ThunkSym &sym);
  u64 startOf(const ThunkSection &section) const;
  u64 addressOfThunk(const Thunk &thunk) const { return startOf(*thunk.section) + thunk.offset; }
  void write(Thunk &thunk, u8 *at);
  void write(const Patch &patch, u8 *at);
  void addSectionStarts();

  Ctx &ctx;
  u32 pass = 0;
  std::vector<Range> ranges;
  std::vector<Part> parts;
  // As of the last scan: the addresses of the output sections, and the bytes that thunks take
  std::vector<u64> scannedAddrs;
  u64 scannedGrowth = 0;
  u64 maxMove = 0;                                                  // of the thunks in this pass, within their sections
  std::unordered_map<const OutSec *, std::pair<u32, u32>> rangesOf; // the first and the end
  std::vector<std::unique_ptr<Thunk>> thunks;                       // without landing pads
  std::vector<std::unique_ptr<Thunk>> landingPads;
  std::vector<std::unique_ptr<ThunkSection>> sections;
  std::unordered_map<Key, std::vector<Thunk *>, KeyHash> thunksOf;
  std::unordered_map<Key, Thunk *, KeyHash> landingPadOf;
  std::unordered_map<const Sec *, ThunkSection *> sectionsBefore;
  std::vector<std::unique_ptr<Patch>> patches;
  std::set<std::pair<const Sec *, u64>> patched;     // the sections and offsets of their instructions
  std::unordered_map<const Sec *, u32> numAddedRels; // of patches for instructions without a relocation
  std::vector<std::vector<MappingSym>> mappingSyms;  // by position in liveObjs, sorted
  std::vector<ThunkSym> syms;                        // in the order of .symtab
  u64 namesSize = 0;                                 // of their names in .strtab
  size_t numSymsInSymtab = 0;                        // that the size of .symtab includes
};
} // namespace yauld
