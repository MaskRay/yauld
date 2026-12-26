//===- Thunks.h - Range extension thunks ------------------------*- C++ -*-===//

#pragma once
#include "Layout.h"
#include <memory>

namespace yauld {
struct ARMLongThunk;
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
    ARMLong,
  };
  Kind kind;
  // Whether one instruction may do. Once it does not, the thunk stays long.
  bool mayBeShort = true;
  // Whether the destination does not start with an instruction that an indirect branch may go to
  bool mayNeedLandingPad = false;
  u8 p2align = 2;
  u32 size = 0;
  u32 sym = 0; // its function symbol, an index in Ctx::thunkFile
  u32 pcBias = 0; // of the branch that it is made for
  Destination destination;
  ThunkSection *section = nullptr;
  u64 offset = 0; // in the section
  const Thunk *landingPad = nullptr;
  const Patch *patch = nullptr;          // of ErratumPatch, which has no destination
  const ARMLongThunk *armCode = nullptr; // of ARMLong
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
  // A branch that has a thunk, or that may need one in this pass or a later one
  struct Branch {
    u32 sec;
    u32 rel;
    u64 offset; // in the section
    u32 type;
    bool goesToThunk = false;
    Thunk *thunk = nullptr; // the last one, whose destination is that of the branch
  };
  // What thunks can be shared for: a place in a section, or a symbol if it has none. The pointer tells them apart.
  struct Key {
    const void *base;
    u64 value;
    i64 addend;
    bool operator==(const Key &) const = default;
    u32 hash() const;
  };
  // The sections of a file in a range
  struct Range;
  struct Part {
    Range *range;
    RunRef run;
    std::vector<Branch> branches; // in the order of the relocations
  };
  // A thunk that a branch needs in this pass
  struct Need {
    Branch *branch;
    const Part *part;
    u64 src; // the address of the branch
    Key key;
    Thunk *thunk = nullptr;
  };
  // Parts for one task
  struct Batch {
    std::span<Part> parts;
    std::vector<Need> needs; // in the order of the branches
    // The other branches that need a thunk, and the index in `needs` of one that gets the same
    std::vector<std::pair<Branch *, u32>> users;
    bool mayAddSection = false; // A branch reaches no section of its range.
  };
  // The input sections of a description, of an output section with code
  struct Range {
    OutSec *out;
    InputDesc *in;
    std::vector<ThunkSection *> sections;
    std::vector<Batch> batches;
  };
  // Addresses of a section of thunks
  struct Extent {
    u64 start;
    u64 end;
  };
  // The sections of thunks that a branch reaches
  static constexpr size_t maxExtents = 64;
  struct Reached {
    u64 sections = 0;    // a bit for each
    bool isExact = true; // It reaches all or nothing of each section.
    bool hasOwn = false; // one of the range of the branch
  };
  // A symbol of a thunk
  struct ThunkSym {
    enum Kind : u8 { Function, Code, ArmCode, Data, Section }; // ArmCode: after Thumb code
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
  template <class Branches> Destination destinationOf(const ObjFile &file, const Branch &branch) const;
  bool needsScan();
  void createBatches(Range &range, std::span<Part> partsOfRange);
  template <class Branches> void findBranches(Part &part);
  std::vector<Extent> extentsFor(const Range &range) const;
  static Reached sectionsInReach(std::span<const Extent> extents, size_t numOwn, u64 reach, u64 src);
  template <class Branches>
  void findNeeds(Batch &batch, std::span<const Extent> extents, size_t numOwn, bool isScan, bool canShare);
  template <class Branches> void redirectBranches(Range &range, bool isScan);
  void setRedirects();
  bool addLandingPads();

  template <class Branches>
  Thunk *findThunk(const std::vector<Thunk *> &candidates, const OutSec &out, u32 type, u64 src);
  Thunk *createThunk(const OutSec &out, u32 type, const Destination &destination);
  void addThunk(ThunkSection &section, Thunk &thunk);
  ThunkSection *createSection(Range &range, u64 offset);
  template <class Branches> ThunkSection *sectionInReach(const Need &need, i64 addend);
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
  bool isShortArm(Thunk &thunk);
  u32 sizeOf(Thunk &thunk);
  void addSymbol(Thunk &thunk, ThunkSym::Kind kind);
  string nameOf(const ThunkSym &sym);
  static u32 offsetInThunk(const ThunkSym &sym);
  u64 startOf(const ThunkSection &section) const;
  u64 addressOfThunk(const Thunk &thunk) const { return startOf(*thunk.section) + thunk.offset; }
  void write(Thunk &thunk, u8 *at);
  void writeArm(Thunk &thunk, u8 *at);
  void write(const Patch &patch, u8 *at);
  void addSectionStarts();

  Ctx &ctx;
  u32 pass = 0;
  std::vector<Range> ranges;
  std::vector<Part> parts;
  // As of the last scan: the addresses of the output sections, and the bytes that thunks take
  std::vector<u64> scannedAddrs;
  u64 scannedGrowth = 0;
  DenseMap<const OutSec *, std::pair<u32, u32>> rangesOf; // the first and the end
  std::vector<std::unique_ptr<Thunk>> thunks;             // without landing pads
  std::vector<std::unique_ptr<Thunk>> landingPads;
  std::vector<std::unique_ptr<ThunkSection>> sections;
  DenseMap<Key, std::vector<Thunk *>> thunksOf;
  DenseMap<Key, Thunk *> landingPadOf;
  DenseMap<const Sec *, ThunkSection *> sectionsBefore;
  std::vector<std::unique_ptr<Patch>> patches;
  DenseSet<Key> patched;                            // the places of their instructions
  DenseMap<const Sec *, u32> numAddedRels;          // of patches for instructions without a relocation
  std::vector<std::vector<MappingSym>> mappingSyms; // by position in liveObjs, sorted
  std::vector<ThunkSym> syms;                       // in the order of .symtab
  u64 namesSize = 0;                                // of their names in .strtab
  size_t numSymsInSymtab = 0;                       // that the size of .symtab includes
};
} // namespace yauld
