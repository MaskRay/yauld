//===- ICF.cpp - identical code folding -----------------------------------===//

// --icf: folds equal read-only sections into the first one in input order. Starts with the classes of sections that
// have one hash, and splits them until the references of equal sections lead to equal ones. (lld: ICF.cpp)

#include "ICF.h"
#include "DWARF.h"
#include "Layout.h"
#include "LinkerScript.h"
#include "MarkLive.h"
#include "MergeSections.h"
#include "Names.h"
#include "Relocations.h"
#include "TimeTrace.h"
#include <algorithm>
#define XXH_INLINE_ALL
#include <xxhash.h>

using namespace yauld;

namespace {
// What a relocation refers to. Equal places have the same address in the output.
struct Place {
  enum Kind : u32 {
    // Not a final definition, or one in a section that is not placed as is: equal only to the same symbol.
    Symbol,
    Absolute,
    // An offset in a merged section.
    Merged,
    // An offset in a section, which may be a candidate for folding.
    Section,
  } kind;
  // Symbol: the id of a global symbol, or a number for a local one. Merged: the index in Ctx::mergedSecs.
  // Section: the Sec.
  u64 base;
  // Symbol: the addend. Otherwise the value or the offset, including the addend.
  u64 offset;

  bool operator==(const Place &) const = default;
};

// Tells which of many hashes have been added more than once. A few that have not may pass for shared.
class DuplicateFilter {
public:
  // Has at least four slots for each hash.
  DuplicateFilter(size_t numHashes)
      : slotMask(std::bit_ceil(numHashes * 4 / slotsPerWord + 1) * slotsPerWord - 1),
        words(allocBound<atomic<u64>>((slotMask + 1) / slotsPerWord)) {}

  void add(u64 hash) {
    atomic<u64> &word = wordOf(hash);
    const u64 once = onceBit(hash), twice = once * 2;
    // Load first: most words of large inputs are not contended, and a read-modify-write is slow.
    u64 old = word.load(relaxed);
    if (!(old & once))
      old = word.fetch_or(once, relaxed);
    if ((old & (once | twice)) == once)
      word.fetch_or(twice, relaxed);
  }
  bool isShared(u64 hash) { return wordOf(hash).load(relaxed) & onceBit(hash) * 2; }

private:
  static constexpr u32 slotsPerWord = 32;
  atomic<u64> &wordOf(u64 hash) { return words[(hash & slotMask) / slotsPerWord]; }
  static u64 onceBit(u64 hash) { return 1ull << hash % slotsPerWord * 2; }

  u64 slotMask;
  // Two bits for each slot: whether it has a hash, and whether it has several.
  atomic<u64> *words;
};

// Whether the name of a section allows folding it.
struct NameRule {
  bool mayFold;
  // Only these writable sections are read-only at run time.
  bool isRelRo;
};

// A class with more than one section: the positions [begin, end) of Folder::order.
struct Range {
  u32 begin;
  u32 end;
};

class Folder {
public:
  Folder(Ctx &ctx) : ctx(ctx) {}
  void run();

private:
  void collectCandidates();
  void hashRelocations();
  void sortByHash();
  bool splitClasses(bool comparesContents);
  void printClasses() const;
  void fold();

  bool haveEqualContents(const Sec &a, const Sec &b) const;
  bool haveEqualRelocations(const Sec &a, std::span<const Place> placesA, const Sec &b, bool comparesTypes) const;
  std::span<const Rela> relocationsOf(const Sec &sec) const { return {ctx.objs[sec.file]->rels(&sec), sec.numRel}; }

  Ctx &ctx;
  // The sections that may have an equal one, in input order.
  Vec<Sec *> candidates;
  // By candidate.
  u64 *hashes;
  // By candidate: its class, which is the position in `order` where the class begins.
  u32 *classes;
  // The candidates by class, and in input order within a class.
  u32 *order;
  std::vector<Range> ranges;
};
} // namespace

// Returns a copy in the arena. Threads collect in a vector that they keep, so that they do not wait for malloc().
template <class T> static std::span<T> saveArray(const std::vector<T> &items) {
  T *copy = alloc<T>(items.size());
  std::copy(items.begin(), items.end(), copy);
  return {copy, items.size()};
}

// Until there is a layout, ObjFile::secOff has 1 + the index of a candidate, and 0 for other sections.
static u64 &candidateId(Ctx &ctx, const Sec &sec) {
  ObjFile &file = *ctx.objs[sec.file];
  return file.secOff[file.indexOf(&sec)];
}

// Sections that have to stay unique

static void keepUnique(Ctx &ctx, const Sec *sec) {
  ObjFile &file = *ctx.objs[sec->file];
  if (!(file.stateOf(sec) & KeepUnique))
    file.state[file.indexOf(sec)].fetch_or(KeepUnique, relaxed);
}

// Returns whether the augmentation string of the CIE has an L: its FDEs refer to exception tables.
static bool hasLsda(const ObjFile &file, const Sec &ehFrame, const EhPiece &cie) {
  // Before it are the length, the CIE id and the version.
  constexpr u32 augmentationOffset = 9;
  if (cie.size <= augmentationOffset)
    return false;
  const char *begin = (const char *)file.data + ehFrame.off + cie.off + augmentationOffset;
  const string_view augmentation(begin, strnlen(begin, cie.size - augmentationOffset));
  // As in lld, a character that is not known ends the string.
  const string_view known = augmentation.substr(0, augmentation.find_first_not_of("zRPLBSG"));
  return known.find('L') != string_view::npos;
}

// Two functions may be equal except for their exception tables, which only .eh_frame refers to. (lld:
// iterateFDEWithLSDA)
static void keepFunctionsWithLsda(Ctx &ctx, const ObjFile &file) {
  // SECTIONS may discard .eh_frame.
  if (!synSec(ctx, SynEhFrame).type)
    return;
  for (const EhSec &eh : file.ehs)
    for (const EhPiece &fde : eh.fdes) {
      if (!hasLsda(file, *eh.sec, eh.cies[fde.cie]))
        continue;
      if (const Sec *function = functionOf(ctx, file, *eh.sec, fde))
        keepUnique(ctx, function);
    }
}

// Calls fn with the index of each symbol whose address matters according to SHT_LLVM_ADDRSIG.
template <class F> static void forEachAddressSignificant(Ctx &ctx, const ObjFile &file, F &&fn) {
  const Shdr *addrsig = file.addrsig ? &file.shdrs[file.addrsig] : nullptr;
  // Without the section, all addresses may matter. Without sh_link, a tool that does not know the section has changed
  // the symbol table, so the indices are out of date.
  if (!addrsig || !addrsig->link) {
    for (u32 symIndex = 1; symIndex < file.numSyms; ++symIndex)
      fn(symIndex);
    return;
  }

  const u8 *cur = file.data + addrsig->offset;
  const u8 *end = cur + addrsig->size;
  while (cur != end) {
    unsigned size;
    const char *problem = nullptr;
    const u64 symIndex = dwarf::decodeULEB128(cur, &size, end, &problem);
    if (problem) {
      diag(ctx, {file.pos}, file.name() + ": could not decode addrsig section: " + problem);
      return;
    }
    if (symIndex >= file.numSyms) {
      diag(ctx, {file.pos},
           file.name() + ": out of range symbol index " + std::to_string(symIndex) + " in addrsig section");
      return;
    }
    fn(symIndex);
    cur += size;
  }
}

// lld: findKeepUniqueSections
static void findUniqueSections(Ctx &ctx) {
  for (const string &name : ctx.arg.keepUnique) {
    const u32 id = findSymbol(ctx, name);
    if (id && kindOf(ctx, id) == KDefined && ctx.symSec[id])
      keepUnique(ctx, ctx.symSec[id]);
    else
      warn(ctx, "could not find symbol " + name + " to keep unique");
  }

  const bool foldsAll = ctx.arg.icf == Config::FoldAll;
  const bool ignoresAddresses = foldsAll && ctx.arg.ignoreDataAddress;
  // --icf=all assumes that no program compares the addresses of functions.
  auto keepAddress = [&](const Sec *sec) {
    if (sec && !(foldsAll && sec->flags & SExec))
      keepUnique(ctx, sec);
  };

  // Other modules may compare the addresses of exported symbols.
  if (!ignoresAddresses)
    parallelForSymbols(ctx, [&](u32 id) {
      if (ctx.symState[id] & Exported)
        keepAddress(ctx.symSec[id]);
    });

  parallelFor(ctx, ctx.liveObjs.size, [&](size_t pos) {
    const ObjFile &file = *ctx.liveObjs[pos];
    keepFunctionsWithLsda(ctx, file);
    if (ignoresAddresses || !file.isObject())
      return;
    forEachAddressSignificant(ctx, file, [&](u32 symIndex) {
      if (symIndex >= file.firstGlobal) {
        keepAddress(ctx.symSec[file.symId[symIndex - file.firstGlobal]]);
        return;
      }
      const u32 secIndex = file.secOf(file.syms[symIndex]);
      if (secIndex >= firstSec)
        keepAddress(&file.secs[secIndex]);
    });
  });
  reportDiags(ctx);
}

// Candidates

static NameRule ruleFor(string_view name) {
  NameRule rule;
  rule.isRelRo = name == ".data.rel.ro" || name.starts_with(".data.rel.ro.");
  // The instructions in .init and .fini all have to run. __start_ and __stop_ symbols may enumerate sections with the
  // name of a C identifier.
  rule.mayFold = name != ".init" && name != ".fini" && !isCIdentifier(name);
  return rule;
}

static bool isEligible(const ObjFile &file, u32 secIndex, NameRule rule) {
  const Sec &sec = file.secs[secIndex];
  if (!rule.mayFold || (sec.flags & SWrite && !rule.isRelRo))
    return false;
  // Sections with SHF_LINK_ORDER are folded along with the section that they depend on.
  if ((sec.flags & (SAlloc | SPieces | SEh | SLinkOrder)) != SAlloc)
    return false;
  if (sec.flags & SNobits && sec.size)
    return false;
  return (file.state[secIndex].load(relaxed) & (Live | KeepUnique)) == Live;
}

static u64 mix(u64 hash, u64 value) {
  // Without the rotation, all sections that refer to themselves would get the same hash.
  const auto product = (unsigned __int128)(std::rotl(hash, 23) ^ value ^ 0x9e3779b97f4a7c15) * 0xd6e8feb86659fd93;
  return u64(product) ^ u64(product >> 64);
}

// Finds the eligible sections that share their size and contents with another one. Most do not, and need no further
// work: they are equal only to themselves.
void Folder::collectCandidates() {
  struct Candidate {
    u32 secIndex;
    u64 hash;
  };
  std::vector<std::span<Candidate>> found(ctx.liveObjs.size);
  auto forEachFile = [&](auto fn) {
    parallelFor(ctx, found.size(), [&](size_t pos) { fn(*ctx.liveObjs[pos], found[pos]); });
  };
  size_t numSections = 0;
  for (const ObjFile *file : ctx.liveObjs)
    numSections += file->numShdrs;
  DuplicateFilter sizeFilter(numSections);
  DuplicateFilter contentsFilter(numSections);
  auto dropUnique = [](std::span<Candidate> &list, DuplicateFilter &filter) {
    const auto end = std::remove_if(list.begin(), list.end(),
                                    [&](const Candidate &candidate) { return !filter.isShared(candidate.hash); });
    list = {list.begin(), end};
  };

  // The class of a section tells enough about its name, and spares reading that from the file. A linker script puts
  // sections with any names into one class, though.
  const bool usesClasses = !ctx.script->hasDescriptions;
  std::vector<NameRule> classRules;
  for (u32 cls = 0; usesClasses && cls < numClasses(ctx); ++cls)
    classRules.push_back(ruleFor(className(ctx, cls)));

  forEachFile([&](ObjFile &file, std::span<Candidate> &list) {
    // The files of the linker have no section headers.
    if (!file.shdrs)
      return;
    static thread_local std::vector<Candidate> eligible;
    eligible.clear();
    for (u32 h = 1; h < file.numShdrs; ++h) {
      const u32 secIndex = file.secIdx[h];
      if (secIndex < firstSec)
        continue;
      const Sec &sec = file.secs[secIndex];
      const NameRule rule = usesClasses ? classRules[sec.osec] : ruleFor(file.shstrtab + file.shdrs[h].name);
      if (!isEligible(file, secIndex, rule))
        continue;
      const u64 hash = mix(mix(0, sec.size), u64(sec.osec) << 32 | sec.numRel);
      eligible.push_back({secIndex, hash});
      sizeFilter.add(hash);
    }
    list = saveArray(eligible);
  });

  forEachFile([&](ObjFile &file, std::span<Candidate> &list) {
    dropUnique(list, sizeFilter);
    for (Candidate &candidate : list) {
      const Sec &sec = file.secs[candidate.secIndex];
      if (!(sec.flags & SNobits))
        candidate.hash = mix(candidate.hash, XXH3_64bits(file.data + sec.off, sec.size));
      contentsFilter.add(candidate.hash);
    }
  });
  forEachFile([&](ObjFile &, std::span<Candidate> &list) { dropUnique(list, contentsFilter); });

  // Number the candidates in input order.
  std::vector<u32> firstOfFile;
  u32 numCandidates = 0;
  for (std::span<Candidate> list : found) {
    firstOfFile.push_back(numCandidates);
    numCandidates += list.size();
  }
  candidates.data = alloc<Sec *>(numCandidates);
  candidates.size = numCandidates;
  hashes = alloc<u64>(numCandidates);
  parallelFor(ctx, found.size(), [&](size_t pos) {
    ObjFile &file = *ctx.liveObjs[pos];
    u32 index = firstOfFile[pos];
    for (const Candidate &candidate : found[pos]) {
      candidates[index] = &file.secs[candidate.secIndex];
      hashes[index] = candidate.hash;
      ++index;
      file.secOff[candidate.secIndex] = index;
    }
  });
}

// Relocations

static bool isWrapped(Ctx &ctx, u32 id) {
  for (const auto &wrapped : ctx.wrapped)
    if (id == wrapped.sym || id == wrapped.real)
      return true;
  return false;
}

static Place resolve(Ctx &ctx, const ObjFile &file, const Rela &rel) {
  const u64 addend = rel.addend;
  Place symbolic{Place::Symbol, 0, addend};
  const ElfSym *sym;
  const Sec *sec = nullptr;
  if (rel.sym >= file.firstGlobal) {
    const u32 id = file.symId[rel.sym - file.firstGlobal];
    symbolic.base = id;
    // Only the values of definitions in objects that cannot be preempted are final. The linker defines its symbols
    // later, and --wrap changes what references go to.
    const bool isFinal =
        kindOf(ctx, id) == KDefined && ctx.symDef[id].file && !(ctx.symFlags[id].load(relaxed) & Preempt);
    if (!isFinal || isWrapped(ctx, id))
      return symbolic;
    sym = &elfSym(ctx, id);
    sec = ctx.symSec[id];
  } else {
    // Differs from the ids of all global symbols.
    symbolic.base = 1ull << 63 | u64(file.id) << 32 | rel.sym;
    sym = &file.syms[rel.sym];
    const u32 secIndex = file.secOf(*sym);
    if (secIndex == discardedSec || sym->shndx == SHN_UNDEF)
      return symbolic;
    if (secIndex >= firstSec)
      sec = &file.secs[secIndex];
  }

  if (!sec)
    return {Place::Absolute, 0, sym->value + addend};
  if (sec->flags & SEh || sec->osec == OStripped)
    return symbolic;

  const ObjFile &target = *ctx.objs[sec->file];
  if (!(sec->flags & SPieces)) {
    // The value of a common symbol is its alignment.
    const u64 value = &target == ctx.commonFile ? 0 : sym->value;
    return {Place::Section, u64(sec), value + addend};
  }

  // With a section symbol, the addend selects the piece. An offset outside of the section is an error later.
  const Merge &merge = target.merges[sec->relOff];
  const bool isSection = sym->type() == STT_SECTION;
  const u64 inputOffset = isSection ? addend : sym->value;
  if (!merge.numPieces || !(target.stateOf(sec) & Live) || (isSection && inputOffset >= sec->size))
    return symbolic;
  const u32 piece = pieceAt(merge, inputOffset);
  const u64 outputOffset = merge.pieces[piece].out + (inputOffset - merge.pieces[piece].off);
  return {Place::Merged, merge.parent, outputOffset + (isSection ? 0 : addend)};
}

// Adds to the hashes what the relocations refer to. Equal sections have equal hashes.
void Folder::hashRelocations() {
  constexpr u32 chunkSize = 1024;
  auto forEachCandidate = [&](auto fn) { parallelFor(ctx, candidates.size, fn, chunkSize); };

  // By candidate: the candidates that it refers to.
  auto *targets = alloc<std::span<u32>>(candidates.size);
  forEachCandidate([&](size_t i) {
    const Sec &sec = *candidates[i];
    const ObjFile &file = *ctx.objs[sec.file];
    static thread_local std::vector<u32> found;
    found.clear();
    u64 hash = hashes[i];
    for (const Rela &rel : relocationsOf(sec)) {
      const Place place = resolve(ctx, file, rel);
      hash = mix(hash, rel.offset << 32 | rel.type);
      hash = mix(hash, place.offset);

      // Two different candidates may turn out to be equal, so their identity must not matter.
      u64 targetId = 0;
      if (place.kind == Place::Section)
        targetId = candidateId(ctx, *(const Sec *)place.base);
      if (targetId)
        found.push_back(targetId - 1);
      else
        hash = mix(hash, place.base);
    }
    hashes[i] = hash;
    targets[i] = saveArray(found);
  });

  // Each round follows the references one step further, which spares splitClasses() a round.
  constexpr int numRounds = 7;
  u64 *nextHashes = alloc<u64>(candidates.size);
  for (int round = 0; round < numRounds; ++round) {
    forEachCandidate([&](size_t i) {
      u64 hash = hashes[i];
      for (u32 target : targets[i])
        hash = mix(hash, hashes[target]);
      nextHashes[i] = hash;
    });
    std::swap(hashes, nextHashes);
  }
}

// Compares everything except for the relocations.
bool Folder::haveEqualContents(const Sec &a, const Sec &b) const {
  // The flags that stand for SHF_*.
  constexpr u16 mask = SAlloc | SWrite | SExec | STls | SMerge | SStrings | SRetain | SMachine;
  if (a.size != b.size || a.numRel != b.numRel || a.osec != b.osec || (a.flags ^ b.flags) & mask)
    return false;
  return !memcmp(ctx.objs[a.file]->data + a.off, ctx.objs[b.file]->data + b.off, a.size);
}

// Returns whether the relocations refer to the same or, for sections of one class, equal places. placesA: what those of
// `a` refer to. comparesTypes: also compare their offsets and types.
bool Folder::haveEqualRelocations(const Sec &a, std::span<const Place> placesA, const Sec &b,
                                  bool comparesTypes) const {
  const ObjFile &fileA = *ctx.objs[a.file];
  const ObjFile &fileB = *ctx.objs[b.file];
  const std::span<const Rela> relsA = relocationsOf(a);
  const std::span<const Rela> relsB = relocationsOf(b);
  for (u32 i = 0; i < relsA.size(); ++i) {
    const Rela &relA = relsA[i];
    const Rela &relB = relsB[i];
    if (comparesTypes && (relA.offset != relB.offset || relA.type != relB.type))
      return false;
    const bool isSameGlobal = relA.sym >= fileA.firstGlobal && relB.sym >= fileB.firstGlobal &&
                              relA.addend == relB.addend &&
                              fileA.symId[relA.sym - fileA.firstGlobal] == fileB.symId[relB.sym - fileB.firstGlobal];
    if (isSameGlobal)
      continue;

    const Place &placeA = placesA[i];
    const Place placeB = resolve(ctx, fileB, relB);
    if (placeA == placeB)
      continue;
    if (placeA.kind != Place::Section || placeB.kind != Place::Section || placeA.offset != placeB.offset)
      return false;
    const u64 idA = candidateId(ctx, *(const Sec *)placeA.base);
    const u64 idB = candidateId(ctx, *(const Sec *)placeB.base);
    if (!idA || !idB || classes[idA - 1] != classes[idB - 1])
      return false;
  }
  return true;
}

// Classes

// Makes a class of the sections with each hash. This is a bucket sort by the top byte of the hash, followed by a sort
// of each bucket.
void Folder::sortByHash() {
  constexpr u32 numBuckets = 256;
  constexpr u32 bucketShift = 56;
  std::vector<u32> bucketBegin(numBuckets + 1);
  for (u64 hash : std::span(hashes, candidates.size))
    ++bucketBegin[(hash >> bucketShift) + 1];
  for (u32 bucket = 0; bucket < numBuckets; ++bucket)
    bucketBegin[bucket + 1] += bucketBegin[bucket];

  order = alloc<u32>(candidates.size);
  std::vector<u32> nextPos(bucketBegin.begin(), bucketBegin.end() - 1);
  for (u32 i = 0; i < candidates.size; ++i)
    order[nextPos[hashes[i] >> bucketShift]++] = i;

  classes = alloc<u32>(candidates.size);
  PerThread<Vec<Range>> found;
  parallelFor(ctx, numBuckets, [&](size_t bucket) {
    const u32 bucketEnd = bucketBegin[bucket + 1];
    std::sort(order + bucketBegin[bucket], order + bucketEnd, [&](u32 a, u32 b) {
      if (hashes[a] != hashes[b])
        return hashes[a] < hashes[b];
      return a < b;
    });

    u32 begin = bucketBegin[bucket];
    while (begin < bucketEnd) {
      u32 end = begin;
      while (end < bucketEnd && hashes[order[end]] == hashes[order[begin]])
        classes[order[end++]] = begin;
      if (end - begin > 1)
        (*found).push({begin, end});
      begin = end;
    }
  });
  found.each([&](Vec<Range> &list) { ranges.insert(ranges.end(), list.begin(), list.end()); });
}

// Splits the classes whose sections are not all equal. Returns whether there were any: then, sections that refer to
// these may no longer be equal.
bool Folder::splitClasses(bool comparesContents) {
  struct Change {
    u32 candidate;
    u32 newClass;
  };
  PerThread<Vec<Range>> newRanges;
  PerThread<Vec<Change>> changes;
  parallelFor(ctx, ranges.size(), [&](size_t i) {
    const Range old = ranges[i];
    // Gather the sections that are equal to the first one, and go on with the rest.
    u32 begin = old.begin;
    while (begin < old.end) {
      const Sec &first = *candidates[order[begin]];
      static thread_local std::vector<Place> places;
      places.clear();
      if (begin + 1 != old.end)
        for (const Rela &rel : relocationsOf(first))
          places.push_back(resolve(ctx, *ctx.objs[first.file], rel));
      auto isEqual = [&](u32 candidate) {
        const Sec &sec = *candidates[candidate];
        if (comparesContents && !haveEqualContents(first, sec))
          return false;
        return haveEqualRelocations(first, places, sec, comparesContents);
      };
      const u32 end = std::stable_partition(order + begin + 1, order + old.end, isEqual) - order;

      if (end - begin > 1)
        (*newRanges).push({begin, end});
      // The first class keeps its number.
      if (begin != old.begin)
        for (u32 pos = begin; pos < end; ++pos)
          (*changes).push({order[pos], begin});
      begin = end;
    }
  });

  // Change the classes only now, so that the result does not depend on the order in which threads compare sections.
  bool hasChanged = false;
  changes.each([&](Vec<Change> &list) {
    hasChanged |= list.size != 0;
    for (const Change &change : list)
      classes[change.candidate] = change.newClass;
  });
  ranges.clear();
  newRanges.each([&](Vec<Range> &list) { ranges.insert(ranges.end(), list.begin(), list.end()); });
  return hasChanged;
}

// Folding

// --print-icf-sections
void Folder::printClasses() const {
  auto placeOf = [&](u32 pos) {
    const Sec *sec = candidates[order[pos]];
    return ctx.objs[sec->file]->place(sec);
  };
  for (Range range : ranges) {
    printf("selected section %s\n", placeOf(range.begin).c_str());
    for (u32 pos = range.begin + 1; pos < range.end; ++pos)
      printf("  removing identical section %s\n", placeOf(pos).c_str());
  }
}

// Folds the sections of each class into the first one.
void Folder::fold() {
  // Give each class a part of Ctx::folded.
  std::vector<u32> firstFolded;
  u32 numFolded = 0;
  for (Range range : ranges) {
    firstFolded.push_back(numFolded);
    numFolded += range.end - range.begin - 1;
  }
  ctx.folded.data = alloc<Ctx::FoldedSec>(numFolded);
  ctx.folded.size = numFolded;

  auto foldRange = [&](size_t i) {
    const Range range = ranges[i];
    Sec &kept = *candidates[order[range.begin]];
    u32 foldedIndex = firstFolded[i];
    for (u32 pos = range.begin + 1; pos < range.end; ++pos) {
      Sec &sec = *candidates[order[pos]];
      ObjFile &file = *ctx.objs[sec.file];
      const u32 secIndex = file.indexOf(&sec);
      kept.p2align = std::max(kept.p2align, sec.p2align);
      file.state[secIndex].fetch_or(Folded, relaxed);

      // Sections with SHF_LINK_ORDER that depend on this one go away. References to them are errors, which only a new
      // scan finds.
      for (Dependent dependent : dependentsOf(file, secIndex)) {
        file.state[dependent.sec].store(Folded, relaxed);
        setFlag(ctx.rescan);
      }

      // Without relocations, scanExact() has nothing to do for the section.
      sec.numRel = 0;
      sec.relOff = foldedIndex;
      ctx.folded[foldedIndex] = {&sec, &kept};
      ++foldedIndex;
    }
  };
  parallelFor(ctx, ranges.size(), foldRange, 16);
}

void Folder::run() {
  collectCandidates();
  hashRelocations();
  sortByHash();

  bool hasChanged = splitClasses(/*comparesContents=*/true);
  int numPasses = 2; // The first one does what takes ld.lld two.
  for (; hasChanged; ++numPasses)
    hasChanged = splitClasses(/*comparesContents=*/false);
  log(ctx, "ICF needed " + std::to_string(numPasses) + " iterations");

  parallelFor(ctx, candidates.size, [&](size_t i) { candidateId(ctx, *candidates[i]) = 0; }, 1024);

  // So far, the order depends on the hashes. Only --print-icf-sections and -Map need that of the sections.
  if (ctx.arg.printIcfSections || !ctx.arg.mapFile.empty())
    std::sort(ranges.begin(), ranges.end(), [&](Range a, Range b) { return order[a.begin] < order[b.begin]; });
  if (ctx.arg.printIcfSections)
    printClasses();
  fold();
}

void yauld::foldSections(Ctx &ctx) {
  findUniqueSections(ctx);
  Folder(ctx).run();
  phase(ctx, "icf");
}
