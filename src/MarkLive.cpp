//===- MarkLive.cpp - binding, garbage collection, relocation scan --------===//

// Binds definitions to sections, then marks live sections and scans their relocations in one walk. What this fast scan
// cannot decide is left to scanExact(). (lld: MarkLive.cpp, RelocScan.h)

#define XXH_INLINE_ALL
#include "MarkLive.h"
#include "Arch/Scan.h"
#include "Compress.h"
#include "Crel.h"
#include "Layout.h"
#include "LinkerScript.h"
#include <algorithm>
#include <span>
#include <xxhash.h>

using namespace yauld;

// Pieces of merge sections

// Creates Merge::buckets, which are about as large as the pieces.
static void createBuckets(Merge &merge) {
  const u32 size = merge.sec->size;
  merge.bucketShift = std::bit_width(size / merge.numPieces) - 1;
  merge.buckets = alloc<u32>(((size - 1) >> merge.bucketShift) + 1);
  u32 bucket = 0;
  for (u32 piece = 0; piece < merge.numPieces; ++piece)
    for (; u64(bucket) << merge.bucketShift < merge.off[piece + 1]; ++bucket)
      merge.buckets[bucket] = piece;
}

// Splits a section into pieces. The vectors are buffers that all sections of a thread share. Returns false if the last
// string is not terminated.
static bool splitMerge(Ctx &ctx, ObjFile &file, Merge &merge, Vec<u32> &offsets, Vec<u32> &hashes) {
  Sec &sec = *merge.sec;
  const u32 entsize = entsizeOf(ctx, sec.entsizeCode);
  merge.entsize = entsize;
  const DiagKey key{file.pos, file.indexOf(&sec)};
  auto where = [&] { return file.place(&sec) + ": "; };
  if (sec.size % entsize) {
    diag(ctx, key,
         where() + "SHF_MERGE section size (" + std::to_string(sec.size) + ") must be a multiple of sh_entsize (" +
             std::to_string(entsize) + ")",
         /*isWarning=*/false, /*always=*/true);
    return true;
  }
  if (sec.flags & SWrite)
    diag(ctx, key, where() + "writable SHF_MERGE section is not supported");
  if (sec.flags & SCompressed) {
    u8 *data = alloc<u8>(sec.size);
    if (const char *problem = decompress(file, file.headerOf(&sec), data))
      diag(ctx, key, where() + "decompress failed: " + problem);
    merge.data = data;
  }

  const u8 *data = merge.data;
  // Without --gc-sections, and in sections that are not allocated, all pieces are live from the start.
  const u32 isLive = !(sec.flags & SAlloc) || !ctx.arg.gcSections;
  offsets.size = 0;
  hashes.size = 0;
  auto addPiece = [&](u32 offset, u32 size) __attribute__((always_inline)) {
    offsets.push(offset);
    hashes.push((u32(XXH3_64bits(data + offset, size)) & ~1u) | isLive);
  };

  bool isTerminated = true;
  if (!(sec.flags & SStrings)) {
    for (u32 offset = 0; offset < sec.size; offset += entsize)
      addPiece(offset, entsize);
  } else {
    auto isNull = [&](u32 offset) {
      return std::all_of(data + offset, data + offset + entsize, [](u8 byte) { return !byte; });
    };
    isTerminated = isNull(sec.size - entsize);
    if (!isTerminated) {
      // As in lld, there is one piece, which nothing keeps.
      offsets.push(entsize);
      hashes.push(0);
    }

    u32 offset = 0;
    while (isTerminated && offset < sec.size) {
      u32 end = offset;
      if (entsize == 1)
        end += strlen((const char *)data + offset);
      else
        while (!isNull(end))
          end += entsize;
      addPiece(offset, end - offset);
      offset = end + entsize;
    }
  }

  merge.numPieces = offsets.size;
  // One more offset saves pieceAt() callers a special case for the last piece.
  merge.off = alloc<u32>(offsets.size + 1);
  memcpy(merge.off, offsets.data, offsets.size * sizeof(u32));
  merge.off[offsets.size] = sec.size;
  merge.hash = alloc<atomic<u32>>(offsets.size);
  memcpy((void *)merge.hash, hashes.data, offsets.size * sizeof(u32));
  merge.out = alloc<u32>(offsets.size);
  merge.p2align = sec.p2align;
  merge.key = mergeKey(sec);
  // Debug sections refer to their strings in no order, and often.
  constexpr u32 minPieces = 64;
  if (!(sec.flags & SAlloc) && sec.flags & SStrings && merge.numPieces >= minPieces)
    createBuckets(merge);
  return isTerminated;
}

// Returns the index of the piece at an offset in the section.
u32 yauld::pieceAt(const Merge &merge, u64 offset) {
  if (!(merge.sec->flags & SStrings))
    return std::min<u64>(offset / merge.entsize, merge.numPieces - 1);

  if (merge.buckets && offset < merge.sec->size) {
    // Two steps, which are enough for most pieces, need no branch that the CPU could mispredict.
    const u32 *end = merge.off + merge.buckets[offset >> merge.bucketShift] + 1;
    end += *end <= offset;
    end += *end <= offset;
    while (*end <= offset)
      ++end;
    return end - merge.off - 1;
  }

  // A binary search without such branches
  u32 *first = merge.off;
  for (u32 n = merge.numPieces; n > 1; n -= n / 2)
    first = first[n / 2] <= offset ? first + n / 2 : first;
  return first - merge.off;
}

// Decodes the SHT_CREL sections of the sections that are not discarded. Copies the SHT_RELA ones, so that all have the
// same base.
static void decodeCrels(Ctx &ctx, ObjFile &file) {
  // Calls fn(header, target) for the relocation sections of SectionDigester::linkRelocs().
  auto forEach = [&](auto fn) {
    for (const Shdr &shdr : std::span(file.shdrs, file.numShdrs)) {
      if (!isRelocType(shdr.type) || (shdr.flags & SHF_EXCLUDE && !ctx.arg.relocatable))
        continue;
      const u32 target = file.secIdx[shdr.info];
      if (!(file.state[target].load(relaxed) & Discarded))
        fn(shdr, file.secs[target]);
    }
  };

  u64 numRels = 0;
  forEach([&](const Shdr &, const Sec &sec) { numRels += sec.numRel; });
  if (numRels > UINT32_MAX / sizeof(Rela))
    unsupported(ctx, file.name() + ": 4 GiB or more of relocations");
  Rela *rels = alloc<Rela>(numRels);
  file.relBase = (const u8 *)rels;
  forEach([&](const Shdr &shdr, Sec &sec) {
    const u8 *contents = file.data + shdr.offset;
    sec.relOff = (const u8 *)rels - file.relBase;
    if (shdr.type == SHT_RELA)
      memcpy(rels, contents, sec.numRel * sizeof(Rela));
    else if (!decodeCrel({contents, shdr.size}, rels))
      failFile(ctx, file, "malformed SHT_CREL section");
    rels += sec.numRel;
  });
}

// Splits an .eh_frame section into CIEs and FDEs. (lld: EhInputSection::split)
static void splitEh(Ctx &ctx, ObjFile &file, EhSec &eh) {
  Sec &sec = *eh.sec;
  const u8 *data = file.data + sec.off;
  const Rela *rels = file.rels(&sec);
  u32 offset = 0;
  auto corrupt = [&](const char *problem) {
    const string msg =
        string("corrupted .eh_frame: ") + problem + "\n>>> defined in " + placeOf(ctx, file, &sec, offset);
    fatal(ctx, withoutRecovery(ctx, msg));
  };
  // The output of -r may have them in another order.
  auto precedes = [](const Rela &a, const Rela &b) { return a.offset < b.offset; };
  if (unlikely(!std::is_sorted(rels, rels + sec.numRel, precedes))) {
    if (ctx.arg.copyRelocs)
      unsupported(ctx, file.name() + ": --emit-relocs for .eh_frame with unsorted relocations");
    makeWritable(rels, sec.numRel * sizeof(Rela));
    std::stable_sort((Rela *)rels, (Rela *)rels + sec.numRel, precedes);
  }

  // Most FDEs have two relocations: for the function and for its exception table.
  eh.fdes.reserve(sec.numRel / 2 + 1);
  u32 rel = 0;
  while (offset < sec.size) {
    if (sec.size - offset < 4)
      corrupt("CIE/FDE too small");
    u64 size = read<u32>(data + offset);
    // A terminator
    if (!size)
      break;
    size += 4;
    if (size > sec.size - offset)
      corrupt(size == u64(UINT32_MAX) + 4 ? "CIE/FDE too large" : "CIE/FDE ends past the end of the section");
    if (size < 8)
      corrupt("CIE is too small");

    while (rel < sec.numRel && rels[rel].offset < offset)
      ++rel;
    const bool hasRel = rel < sec.numRel && rels[rel].offset < offset + size;
    EhPiece piece{offset, u32(size), hasRel ? rel : noRel, 0, dead};

    // The second word is 0 in a CIE. In an FDE, it is the distance back to its CIE.
    if (u32 id = read<u32>(data + offset + 4)) {
      const u32 cieOffset = offset + 4 - id;
      const EhPiece *cie =
          std::partition_point(eh.cies.begin(), eh.cies.end(), [=](auto &c) { return c.off < cieOffset; });
      if (cie == eh.cies.end() || cie->off != cieOffset)
        corrupt("invalid CIE reference");
      piece.cie = cie - eh.cies.begin();
      eh.fdes.push(piece);
    } else {
      eh.cies.push(piece);
    }
    offset += size;
  }
  eh.end = offset;
}

// Binding

namespace {
// Finds the sections of symbols, once it is known which definitions prevail.
struct Binder {
  Ctx &ctx;
  // Symbols whose definition is in a section that has been discarded
  PerThread<Vec<u32>> nonPrevailing;
  // Buffers of splitMerge()
  PerThread<Vec<u32>> offsets;
  PerThread<Vec<u32>> hashes;
  // A definition that is not the first one of its symbol.
  struct Duplicate {
    ObjFile *file;
    u32 sym;
  };
  PerThread<Vec<Duplicate>> duplicates;
  PerThread<Vec<const Merge *>> unterminated;

  void splitFile(ObjFile &file);
  void bindFile(u32 pos);
};
} // namespace

// Discards the members of lost groups and splits sections. Needs nothing from other files.
void Binder::splitFile(ObjFile &file) {
  for (Group &group : file.groups) {
    if (group.kept && !ctx.arg.stripDebug)
      continue;
    for (u32 i = 0; i < group.numMembers; ++i) {
      const u32 header = read<u32>(file.data + group.off + 4 * i);
      if (header >= file.numShdrs) {
        if (!group.kept)
          diag(ctx, {file.pos, i}, file.name() + ": invalid section index in group: " + std::to_string(header));
        continue;
      }
      const u32 secIndex = file.secIdx[header];
      if (secIndex < firstSec)
        continue;
      if (!group.kept)
        file.state[secIndex].store(Discarded, relaxed);
      else if (file.secs[secIndex].osec == OStripped) // As in lld, --gc-sections does not go on to the next member.
        file.state[secIndex].store(Live, relaxed);
    }
  }

  // With -r, the group sections themselves go to the output. Files from --just-symbols have no groups.
  const Group *group = file.groups.begin();
  for (u32 h = 1; !ctx.arg.resolveGroups && group != file.groups.end(); ++h)
    if (file.shdrs[h].type == SHT_GROUP && !group++->kept) {
      file.state[file.secIdx[h]].store(Discarded, relaxed);
      // This makes a local signature absolute, which the assembler defines in the group section.
      file.secIdx[h] = noSec;
    }

  for (Dependent dependent : file.dependents)
    if (file.secs[dependent.sec].isRelocs() && file.state[dependent.on].load(relaxed) & Discarded)
      file.state[dependent.sec].store(Discarded, relaxed);

  if (file.hasCrel)
    decodeCrels(ctx, file);
  for (Merge &merge : file.merges)
    if (!(file.stateOf(merge.sec) & Discarded) && !splitMerge(ctx, file, merge, *offsets, *hashes))
      (*unterminated).push(&merge);
  for (EhSec &eh : file.ehs)
    if (!(file.stateOf(eh.sec) & Discarded))
      splitEh(ctx, file, eh);
}

// Splits the sections of a file into pieces, and sets symSec and symFlags of the symbols that it defines.
void Binder::bindFile(u32 pos) {
  ObjFile &file = *ctx.liveObjs[pos];
  splitFile(file);
  // Messages about symbols follow those about sections.
  const u64 major = 1ull << 32 | pos;

  // The global symbols of the file, by index from firstGlobal on
  const ElfSym *globals = file.syms + file.firstGlobal;
  const u32 numGlobals = file.numSyms - file.firstGlobal;

  auto checkTls = [&](u32 i) {
    const u32 id = file.symId[i];
    if (globals[i].type() == STT_NOTYPE || kindOf(ctx, id) < KShared || !ctx.symDef[id].file)
      return;
    if ((elfSym(ctx, id).type() == STT_TLS) == bool(file.symInfo[i] & ITls))
      return;
    diag(ctx, {major, i},
         "TLS attribute mismatch: " + demangle(ctx, fullName(ctx, id)) + "\n>>> in " + fileOf(ctx, id) + "\n>>> in " +
             file.name());
  };
  auto checkBinding = [&](u32 i) {
    const u32 binding = globals[i].binding();
    if (binding == STB_GLOBAL || binding == STB_WEAK || binding == STB_GNU_UNIQUE)
      return;
    const string msg = file.name() + ": symbol (" + std::to_string(file.firstGlobal + i) +
                       ") has invalid binding: " + std::to_string(binding);
    if (ctx.e.noinhibitExec)
      fatal(ctx, withoutRecovery(ctx, msg));
    diag(ctx, {major, i}, msg);
  };

  for (u32 i = 0; i < numGlobals; ++i) {
    const u8 info = file.symInfo[i];
    if (unlikely(info & ITls || file.checkGlobals)) {
      checkTls(i);
      checkBinding(i);
    }
    if ((info & (IDefined | ICommon)) != IDefined)
      continue;

    const u32 id = file.symId[i];
    const u32 secIndex = file.secOf(globals[i]);
    const SymDef def = ctx.symDef[id];
    // This is also true for a second name of the symbol, foo@@v.
    const bool prevails = def.file == file.id;
    if (!prevails && def.file && (def.file & dsoBit || ctx.objs[def.file]->definesTls))
      checkTls(i);

    if (file.state[secIndex].load(relaxed) & Discarded) {
      traceSymbol(ctx, id, ctx.symState[id], file.id, "reference to");
      if (prevails)
        (*nonPrevailing).push(id);
      continue;
    }
    if (prevails) {
      // An absolute symbol has no section.
      if (!secIndex)
        continue;
      ctx.symSec[id] = &file.secs[secIndex];
      const u64 value = globals[i].value;
      if (unlikely(value >= farAddend) && value > file.secs[secIndex].size)
        setFlag(ctx.hasFarBranch);
      const bool isIfunc = file.definesIfunc && globals[i].type() == STT_GNU_IFUNC;
      if (!(info & ITls) && !isIfunc)
        ctx.symFlags[id].store(Plain, relaxed);
      continue;
    }
    if (!(info & IWeak) && !(ctx.symState[id] & Weak) && kindOf(ctx, id) == KDefined &&
        !ctx.arg.allowMultipleDefinition)
      (*duplicates).push({&file, file.firstGlobal + i});
  }
}

// Returns whether a second definition of the symbol is no error: both are absolute and have the same value.
static bool mayRepeat(Ctx &ctx, u32 id, const ObjFile &file, const ElfSym &second) {
  const bool areAbsolute = !ctx.symSec[id] && file.secOf(second) == noSec;
  return areAbsolute && second.value && elfSym(ctx, id).value == second.value;
}

void yauld::bindSymbols(Ctx &ctx) {
  Binder binder{ctx, {}, {}, {}, {}, {}};
  parallelFor(ctx, ctx.liveObjs.size, [&](size_t pos) { binder.bindFile(pos); });

  // The messages need the sections of all symbols. They come after those of bindFile().
  binder.duplicates.each([&](Vec<Binder::Duplicate> &list) {
    for (const Binder::Duplicate &duplicate : list) {
      ObjFile &file = *duplicate.file;
      const u32 globalIndex = duplicate.sym - file.firstGlobal;
      const u32 id = file.symId[globalIndex];
      const DiagKey key{2ull << 32 | file.pos, globalIndex};
      if (!mayRepeat(ctx, id, file, file.syms[duplicate.sym]) && isWanted(ctx, key))
        diag(ctx, key, duplicateSymbol(ctx, id, file, duplicate.sym));
    }
  });
  checkErrors(ctx);

  binder.unterminated.each([&](Vec<const Merge *> &list) {
    for (const Merge *merge : list) {
      ObjFile &file = *ctx.objs[merge->sec->file];
      diag(ctx, {file.pos, file.indexOf(merge->sec)}, file.place(merge->sec) + ": string is not null terminated");
    }
  });
  reportDiags(ctx);

  binder.nonPrevailing.each([&](Vec<u32> &list) {
    for (u32 id : list) {
      ctx.symState[id] = (ctx.symState[id] & ~KindMask) | KUndef;
      traceSymbol(ctx, id, ctx.symState[id], ctx.symDef[id].file, "reference to");
    }
  });

  declareSymbols(ctx);
  if (!ctx.arg.relocatable)
    addSymbolsOfLinker(ctx);
  assignVersions(ctx);
  reportExtractions(ctx);
  checkErrors(ctx);
  redirectSymbols(ctx);
  if (!ctx.commons.empty())
    addCommonSections(ctx);
}

// Marking

// Makes a section live. Puts it on the stack if it refers to anything.
static inline void markSection(ObjFile &file, u32 secIndex, Vec<Sec *> &stack) {
  // Load first: most references are to sections that are live, and an exchange is slow.
  atomic<u8> &state = file.state[secIndex];
  if (state.load(relaxed) || state.exchange(Live, relaxed))
    return;
  const Sec &sec = file.secs[secIndex];
  if (!(sec.flags & (SPieces | SEh)) && (sec.numRel || sec.group || sec.flags & SHasDependents))
    stack.push(&file.secs[secIndex]);
}

// Marks a section and, if it is a merge section, the piece at the offset. bySection: the reference is through a section
// symbol. Returns false if the offset is in no piece: then the reference keeps nothing.
static inline bool markTarget(ObjFile &file, u32 secIndex, u64 offset, bool bySection, Vec<Sec *> &stack) {
  const Sec &sec = file.secs[secIndex];
  if (sec.flags & SPieces) {
    const Merge &merge = file.merges[sec.relOff];
    if ((bySection && offset >= sec.size) || !merge.numPieces)
      return false;
    atomic<u32> &hash = merge.hash[pieceAt(merge, offset)];
    if (!(hash.load(relaxed) & 1))
      hash.fetch_or(1, relaxed);
  }
  markSection(file, secIndex, stack);
  return true;
}

// Marks what a global symbol stands for, unless another reference has done so.
[[gnu::noinline]] static void firstReference(Ctx &ctx, u32 id, Vec<Sec *> &stack) {
  if (ctx.symFlags[id].fetch_or(Marked, relaxed) & Marked)
    return;
  if (Sec *sec = ctx.symSec[id]) {
    ObjFile &file = *ctx.objs[sec->file];
    const u64 offset = sec->flags & SPieces ? elfSym(ctx, id).value : 0;
    markTarget(file, file.indexOf(sec), offset, /*bySection=*/false, stack);
    return;
  }

  if (kindOf(ctx, id) == KShared && !(ctx.symState[id] & Weak))
    dsoOf(ctx, id).needed.store(true, relaxed);

  // An undefined __start_ or __stop_ symbol keeps the sections of its name.
  if (likely(ctx.startStop.empty()) || kindOf(ctx, id) == KDefined)
    return;
  auto it = ctx.startStop.find(id);
  if (it == ctx.startStop.end())
    return;
  for (Sec *sec : it->second) {
    ObjFile &file = *ctx.objs[sec->file];
    markSection(file, file.indexOf(sec), stack);
  }
}

// Returns the sections that live and die with this one.
std::span<Dependent> yauld::dependentsOf(ObjFile &file, u32 secIndex) {
  auto [begin, end] = std::equal_range(file.dependents.begin(), file.dependents.end(), Dependent{secIndex, 0},
                                       [](Dependent a, Dependent b) { return a.on < b.on; });
  return {begin, end};
}

// Adds a flag to a symbol whose flags were `flags` a moment ago.
static inline void need(Ctx &ctx, u32 id, u16 flags, u16 flag) {
  if (!(flags & flag))
    ctx.symFlags[id].fetch_or(flag, relaxed);
}

// Marks what the relocation refers to.
[[gnu::always_inline]] static inline void follow(Ctx &ctx, ObjFile &file, const Rela &rel, bool fromFde,
                                                 Vec<Sec *> &stack) {
  if (rel.sym >= file.numSyms)
    fatal(ctx, file.name() + ": invalid symbol index");

  if (rel.sym >= file.firstGlobal) {
    const u32 id = file.symId[rel.sym - file.firstGlobal];
    const Sec *sec = ctx.symSec[id];
    if (!fromFde || !sec) {
      firstReference(ctx, id, stack);
      return;
    }
    if (isKeptByCode(*sec))
      return;
    ObjFile &target = *ctx.objs[sec->file];
    markTarget(target, target.indexOf(sec), elfSym(ctx, id).value, /*bySection=*/false, stack);
    return;
  }

  const ElfSym &sym = file.syms[rel.sym];
  const u32 secIndex = file.secOf(sym);
  const bool bySection = sym.type() == STT_SECTION;
  const u64 offset = sym.value + (bySection ? rel.addend : 0);
  if (secIndex >= firstSec && !(fromFde && isKeptByCode(file.secs[secIndex])))
    markTarget(file, secIndex, offset, bySection, stack);
}

// For sections whose references need no GOT or PLT entries, without SHF_ALLOC or with -r, and sections with dependents.
// Returns whether the relocations are left to scan().
[[gnu::noinline]] static bool followUnusual(Ctx &ctx, ObjFile &file, const Sec *sec, Vec<Sec *> &stack) {
  if (sec->flags & SHasDependents)
    for (Dependent dependent : dependentsOf(file, file.indexOf(sec)))
      markSection(file, dependent.sec, stack);
  if (sec->flags & SAlloc && !ctx.arg.relocatable)
    return true;
  for (const Rela &rel : std::span(file.rels(sec), sec->numRel))
    follow(ctx, file, rel, /*fromFde=*/false, stack);
  return false;
}

// The hottest loop of a link: follows the relocations of a live section, and notes what they need as far as this is
// clear from a glance. Otherwise tags the section for scanExact().
template <class Scan, bool Gc, bool Pic> static void scan(Ctx &ctx, Sec *sec, Vec<Sec *> &stack) {
  ObjFile &file = *ctx.objs[sec->file];
  if (Gc && sec->group)
    markSection(file, sec->group, stack);
  if (Gc && unlikely((sec->flags & (SAlloc | SHasDependents)) != SAlloc) && !followUnusual(ctx, file, sec, stack))
    return;

  const Rela *rel = file.rels(sec), *end = rel + sec->numRel;
  const u8 *data = file.data + sec->off;
  const u32 firstGlobal = file.firstGlobal;
  // Relocations up to this class need nothing if the symbol is in the output.
  constexpr RelClass lastTrivial = Pic ? CPlt : CWord;
  bool isTagged = ctx.arg.tagAll;
  bool hasRelative = false;
  u64 farAddends = 0; // has a bit above the lower ones if an addend is far
  for (; rel != end; ++rel) {
    if constexpr (Scan::usesThunks)
      farAddends |= u64(rel->addend) + farAddend;
    const RelClass cls = rel->type < Scan::classes.size() ? Scan::classes[rel->type] : CUnknown;
    if (cls == CNone || (Scan::hasRelaxRel && cls == CRelax)) {
      if (Gc)
        follow(ctx, file, *rel, /*fromFde=*/false, stack);
      else if (rel->sym >= file.numSyms)
        fatal(ctx, file.name() + ": invalid symbol index");
      continue;
    }
    auto relaxesGot = [&] {
      return ctx.arg.relax && rel->offset < sec->size && Scan::relaxesGot(Pic, data + rel->offset, *rel);
    };
    // A read-only section cannot have a relative relocation.
    const bool wordFits = !Pic || sec->flags & SWrite;

    // Each case that is clear ends in `continue`.
    if (rel->sym >= firstGlobal) {
      if (unlikely(rel->sym >= file.numSyms))
        fatal(ctx, file.name() + ": invalid symbol index");
      const u32 id = file.symId[rel->sym - firstGlobal];
      const u16 flags = ctx.symFlags[id].load(relaxed);
      if (Gc && !(flags & Marked))
        firstReference(ctx, id, stack);

      if (likely(flags & Plain)) {
        if (cls <= lastTrivial)
          continue;
        if (cls == CWord) {
          if (wordFits) {
            hasRelative = Pic;
            continue;
          }
        } else if (cls == CGotRelaxed || cls == CGot) {
          if (cls == CGotRelaxed && relaxesGot())
            setFlag(ctx.gotRelaxed);
          else if (ctx.arg.icf)
            isTagged = true; // An equal section may load the address of another, equal function.
          else
            need(ctx, id, flags, NeedGot);
          continue;
        }
      } else if (flags & Preempt) {
        if (cls == CPlt || cls == CGotRelaxed || cls == CGot) {
          need(ctx, id, flags, cls == CPlt ? NeedPlt : NeedGot);
          continue;
        }
      }
    } else {
      const ElfSym &sym = file.syms[rel->sym];
      if constexpr (Scan::usesThunks)
        farAddends |= sym.value + farAddend;
      const u32 target = file.secOf(sym);
      if (target >= firstSec) {
        const u8 state = file.state[target].load(relaxed);
        bool isInPiece = true;
        if (Gc && (!state || file.secs[target].flags & SPieces)) {
          const bool bySection = sym.type() == STT_SECTION;
          isInPiece = markTarget(file, target, sym.value + (bySection ? rel->addend : 0), bySection, stack);
        }
        // This excludes STT_GNU_IFUNC, too.
        const bool isOrdinary = sym.type() < STT_TLS;
        if (isInPiece && !(state & Discarded) && isOrdinary) {
          if (cls <= lastTrivial)
            continue;
          if (cls == CWord) {
            if (wordFits) {
              hasRelative = Pic;
              continue;
            }
          } else if (cls == CGotRelaxed && relaxesGot()) {
            setFlag(ctx.gotRelaxed);
            continue;
          }
        }
      }
    }

    isTagged = true;
    // The call to __tls_get_addr disappears, but it is a reference.
    if ((cls == CTlsGd || cls == CTlsLd) && rel + 1 != end) {
      ++rel;
      if (Gc && rel->sym >= firstGlobal && rel->sym < file.numSyms)
        firstReference(ctx, file.symId[rel->sym - firstGlobal], stack);
    }
  }

  // scanExact() finds relative relocations in tagged sections again.
  if (isTagged || farAddends >= 2 * farAddend)
    (*ctx.tagged).push(sec);
  else if (hasRelative)
    (*ctx.relative).push(sec);
}

// Marks the sections of a file that are kept without a reference, and what its .eh_frame sections refer to.
static void markRoots(Ctx &ctx, ObjFile &file, Vec<Sec *> &stack) {
  for (u32 i = firstSec; i < file.numSecs; ++i) {
    Sec &sec = file.secs[i];
    if (!(sec.flags & (SAlloc | SRetain | SLinkOrder)) && !sec.group) {
      if (unlikely(file.state[i].load(relaxed) & Discarded) || sec.isRelocs())
        continue;
      // Sections that are not allocated, such as debug sections, are live. They keep nothing that they refer to.
      file.state[i].store(Live, relaxed);
      if (likely(!(sec.flags & SHasDependents)) || sec.osec == OStripped)
        continue;
      for (Dependent dependent : dependentsOf(file, i)) {
        atomic<u8> &state = file.state[dependent.sec];
        if (state.load(relaxed) || state.exchange(Live, relaxed))
          continue;
        // A scan would keep what the section refers to, so leave it to scanExact().
        if (file.secs[dependent.sec].flags & SAlloc)
          (*ctx.tagged).push(&file.secs[dependent.sec]);
      }
    } else if (sec.flags & (SRoot | SEh)) {
      if (sec.flags & SPieces && sec.flags & SRoot)
        markTarget(file, i, 0, /*bySection=*/false, stack);
      markSection(file, i, stack);
    }
  }

  for (EhSec &eh : file.ehs) {
    const Rela *rels = file.rels(eh.sec);
    // The first relocation of a CIE refers to the personality routine.
    for (EhPiece &cie : eh.cies)
      if (cie.rel != noRel)
        follow(ctx, file, rels[cie.rel], /*fromFde=*/false, stack);
    for (EhPiece &fde : eh.fdes) {
      if (fde.rel == noRel)
        continue;
      for (u32 i = fde.rel; i < eh.sec->numRel && rels[i].offset < fde.off + fde.size; ++i)
        follow(ctx, file, rels[i], /*fromFde=*/true, stack);
    }
  }
}

namespace {
// The parallel walk of --gc-sections. Each thread has a stack of sections, and shares some if others have run out.
struct Marker {
  Ctx &ctx;
  Vec<Sec *> roots;

  // Work that threads give away. The mutex guards it.
  Mutex shareMutex;
  Vec<Sec *> shared;
  atomic<u32> numShared{0};
  // The number of threads that have work, and of those that wait for some.
  atomic<u32> numActive{0}, numWaiting{0};

  template <class Scan, bool Pic> void run();
};
} // namespace

template <class Scan, bool Pic> void Marker::run() {
  constexpr u32 minStackToShare = 32;
  atomic<u32> next{0};
  parallelRun(ctx, [&] {
    Vec<Sec *> stack = threadId ? Vec<Sec *>{} : roots;
    auto drain = [&] {
      while (stack.size) {
        scan<Scan, true, Pic>(ctx, stack.pop(), stack);
        if (stack.size <= minStackToShare || !numWaiting.load(relaxed) || numShared.load(relaxed))
          continue;
        // Give away the older half, which tends to lead to more work.
        const u32 half = stack.size / 2;
        shareMutex.lock();
        for (u32 i = 0; i < half; ++i)
          shared.push(stack[i]);
        numShared.store(shared.size, relaxed);
        shareMutex.unlock();
        memmove(stack.data, stack.data + half, (stack.size - half) * sizeof(Sec *));
        stack.size -= half;
      }
    };

    numActive.fetch_add(1);
    drain();
    for (u32 i; (i = next.fetch_add(1)) <= ctx.liveObjs.size;) {
      if (!i) {
        writeDependencyFile(ctx);
        continue;
      }
      markRoots(ctx, *ctx.liveObjs[i - 1], stack);
      drain();
    }
    numActive.fetch_sub(1);

    numWaiting.fetch_add(1);
    bool isDone = false;
    while (!isDone) {
      spinUntil([&] { return numShared.load(relaxed) || !numActive.load(); });
      shareMutex.lock();
      // A thread that is active may still give work away. Once all roots are taken, numActive only rises under the
      // lock.
      isDone = !shared.size && !numActive.load();
      for (u32 numToTake = std::max(1u, shared.size / 4); numToTake && shared.size; --numToTake)
        stack.push(shared.pop());
      numShared.store(shared.size, relaxed);
      if (stack.size)
        numActive.fetch_add(1);
      shareMutex.unlock();

      if (stack.size) {
        numWaiting.fetch_sub(1);
        drain();
        numActive.fetch_sub(1);
        numWaiting.fetch_add(1);
      }
    }
  });
}

// Without --gc-sections, all sections are live that have not been discarded.
template <class Scan, bool Pic> static void markAll(Ctx &ctx) {
  const bool relocatable = ctx.arg.relocatable;
  parallelFor(ctx, ctx.liveObjs.size + 1, [&](size_t i) {
    if (!i) {
      writeDependencyFile(ctx);
      return;
    }
    ObjFile &file = *ctx.liveObjs[i - 1];
    Vec<Sec *> stack; // stays empty
    for (u32 secIndex = firstSec; secIndex < file.numSecs; ++secIndex) {
      if (file.state[secIndex].load(relaxed) & Discarded)
        continue;
      file.state[secIndex].store(Live, relaxed);
      Sec &sec = file.secs[secIndex];
      if (sec.numRel && (sec.flags & (SAlloc | SEh)) == SAlloc && !relocatable)
        scan<Scan, false, Pic>(ctx, &sec, stack);
    }
  });
}

// Appends the lists of all threads to `to`.
template <class T> static void gather(PerThread<Vec<T>> &from, Vec<T> &to) {
  from.each([&](Vec<T> &list) {
    to.reserve(to.size + list.size);
    for (T &element : list)
      to.push(element);
  });
}

// lld: computeIsPreemptible, for an exported definition with default visibility in a shared library
static bool isInterposable(Ctx &ctx, u32 id) {
  const bool isWeak = ctx.symState[id] & Weak;
  auto isFunction = [&] { return typeOf(ctx, id) == STT_FUNC; }; // not an ifunc
  if (ctx.symState[id] & InDynamicList)
    return true;
  switch (ctx.arg.symbolicList ? Config::All : ctx.arg.symbolic) {
  case Config::None:
    return true;
  case Config::NonWeakFunctions:
    return isWeak || !isFunction();
  case Config::Functions:
    return !isFunction();
  case Config::NonWeak:
    return isWeak;
  case Config::All:
    return false;
  }
}

// lld: markUsedSymbols. Relocations in the output keep the local symbols that --discard-* and others would remove, and
// the undefined ones that only sections without SHF_ALLOC refer to. --retain-symbols-file would remove any global
// symbol.
static void keepUsedSymbols(Ctx &ctx) {
  parallelFor(ctx, ctx.liveObjs.size, [&](size_t pos) {
    ObjFile &file = *ctx.liveObjs[pos];
    for (u32 i = firstSec; i < file.numSecs; ++i) {
      const Sec &sec = file.secs[i];
      if (!(file.state[i].load(relaxed) & Live) || sec.flags & SPieces || sec.osec == OStripped)
        continue;

      const bool isUnscanned = !(sec.flags & (SAlloc | SLinkOrder)) && ctx.arg.discard != Config::DiscardNone;
      const bool marksGlobals = isUnscanned || ctx.retainedSymbols;
      for (const Rela &rel : std::span(file.rels(&sec), sec.numRel)) {
        if (rel.sym >= file.firstGlobal) {
          if (marksGlobals && rel.sym < file.numSyms)
            ctx.symFlags[file.symId[rel.sym - file.firstGlobal]].fetch_or(Marked, relaxed);
          continue;
        }

        const ElfSym &sym = file.syms[rel.sym];
        u16 &nameLen = file.localLen[rel.sym];
        if (nameLen != noName || sym.type() == STT_SECTION || sym.shndx == SHN_UNDEF)
          continue;
        nameLen = std::min<size_t>(strlen(file.strtab + sym.name), noName);
        if (nameLen == noName)
          unsupported(ctx, file.name() + ": a symbol name longer than 65534 bytes");
      }
    }
  });
}

// Decides which symbols are exported and preemptible, and creates the __start_ and __stop_ entries of Ctx::startStop.
void yauld::markLive(Ctx &ctx) {
  ctx.hasDynsym = ctx.liveDsos.size || ctx.arg.pic;
  ctx.arg.exportDynamic &= ctx.hasDynsym;
  const bool isUndefinedDynamic =
      ctx.arg.zDynamicUndefined < 0 ? ctx.liveDsos.size || ctx.arg.shared : ctx.arg.zDynamicUndefined;
  ctx.dynamicUndefined = ctx.hasDynsym && isUndefinedDynamic;

  // Whether the dynamic linker may find a definition of a symbol that no object defines.
  auto mayBeDynamic = [&](u32 id, u32 state) {
    if ((state & KindMask) == KShared)
      return true;
    // An undefined foo@v is an error.
    if (state & Versioned || !ctx.dynamicUndefined)
      return false;
    if (!(state & Weak) && ctx.arg.unresolved != Unresolved::Ignore)
      return false;
    // addSymbolsOfSections() may define one of these.
    const string_view name = symName(ctx, id);
    return !name.starts_with("__") && name != "_DYNAMIC";
  };

  PerThread<Vec<u32>> exported;
  parallelForSymbols(ctx, [&](u32 id) {
    u32 state = ctx.symState[id];
    const u32 kind = state & KindMask;
    if (kind == KShared && !ctx.arg.gcSections && state & UsedInObj && !(state & Weak))
      setFlag(dsoOf(ctx, id).needed);
    if (isLocalized(state))
      ctx.symState[id] = state &= ~Exported;
    else if (kind == KDefined && ctx.arg.exportDynamic && state & UsedInObj)
      ctx.symState[id] = state |= Exported;

    const bool hasDefaultVisibility = !(state & VisMask);
    if (kind == KDefined) {
      if (!(state & Exported))
        return;
      if (ctx.arg.gcSections)
        (*exported).push(id);
      if (ctx.arg.shared && hasDefaultVisibility && isInterposable(ctx, id))
        ctx.symFlags[id].store(Preempt, relaxed);
    } else if (hasDefaultVisibility && mayBeDynamic(id, state)) {
      ctx.symFlags[id].store(Preempt, relaxed);
    }
  });

  if (ctx.arg.gcSections) {
    Marker marker{ctx, {}, {}, {}};
    auto addRoot = [&](u32 id) {
      Sec *sec = id ? ctx.symSec[id] : nullptr;
      if (!sec)
        return;
      ObjFile &file = *ctx.objs[sec->file];
      const u64 offset = sec->flags & SPieces ? elfSym(ctx, id).value : 0;
      markTarget(file, file.indexOf(sec), offset, /*bySection=*/false, marker.roots);
    };
    exported.each([&](Vec<u32> &list) {
      for (u32 id : list)
        addRoot(id);
    });
    for (const string *name : {&ctx.arg.entry, &ctx.arg.init, &ctx.arg.fini})
      addRoot(findSymbol(ctx, *name));
    for (const string &name : ctx.arg.undefined)
      addRoot(findSymbol(ctx, name));
    for (string_view name : ctx.script->referencedSymbols)
      addRoot(findSymbol(ctx, name));

    // A reference to __start_foo or __stop_foo keeps the sections foo.
    for (u32 pos = 0; ctx.hasStartStop && pos < ctx.liveObjs.size; ++pos) {
      ObjFile &file = *ctx.liveObjs[pos];
      for (u32 secIndex : file.startStop) {
        Sec *sec = &file.secs[secIndex];
        if (sec->flags & (SRoot | SLinkOrder))
          continue;
        for (const char *prefix : {"__start_", "__stop_"})
          if (u32 id = findSymbol(ctx, prefix + file.secName(sec)))
            ctx.startStop[id].push(sec);
      }
    }

    withScan(*ctx.arch, [&]<class Scan>(Scan) {
      if (ctx.arg.pic)
        marker.run<Scan, true>();
      else
        marker.run<Scan, false>();
    });
  } else {
    withScan(*ctx.arch, [&]<class Scan>(Scan) {
      if (ctx.arg.pic)
        markAll<Scan, true>(ctx);
      else
        markAll<Scan, false>(ctx);
    });
  }
  reportDiags(ctx);
  if (ctx.arg.copyRelocs)
    keepUsedSymbols(ctx);
}

// --print-gc-sections
void yauld::printGcSections(Ctx &ctx) {
  FILE *out = openReport(ctx, ctx.arg.printGcSections, "cannot open --print-gc-sections= file ");
  if (!out)
    return;
  for (u32 i = 0; i < ctx.commonSyms.size; ++i)
    if (!ctx.commonFile->state[firstSec + i].load(relaxed))
      fprintf(out, "removing unused section %s:(COMMON)\n", fileOf(ctx, ctx.commonSyms[i]).c_str());
  for (ObjFile *file : ctx.liveObjs)
    for (u32 h = 1; h < file->numShdrs; ++h) {
      const u32 secIndex = file->secIdx[h];
      if (secIndex < firstSec || file->state[secIndex].load(relaxed) || file->secs[secIndex].osec == OStripped)
        continue;
      fprintf(out, "removing unused section %s:(%s)\n", file->name().c_str(), file->shstrtab + file->shdrs[h].name);
    }
  closeReport(ctx, out, ctx.arg.printGcSections);
}

// Exact scan

// symFlags answers for most symbols.
Target yauld::targetOf(Ctx &ctx, u32 id) {
  Target target{};
  target.id = id;
  const u16 flags = ctx.symFlags[id].load(relaxed);
  if (flags & Plain)
    return target;

  const u32 kind = kindOf(ctx, id);
  const u32 type = typeOf(ctx, id);
  target.preempt = flags & Preempt;
  target.undef = kind != KDefined && kind != KShared;
  target.tls = type == STT_TLS;
  auto isAbsolute = [&] {
    if (kind != KDefined || isOfDso(ctx, id))
      return false;
    const SymDef def = ctx.symDef[id];
    return def.file ? !ctx.symSec[id] : ctx.linkerSyms[def.sym].isAbsolute;
  };
  target.absolute = target.undef || isAbsolute();
  target.ifunc = type == STT_GNU_IFUNC && !target.preempt && !target.undef;
  return target;
}

// symIndex: of a symbol in the symbol table of the file, local or global.
Target yauld::targetOf(Ctx &ctx, const ObjFile &file, u32 symIndex) {
  if (symIndex >= file.firstGlobal)
    return targetOf(ctx, file.symId[symIndex - file.firstGlobal]);

  Target target{};
  const ElfSym &sym = file.syms[symIndex];
  const u32 secIndex = file.secOf(sym);
  const bool isLive = file.state[secIndex].load(relaxed) & Live;
  target.undef = sym.shndx == SHN_UNDEF || (secIndex != noSec && !isLive);
  target.absolute = secIndex < firstSec || target.undef;
  target.tls = sym.type() == STT_TLS;
  target.ifunc = sym.type() == STT_GNU_IFUNC;
  return target;
}

namespace {
// Makes all decisions that the loop in scan() leaves open, and reports errors. (lld: RelocScan)
struct ExactScanner {
  Ctx &ctx;
  PerThread<Vec<UndefRef>> undefRefs;
  PerThread<Vec<DynReloc>> dynRelocs;
  PerThread<Vec<LocalNeed>> localNeeds;

  // Scans the relocations [first, last) of a section.
  void scanRange(Sec *sec, u32 first, u32 last);
  void scanEhFrames(ObjFile &file);
};
} // namespace

// Whether a branch may go to an address that is not in an output section. Binder has seen the values of global symbols.
static bool leavesSections(Ctx &ctx, const ObjFile &file, const Rela &rel, const Target &target) {
  if (u64(rel.addend) + farAddend >= 2 * farAddend)
    return true;
  if (target.preempt || target.undef)
    return false;
  if (target.absolute || target.tls)
    return true;
  if (target.id)
    return !ctx.symDef[target.id].file; // The linker or a script defines it.
  const ElfSym &sym = file.syms[rel.sym];
  return sym.value > file.secs[file.secOf(sym)].size;
}

void ExactScanner::scanRange(Sec *sec, u32 first, u32 last) {
  ObjFile &file = *ctx.objs[sec->file];
  const bool pic = ctx.arg.pic;
  const bool shared = ctx.arg.shared;
  bool hasRelative = false;
  const Rela *rels = file.rels(sec);
  for (u32 i = first; i < last; ++i) {
    const Rela &rel = rels[i];
    RelClass cls = ctx.arch->classOf(rel.type);
    if (rel.sym >= file.numSyms)
      fatal(ctx, file.name() + ": invalid symbol index");
    if (cls == CNone)
      continue;

    const DiagKey key = scanKey(file, sec, i);
    // An invalid relocation has no effect: with --noinhibit-exec, errors are warnings, and others go to the map.
    auto ignore = [&] {
      if (!ctx.arg.copyRelocs)
        overwrite(&rel.type, 0u);
      else if (ctx.e.noinhibitExec)
        unsupported(ctx, "--noinhibit-exec for an invalid relocation with --emit-relocs");
    };
    if (cls == CUnsupported)
      unsupported(ctx, locationOf(ctx, file, sec, rel.offset) + ": relocation " + ctx.arch->relocName(rel.type));
    if (cls == CRelax)
      continue;
    if (cls == CUnknown || cls == CTlsDebug) {
      // lld does not find the place in a synthetic section, or past the end of a section.
      const bool hasPlace = !(sec->flags & (SEh | SPieces)) && rel.offset < sec->size;
      const string place = hasPlace ? locationOf(ctx, file, sec, rel.offset) + ": " : "";
      diag(ctx, key,
           place + "unknown relocation (" + std::to_string(rel.type) + ") against symbol " +
               symbolName(ctx, file, rel.sym));
      ignore();
      continue;
    }

    const Target target = targetOf(ctx, file, rel.sym);
    auto need = [&](u16 flags) {
      if (target.id)
        ctx.symFlags[target.id].fetch_or(flags, relaxed);
      else
        (*localNeeds).push({{file.pos, rel.sym}, flags, {}});
    };

    // Parts of messages
    auto relocName = [&] { return ctx.arch->relocName(rel.type); };
    auto describeSymbol = [&] {
      const string name = symbolName(ctx, file, rel.sym);
      return name.empty() ? "local symbol" : "symbol '" + name + "'";
    };
    auto where = [&] {
      const string definedIn = target.id ? fileOf(ctx, target.id) : file.name();
      return "\n>>> defined in " + definedIn + referencedBy(ctx, file, sec, rel.offset, rawName(ctx, file, rel.sym));
    };
    auto needPic = [&] {
      if (!isWanted(ctx, key))
        return;
      diag(ctx, key,
           "relocation " + relocName() + " cannot be used against " + describeSymbol() + "; recompile with -fPIC" +
               where());
      ignore();
    };

    if (target.undef && rel.sym) {
      const Unresolved policy = policyFor(ctx, target.id);
      if (policy != Unresolved::Ignore)
        (*undefRefs).push({key, rel.sym, &file, sec, rel.offset});
      if (policy == Unresolved::Error)
        continue;
    }
    if (rel.offset >= sec->size)
      unsupported(ctx, locationOf(ctx, file, sec, rel.offset) + ": a relocation past the end of the section");

    // Relocations relative to _GLOBAL_OFFSET_TABLE_ need the same as others, except for the base.
    if (cls >= CGotBasePc) {
      setFlag(ctx.needsGotBase);
      if (cls == CGotBasePc)
        continue;
      if (cls == CGotBaseRel)
        cls = CPc;
      else
        cls = cls == CGotBaseGot ? CGot : CPlt;
    }

    // The code of an executable may refer to a symbol of a shared library as if it were its own. Then the output has a
    // copy of a variable, or the address of a function is that of its PLT entry.
    auto needAddress = [&] {
      const u32 type = typeOf(ctx, target.id);
      const bool isBaseIndependent = cls == CPc || cls == CLow || cls == CSize || cls == CUlebSet || cls == CUlebSub;
      if (target.undef || shared || (pic && !isBaseIndependent)) {
        needPic();
        return;
      }
      const bool isProtected = (elfSym(ctx, target.id).other & 3) == STV_PROTECTED;
      const bool isIgnored =
          (type == STT_FUNC && ctx.arg.ignoreFunctionAddress) || (type == STT_OBJECT && ctx.arg.ignoreDataAddress);
      if (isProtected && !isIgnored) {
        diag(ctx, key, "cannot preempt symbol: " + symbolName(ctx, file, rel.sym) + where());
        ignore();
        return;
      }
      if (type != STT_OBJECT && type != STT_FUNC && type != STT_GNU_IFUNC) {
        needPic();
        return;
      }
      if (type == STT_OBJECT && !ctx.arg.zCopyreloc)
        diag(ctx, key,
             "unresolvable relocation " + relocName() + " against symbol '" + symbolName(ctx, file, rel.sym) +
                 "'; recompile with -fPIC or remove '-z nocopyreloc'" + where());
      need(type == STT_OBJECT ? NeedCopy : NeedAddress | NeedPlt);
      setFlag(ctx.definesShared);
    };
    auto needGot = [&](GotUse use) {
      const bool isMismatch = use == GotAddress ? target.tls : !target.tls && !target.undef;
      if (isMismatch)
        unsupported(ctx, relocName() + " against " + (target.tls ? "TLS " : "") + describeSymbol());
      need(NeedGot << use);
    };

    // Without a PLT entry, the result is the address of the symbol.
    if (cls == CPltAddress) {
      cls = CPlt;
      if (target.preempt)
        need(NeedLanding);
    }

    if (cls == CPlt && ctx.arch->thunkSpacing && leavesSections(ctx, file, rel, target))
      setFlag(ctx.hasFarBranch);

    // The dynamic linker applies the relocation as it is, and the writer ignores it.
    auto isIfunc = [&] {
      if (!target.id)
        return file.syms[rel.sym].type() == STT_GNU_IFUNC;
      return kindOf(ctx, target.id) != KShared && typeOf(ctx, target.id) == STT_GNU_IFUNC;
    };
    if (unlikely(ctx.arg.zIfuncNoplt) && isIfunc()) {
      (*dynRelocs).push({target.id, rel.type, sec, rel.offset, rel.addend});
      overwrite(&rel.type, 0u);
      continue;
    }
    if (target.ifunc && cls == CPlt) {
      need(NeedPlt);
      continue;
    }
    if (target.ifunc && (cls <= CPc || cls == CAbs || cls == CWord || cls == CSize))
      need(NeedAddress);

    switch (cls) {
    case CLow:
    case CUlebSet:
    case CUlebSub:
      if (target.preempt && (pic || !target.undef))
        needAddress();
      break;
    case CPc:
    case CPlt:
      if (target.tls && !pic)
        unsupported(ctx, relocName() + " against TLS " + describeSymbol() + where());
      if (target.preempt) {
        if (cls == CPlt)
          need(NeedPlt);
        else if (pic || !target.undef)
          needAddress();
      } else if (pic && (target.absolute || target.tls) && !target.undef) {
        // As in lld, the absolute symbols of a linker script are no error.
        const bool isOfScript = target.id && !ctx.symDef[target.id].file;
        if (!isOfScript)
          diag(ctx, key,
               "relocation " + relocName() + " cannot refer to absolute symbol: " + symbolName(ctx, file, rel.sym) +
                   where());
      }
      break;
    case CAbs:
      if (target.preempt) {
        if (pic || !target.undef)
          needAddress();
      } else if (pic && !target.absolute && !target.tls) {
        needPic();
      }
      break;
    case CWord: {
      const bool isConstant = target.preempt ? !pic && target.undef : !pic || !target.inImage();
      if (isConstant)
        break;
      if (sec->flags & SEh && sec->flags & SWrite)
        unsupported(ctx, "a dynamic relocation in .eh_frame" + where());
      if (!mayHaveDynRel(ctx, *sec)) {
        if (target.preempt)
          needAddress();
        else
          needPic();
      } else if (target.preempt) {
        (*dynRelocs).push({target.id, ctx.arch->symbolicRel, sec, rel.offset, rel.addend});
      } else {
        hasRelative = true;
      }
      break;
    }
    case CGotRelaxed:
      if (target.inImage() && !target.ifunc && ctx.arg.relax &&
          ctx.arch->relaxesGot(pic, file.data + sec->off + rel.offset, rel)) {
        setFlag(ctx.gotRelaxed);
        break;
      }
      [[fallthrough]];
    case CGot:
      needGot(GotAddress);
      break;
    case CTlsLe:
      if (shared) {
        diag(ctx, key,
             "relocation " + relocName() + " against " + symbolName(ctx, file, rel.sym) +
                 " cannot be used with -shared" + where());
        ignore();
        break;
      }
      if (target.preempt && (pic || !target.undef))
        needPic();
      break;
    case CTlsOff:
      if (target.preempt && !shared)
        unsupported(ctx, relocName() + " against preemptible " + describeSymbol());
      break;
    case CTlsIe:
      if (target.preempt || shared)
        needGot(GotTlsIe);
      break;
    case CTlsIeOnly:
      needGot(GotTlsIe);
      break;
    case CTlsGdOnly:
      needGot(GotTlsGd);
      break;
    case CTlsDesc:
    case CTlsGd:
      // An executable uses the initial-exec or the local-exec model instead.
      if (shared)
        needGot(cls == CTlsGd ? GotTlsGd : GotTlsDesc);
      else if (target.preempt)
        needGot(GotTlsIe);
      // Then the call to __tls_get_addr, which is the next relocation, disappears.
      if (cls == CTlsGd && !shared)
        ++i;
      break;
    case CTlsLd:
      if (shared)
        setFlag(ctx.needsTlsLd);
      else
        ++i;
      break;
    case CSize:
      // lld reads a stale field.
      if (target.undef)
        unsupported(ctx, locationOf(ctx, file, sec, rel.offset) + ": the size of an undefined symbol");
      if (target.preempt && mayHaveDynRel(ctx, *sec))
        (*dynRelocs).push({target.id, rel.type, sec, rel.offset, rel.addend});
      else if (target.preempt)
        needAddress();
      break;
    default:
      break;
    }
  }
  if (hasRelative)
    (*ctx.relative).push(sec);
}

// Returns the section of the function that an FDE describes, or null if it is not in the output.
const Sec *yauld::functionOf(Ctx &ctx, const ObjFile &file, const Sec &ehFrame, const EhPiece &fde) {
  if (fde.rel == noRel)
    return nullptr;
  const u32 symIndex = file.rels(&ehFrame)[fde.rel].sym;
  const Sec *function;
  const ObjFile *target = &file;
  if (symIndex < file.firstGlobal) {
    function = &file.secs[file.secOf(file.syms[symIndex])];
  } else {
    if (unlikely(symIndex >= file.numSyms))
      failFile(ctx, file, "invalid symbol index");
    function = ctx.symSec[file.symId[symIndex - file.firstGlobal]];
    if (!function)
      return nullptr;
    target = ctx.objs[function->file];
  }
  const bool isInOutput = (target->stateOf(function) & (Live | Folded)) == Live;
  return isInOutput ? function : nullptr;
}

// Scans the live pieces. Also assigns the offsets of the live FDEs, relative to the first one of the file.
void ExactScanner::scanEhFrames(ObjFile &file) {
  // SECTIONS may discard .eh_frame.
  if (!synSec(ctx, SynEhFrame).type)
    return;
  for (EhSec &eh : file.ehs) {
    if (!(file.stateOf(eh.sec) & Live))
      continue;
    const Rela *rels = file.rels(eh.sec);
    for (u32 i = eh.sec->numRel; i && rels[i - 1].offset >= eh.end; --i)
      if (ctx.arch->classOf(rels[i - 1].type) != CNone)
        diag(ctx, scanKey(file, eh.sec, i - 1), ".eh_frame: relocation is not in any piece");

    // Most relocations are PC-relative, or differences, and refer to a local symbol of a live section. scanRange()
    // would do nothing.
    auto isTrivial = [&](const Rela &rel) {
      const RelClass cls = ctx.arch->classOf(rel.type);
      if ((cls != CPc && cls != CDiff) || rel.sym >= file.firstGlobal || file.syms[rel.sym].type() >= STT_TLS)
        return false;
      const u32 secIndex = file.secOf(file.syms[rel.sym]);
      return secIndex >= firstSec && file.state[secIndex].load(relaxed) & Live;
    };
    auto scanPiece = [&](const EhPiece &piece) {
      for (u32 i = piece.rel; i < eh.sec->numRel && rels[i].offset < piece.off + piece.size; ++i)
        if (!isTrivial(rels[i]))
          scanRange(eh.sec, i, i + 1);
    };

    for (EhPiece &cie : eh.cies)
      if (cie.rel != noRel && cie.out != dead)
        scanPiece(cie);
    for (EhPiece &fde : eh.fdes) {
      if (!functionOf(ctx, file, *eh.sec, fde))
        continue;
      scanPiece(fde);
      fde.out = file.ehSize;
      file.ehSize += fde.size;
      ++file.numFdes;
    }
  }
}

void yauld::scanExact(Ctx &ctx) {
  if (ctx.arg.relocatable)
    return;

  // Sections or symbols have changed since the scan, so look at every live section again.
  if (ctx.rescan) {
    ctx.tagged.each([](Vec<Sec *> &list) { list.size = 0; });
    for (ObjFile *file : ctx.liveObjs)
      for (u32 i = firstSec; i < file->numSecs; ++i) {
        const Sec &sec = file->secs[i];
        const bool isLive = file->state[i].load(relaxed) & Live;
        if (isLive && sec.numRel && (sec.flags & (SAlloc | SEh)) == SAlloc)
          (*ctx.tagged).push(&file->secs[i]);
      }
  }
  // Forget what the fast loop has found. --tag-all-sections checks that loop: the output must not change.
  if (ctx.arg.tagAll || ctx.rescan) {
    for (u32 id : ctx.symVector)
      ctx.symFlags[id].fetch_and(~NeedMask, relaxed);
    ctx.relative.each([](Vec<Sec *> &list) { list.size = 0; });
    ctx.gotRelaxed = false;
  }

  Vec<Sec *> tagged;
  gather(ctx.tagged, tagged);
  ExactScanner scanner{ctx, {}, {}, {}};
  parallelFor(ctx, tagged.size, [&](size_t i) { scanner.scanRange(tagged[i], 0, tagged[i]->numRel); }, 16);
  parallelFor(ctx, ctx.liveObjs.size, [&](size_t pos) { scanner.scanEhFrames(*ctx.liveObjs[pos]); }, 16);
  gather(ctx.relative, ctx.relativeSections);
  gather(scanner.dynRelocs, ctx.dynRelocs);
  if (ctx.arg.zIfuncNoplt)
    for (const DynReloc &rel : ctx.dynRelocs)
      ctx.symState[rel.sym] |= Exported;

  // Merge the needs of each local symbol.
  Vec<LocalNeed> localNeeds;
  gather(scanner.localNeeds, localNeeds);
  std::sort(localNeeds.begin(), localNeeds.end(),
            [](const LocalNeed &a, const LocalNeed &b) { return a.local < b.local; });
  for (const LocalNeed &need : localNeeds) {
    if (ctx.localNeeds.empty() || ctx.localNeeds.back().local != need.local)
      ctx.localNeeds.push_back(need);
    else
      ctx.localNeeds.back().flags |= need.flags;
  }

  reportDiags(ctx);
  Vec<UndefRef> undefRefs;
  gather(scanner.undefRefs, undefRefs);
  reportUndefined(ctx, undefRefs);
  reportDiags(ctx);
}
