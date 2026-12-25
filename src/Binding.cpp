//===- Binding.cpp - Sections and symbols of the files that are linked ----===//

// Discards the sections of lost groups, splits sections into pieces, and binds symbols to the sections that define
// them.

#define XXH_INLINE_ALL
#include "Binding.h"
#include "Compress.h"
#include "Crel.h"
#include "Diagnostics.h"
#include "InputFiles.h"
#include "Layout.h"
#include "LinkerScript.h"
#include "Names.h"
#include "Reports.h"
#include "Resolve.h"
#include "Versions.h"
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
