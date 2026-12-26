//===- Binding.cpp - Sections and symbols of the files that are linked ----===//

// Discards the sections of lost groups, splits sections into pieces, and binds symbols to the sections that define
// them.

#include "Binding.h"
#include "Crel.h"
#include "Diagnostics.h"
#include "EhFrame.h"
#include "Layout.h"
#include "LinkerScript.h"
#include "MergeSections.h"
#include "Names.h"
#include "Reports.h"
#include "Resolve.h"
#include "Versions.h"
#include <algorithm>
#include <span>

using namespace yauld;

// Copies the relocations of a section from its SHT_RELA or SHT_REL section.
[[gnu::noinline]] static void copyRelocs(Ctx &ctx, const ObjFile &file, const Shdr &shdr, const Sec &sec, Rela *out) {
  const std::span rels(out, sec.numRel);
  copyRelocs(file, shdr, rels);
  if (shdr.type == SHT_REL && !(sec.flags & SNobits))
    ctx.arch->readAddends(ctx, {file.data + sec.off, sec.size}, rels);
}

// Decodes the relocations of the sections that are not discarded. Copies those of SHT_RELA sections, so that all have
// the same base.
static void decodeRelocs(Ctx &ctx, ObjFile &file) {
  u64 numRels = 0;
  for (u32 i = firstSec; i < file.numSecs; ++i)
    if (!(file.state[i].load(relaxed) & Discarded))
      numRels += file.secs[i].numRel;
  if (numRels > UINT32_MAX / sizeof(Rela))
    unsupported(ctx, file.name() + ": 4 GiB or more of relocations");
  Rela *rels = alloc<Rela>(numRels);
  file.relBase = (const u8 *)rels;
  // These are the relocation sections of SectionDigester::linkRelocs().
  for (const Shdr &shdr : std::span(file.shdrs, file.numShdrs)) {
    if (!isRelocType(shdr.type) || (shdr.flags & SHF_EXCLUDE && !ctx.arg.relocatable))
      continue;
    const u32 target = file.secIdx[shdr.info];
    if (file.state[target].load(relaxed) & Discarded)
      continue;
    Sec &sec = file.secs[target];
    sec.relOff = (const u8 *)rels - file.relBase;
    if (shdr.type != SHT_CREL)
      copyRelocs(ctx, file, shdr, sec, rels);
    else if (!decodeCrel({file.data + shdr.offset, shdr.size}, rels))
      failFile(ctx, file, "malformed SHT_CREL section");
    rels += sec.numRel;
  }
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

  if (file.hasDecodedRels)
    decodeRelocs(ctx, file);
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
