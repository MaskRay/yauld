//===- Relocations.cpp - What relocations refer to and need ---------------===//

// Finds what relocations refer to. scanExact() makes the decisions that the loop in MarkLive.cpp leaves open, and
// relocateNonAlloc() applies relocations where no instructions are: all others are up to the target.
// (lld: Relocations.cpp, InputSection.cpp)

#include "Relocations.h"
#include "Arch.h"
#include "Diagnostics.h"
#include "DynRelocs.h"
#include "InputFiles.h"
#include "Layout.h"
#include "MergeSections.h"
#include "Names.h"
#include "SymbolTables.h"
#include <algorithm>
#include <span>

using namespace yauld;

// Targets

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
  const bool isLive = file.state[secIndex].load(relaxed) & InOutput;
  target.undef = sym.shndx == SHN_UNDEF || (secIndex != noSec && !isLive);
  target.absolute = secIndex < firstSec || target.undef;
  target.tls = sym.type() == STT_TLS;
  target.ifunc = sym.type() == STT_GNU_IFUNC;
  return target;
}

// Errors

// Returns the place of a relocation for messages. (lld: getErrorPlace, which takes .eh_frame for one section)
static string placeOfReloc(Ctx &ctx, const Sec &sec, const Rela &rel, const u8 *loc) {
  if (sec.flags & SEh)
    return "<internal>:(.eh_frame+" + hex(loc - synAt(ctx, SynEhFrame)) + ")";
  return locationOf(ctx, *ctx.objs[sec.file], &sec, rel.offset);
}

void yauld::alignmentError(Ctx &ctx, const ObjFile &file, const Sec &sec, const Rela &rel, const u8 *loc, u64 value,
                           u32 align, u32 numErrors) {
  char msg[100];
  snprintf(msg, sizeof msg, ": 0x%lX is not aligned to %u bytes", value, align);
  diag(ctx, {u64(loc - ctx.out.buf), numErrors},
       placeOfReloc(ctx, sec, rel, loc) + ": improper alignment for relocation " + ctx.arch->relocName(rel.type) + msg);
}

// lld: reportRangeError
void yauld::rangeError(Ctx &ctx, const ObjFile &file, const Sec &sec, const Rela &rel, const u8 *loc, i64 value,
                       i64 min, u64 max, u32 numErrors) {
  const bool isEh = sec.flags & SEh;
  string msg = placeOfReloc(ctx, sec, rel, loc);
  const bool isSigned = min != 0;
  msg += ": relocation " + ctx.arch->relocName(rel.type) + " out of range: ";
  msg += isSigned ? std::to_string(value) : std::to_string(u64(value));
  msg += " is not in [" + std::to_string(min) + ", " + std::to_string(max) + "]";

  const ElfSym &sym = file.syms[rel.sym];
  const bool isSection = sym.type() == STT_SECTION;
  const bool isAlloc = sec.flags & SAlloc;
  if (isAlloc && isSection)
    msg += "; references section '" + file.secName(&file.secs[file.secOf(sym)]) + "'";
  else if (isAlloc)
    msg += "; references '" + symbolName(ctx, file, rel.sym) + "'";
  const Sec *target = nullptr;
  if (rel.sym >= file.firstGlobal)
    target = ctx.symSec[file.symId[rel.sym - file.firstGlobal]];
  else if (file.secOf(sym) >= firstSec)
    target = &file.secs[file.secOf(sym)];
  if (isAlloc && target && ctx.outOfClass[target->osec] >= 0)
    msg += ctx.arch->rangeNote(rel.type, ctx.outs[ctx.outOfClass[target->osec]].flags);
  // With --branch-to-branch, file is the one of the symbol.
  const ObjFile &owner = *ctx.objs[sec.file];
  const string source = isEh ? "" : sourceOf(ctx, owner, &sec, rel.offset, "");
  if (!source.empty())
    msg += "\n>>> referenced by " + source;
  if (isAlloc && !isSection) {
    const bool isLocal = rel.sym < file.firstGlobal;
    msg += "\n>>> defined in " + (isLocal ? file.name() : fileOf(ctx, file.symId[rel.sym - file.firstGlobal]));
  }
  if (owner.secName(&sec).starts_with(".debug"))
    msg += "; consider recompiling with -fdebug-types-section to reduce size of debug sections";
  diag(ctx, {u64(loc - ctx.out.buf), numErrors}, msg);
}

// Scanning

// An invalid relocation has no effect: with --noinhibit-exec, errors are warnings, and others go to the map.
static void ignoreReloc(Ctx &ctx, const Rela &rel) {
  if (ctx.arg.copyRelocs && ctx.e.noinhibitExec)
    unsupported(ctx, "--noinhibit-exec for an invalid relocation with --emit-relocs");
  overwrite(&rel.type, 0u);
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
    auto ignore = [&] { ignoreReloc(ctx, rel); };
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
    case CTlsLdOnly:
      setFlag(ctx.needsTlsLd);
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
    parallelFor(ctx, ctx.liveObjs.size, [&](size_t pos) {
      ObjFile &file = *ctx.liveObjs[pos];
      Vec<Sec *> &tagged = *ctx.tagged;
      for (u32 i = firstSec; i < file.numSecs; ++i) {
        const Sec &sec = file.secs[i];
        const bool isLive = file.state[i].load(relaxed) & Live;
        if (isLive && sec.numRel && (sec.flags & (SAlloc | SEh)) == SAlloc)
          tagged.push(&file.secs[i]);
      }
    });
  }
  // Forget what the fast loop has found. --tag-all-sections checks that loop: the output must not change.
  if (ctx.arg.tagAll || ctx.rescan) {
    parallelForSymbols(ctx, [&](u32 id) { ctx.symFlags[id].fetch_and(~NeedMask, relaxed); });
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

// Sections without SHF_ALLOC

// Returns the value that a section without SHF_ALLOC gets in place of an address that is not in the output.
// (lld: getTombstone)
static std::optional<u64> tombstoneIn(Ctx &ctx, const ObjFile &file, const Sec &sec) {
  const string_view name = className(ctx, sec.osec);
  std::optional<u64> tombstone;
  // 0 would end a list in .debug_loc and .debug_ranges.
  if (name == ".debug_loc" || name == ".debug_ranges")
    tombstone = 1;
  else if (name == ".debug_names")
    tombstone = ~0ull;
  else if (name.starts_with(".debug"))
    tombstone = 0;
  // -z dead-reloc-in-nonalloc=: the last one that matches wins.
  for (const auto &[glob, value] : ctx.arg.deadRelocValues)
    if (glob.match(file.secName(&sec)))
      tombstone = value;
  return tombstone;
}

static bool isAbsolute(RelClass relClass) {
  return relClass == CAbs || relClass == CWord || relClass == CTlsOff || relClass == CTlsDebug;
}

static bool isDefined(Ctx &ctx, const Target &target) {
  return !target.undef && (!target.id || kindOf(ctx, target.id) == KDefined);
}

// Returns the class of a relocation in .eh_frame or a section without SHF_ALLOC. CUnknown: is an error there
static RelClass classInNonAlloc(const Arch &arch, u32 type) {
  const RelClass cls = arch.classOf(type);
  if (cls == CNone || !arch.isDebugRel(type))
    return cls == CNone ? CNone : CUnknown;
  const bool isKnown = isAbsolute(cls) || cls == CSize || cls == CPc || cls == CGotBasePc || cls == CGotBaseRel ||
                       cls == CDiff || cls == CUlebSet || cls == CUlebSub;
  return isKnown ? cls : CUnknown;
}

bool yauld::checkEhReloc(Ctx &ctx, const ObjFile &file, const Sec &sec, u32 index) {
  const Rela &rel = file.rels(&sec)[index];
  if (classInNonAlloc(*ctx.arch, rel.type) != CUnknown)
    return true;
  if (rel.sym >= file.numSyms)
    fatal(ctx, file.name() + ": invalid symbol index");
  diag(ctx, scanKey(file, &sec, index),
       "unknown relocation (" + std::to_string(rel.type) + ") against symbol " + symbolName(ctx, file, rel.sym));
  ignoreReloc(ctx, rel);
  return false;
}

static void reportUnknown(Ctx &ctx, const ObjFile &file, const Sec &sec, const Rela &rel, const u8 *loc) {
  diag(ctx, {u64(loc - ctx.out.buf)},
       locationOf(ctx, file, &sec, rel.offset) + ": unknown relocation (" + std::to_string(rel.type) +
           ") against symbol " + symbolName(ctx, file, rel.sym));
}

void yauld::storeUleb128(Ctx &ctx, const ObjFile &file, const Sec &sec, const Rela &rel, u8 *loc, u64 value) {
  u8 *at = loc;
  const u8 *end = loc - rel.offset + sec.size;
  u64 rest = value;
  for (; at < end && *at & 0x80; rest >>= 7)
    *at++ = 0x80 | (rest & 0x7f);
  if (at >= end)
    unsupported(ctx, locationOf(ctx, file, &sec, rel.offset) + ": a relocation past the end of the section");
  *at = rest;
  if (rest >= 0x80)
    diag(ctx, {u64(loc - ctx.out.buf)},
         locationOf(ctx, file, &sec, rel.offset) + ": ULEB128 value " + std::to_string(value) +
             " exceeds available space; references '" + symbolName(ctx, file, rel.sym) + "'");
}

void yauld::reportUnpaired(Ctx &ctx, const ObjFile &file, const Sec &sec, const Rela &rel, const u8 *loc) {
  diag(ctx, {u64(loc - ctx.out.buf)},
       locationOf(ctx, file, &sec, rel.offset) + ": R_RISCV_SET_ULEB128 not paired with R_RISCV_SUB_ULEB128");
}

namespace {
// Relocates a section without SHF_ALLOC, most of which have debug information. (lld: InputSection::relocateNonAlloc)
class NonAllocRelocator {
public:
  NonAllocRelocator(Ctx &ctx, const ObjFile &file, const Sec &sec, u8 *at)
      : ctx(ctx), arch(*ctx.arch), file(file), sec(sec), at(at), tombstone(tombstoneIn(ctx, file, sec)) {}
  // Relocatable: is Config::relocatable. Most relocations then only go to the output.
  template <bool Relocatable, bool IsBigEndian> void run();

private:
  bool isFolded(u32 symIndex) const;
  template <bool IsBigEndian> bool relocateToString(const Rela &rel, u8 *loc);
  u64 symVAOf(const Rela &rel) const;
  bool relocateUleb128(const Rela *rel);
  void relocateSlowly(const Rela &rel, u8 *loc, u64 symVA, bool isDead);

  Ctx &ctx;
  const Arch &arch;
  const ObjFile &file;
  const Sec &sec;
  u8 *at;
  const std::optional<u64> tombstone;

  // The symbol of the last reference to a string, most often a section symbol, and what it stands for
  u32 stringSym = 0;
  u64 symValue = 0;
  const Merge *strings = nullptr;
  u64 stringsVA = 0; // address of the merged section
};
} // namespace

// Whether --icf has folded the section of the symbol into another one.
bool NonAllocRelocator::isFolded(u32 symIndex) const {
  if (symIndex < file.firstGlobal) {
    const Sec *target = &file.secs[file.secOf(file.syms[symIndex])];
    return file.stateOf(target) & Folded;
  }
  const Sec *target = ctx.symSec[file.symId[symIndex - file.firstGlobal]];
  return target && ctx.objs[target->file]->stateOf(target) & Folded;
}

// Relocates a 32-bit reference to a piece of a merged section. Returns false if this is none, or if it is not in range.
template <bool IsBigEndian> bool NonAllocRelocator::relocateToString(const Rela &rel, u8 *loc) {
  if (rel.sym != stringSym) {
    const ElfSym &sym = file.syms[rel.sym];
    const Sec &target = file.secs[file.secOf(sym)];
    stringSym = rel.sym;
    symValue = sym.value;
    strings = &file.merges[target.relOff];
    stringsVA = ctx.outs[ctx.outOfClass[target.osec]].addr + offsetOf(ctx, *mergedOf(ctx, file, target).leader);
  }
  const u64 offset = symValue + rel.addend;
  if (offset >= strings->sec->size)
    return false;
  const u32 index = strings->buckets ? pieceInBucket(*strings, offset) : pieceAt(*strings, offset);
  const Merge::Piece &piece = strings->pieces[index];
  const u64 value = stringsVA + piece.out + (offset - piece.off);
  if (value > UINT32_MAX)
    return false;
  write<u32>(loc, value, IsBigEndian);
  return true;
}

u64 NonAllocRelocator::symVAOf(const Rela &rel) const {
  if (unlikely(rel.sym >= file.numSyms))
    failFile(ctx, file, "invalid symbol index");
  return symbolVA(ctx, file, rel.sym);
}

// Stores the difference of two addresses, or the tombstone if the first one is not in the output. rel: an
// R_RISCV_SET_ULEB128. Returns false after an error if no R_RISCV_SUB_ULEB128 follows.
bool NonAllocRelocator::relocateUleb128(const Rela *rel) {
  u8 *loc = at + rel->offset;
  const Rela *end = file.rels(&sec) + sec.numRel;
  if (rel + 1 == end || arch.classOf(rel[1].type) != CUlebSub || rel[1].offset != rel->offset) {
    reportUnpaired(ctx, file, sec, *rel, loc);
    return false;
  }
  u64 values[2];
  bool isInOutput[2];
  for (u32 i = 0; i < 2; ++i) {
    isInOutput[i] = isDefined(ctx, targetOf(ctx, file, rel[i].sym));
    values[i] = isInOutput[i] ? targetVA(ctx, file, rel[i], symVAOf(rel[i])) : u64(rel[i].addend);
  }
  storeUleb128(ctx, file, sec, *rel, loc, tombstone && !isInOutput[0] ? *tombstone : values[0] - values[1]);
  return true;
}

// Handles all relocations. isDead: the target is in the output, but absolute references to it get the tombstone.
void NonAllocRelocator::relocateSlowly(const Rela &rel, u8 *loc, u64 symVA, bool isDead) {
  const RelClass relClass = classInNonAlloc(arch, rel.type);
  if (relClass == CNone)
    return;
  if (relClass == CUnknown) {
    reportUnknown(ctx, file, sec, rel, loc);
    return;
  }
  const Target target = targetOf(ctx, file, rel.sym);
  const bool hasAddress = isDefined(ctx, target) && !(isDead && isAbsolute(relClass));
  if (ctx.arg.relocatable && (!tombstone || hasAddress || !isAbsolute(relClass)))
    return;
  const DiagKey key{u64(loc - ctx.out.buf)};
  u64 value = rel.addend;
  if (hasAddress) {
    value = targetVA(ctx, file, rel, symVA);
    if (target.tls && !target.absolute)
      value -= ctx.tlsBase;
  }

  if (isAbsolute(relClass)) {
    if (tombstone && !hasAddress)
      value = rel.type == arch.abs32Rel ? u32(*tombstone) : *tombstone;
  } else if (relClass == CSize) {
    // lld reads a stale field for a symbol that is not in the output.
    if (target.undef)
      unsupported(ctx, locationOf(ctx, file, &sec, rel.offset) + ": the size of a symbol that is not in the output");
    value = rel.addend + sizeOf(ctx, file, rel.sym);
  } else if (relClass == CPc || relClass == CGotBasePc || relClass == CUlebSub) {
    diag(ctx, key,
         locationOf(ctx, file, &sec, rel.offset) + ": has non-ABS relocation " + arch.relocName(rel.type) +
             " against symbol '" + symbolName(ctx, file, rel.sym) + "'",
         /*isWarning=*/relClass == CPc);
    if (relClass != CPc)
      return;
    value -= offsetOf(ctx, sec) + rel.offset;
  }
  // Mostly tombstones in debug information
  if (rel.type == arch.abs64Rel && rel.offset + 8 <= sec.size)
    write<u64>(ctx, loc, value);
  else
    arch.store(ctx, file, sec, rel, loc, value);
}

template <bool Relocatable, bool IsBigEndian> void NonAllocRelocator::run() {
  // The address of a folded function is that of another one, but breakpoints on it should work.
  const bool seesFolding = ctx.folded.size && tombstone && className(ctx, sec.osec) != ".debug_line";
  const Rela *end = file.rels(&sec) + sec.numRel;
  for (const Rela *it = file.rels(&sec); it != end; ++it) {
    const Rela &rel = *it;
    u8 *loc = at + rel.offset;
    const u64 symVA = symVAOf(rel);
    const u64 value = symVA + rel.addend;
    const bool isDead = unlikely(seesFolding) && isFolded(rel.sym);

    // Almost all relocations are absolute, and their symbols need nothing special.
    const bool hasFlags = symVA >> 62;
    if (likely(!Relocatable && !hasFlags && rel.offset + 8 <= sec.size && !isDead)) {
      if (rel.type == arch.abs64Rel) {
        write<u64>(loc, value, IsBigEndian);
        continue;
      }
      if (rel.type == arch.abs32Rel && value <= UINT32_MAX) {
        write<u32>(loc, value, IsBigEndian);
        continue;
      }
    }
    const bool mayBeString = !Relocatable && symVA == slowVA && rel.type == arch.abs32Rel;
    if (mayBeString && rel.offset + 4 <= sec.size && relocateToString<IsBigEndian>(rel, loc))
      continue;
    if (arch.classOf(rel.type) == CUlebSet) {
      // As in lld, the rest of the section stays as it is after an error.
      if (!relocateUleb128(it))
        return;
      ++it;
      continue;
    }
    relocateSlowly(rel, loc, symVA, isDead);
  }
}

void yauld::relocateNonAlloc(Ctx &ctx, const ObjFile &file, const Sec &sec, u8 *at) {
  NonAllocRelocator relocator(ctx, file, sec, at);
  if (ctx.arg.relocatable)
    relocator.run</*Relocatable=*/true, /*IsBigEndian=*/false>(); // It stores nothing itself.
  else if (ctx.arch->elf.isBigEndian)
    relocator.run</*Relocatable=*/false, /*IsBigEndian=*/true>();
  else
    relocator.run</*Relocatable=*/false, /*IsBigEndian=*/false>();
}
