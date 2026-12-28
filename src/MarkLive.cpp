//===- MarkLive.cpp - Garbage collection and relocation scan --------------===//

// Marks live sections and scans their relocations in one walk. What this fast scan cannot decide is left to
// scanExact(). (lld: MarkLive.cpp, RelocScan.h)

#include "MarkLive.h"
#include "Arch.h"
#include "Arch/Scan.h"
#include "Diagnostics.h"
#include "LinkerScript.h"
#include "MergeSections.h"
#include "Names.h"
#include "Reports.h"
#include <algorithm>
#include <span>

using namespace yauld;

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
    if ((bySection && offset >= sec.size) || !sec.size)
      return false;
    // All debug strings are live, and have no hashes.
    if (merge.hash) {
      atomic<u32> &hash = merge.hash[pieceAt(merge, offset)];
      if (!(hash.load(relaxed) & 1))
        hash.fetch_or(1, relaxed);
    }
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
    if constexpr (Scan::checksFarAddends)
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
      if constexpr (Scan::checksFarAddends)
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

  // Marks the definition of a symbol for --gc-sections.
  auto addRoot = [&](u32 id, Vec<Sec *> &roots) {
    Sec *sec = id ? ctx.symSec[id] : nullptr;
    if (!sec)
      return;
    ObjFile &file = *ctx.objs[sec->file];
    const u64 offset = sec->flags & SPieces ? elfSym(ctx, id).value : 0;
    markTarget(file, file.indexOf(sec), offset, /*bySection=*/false, roots);
  };
  PerThread<Vec<Sec *>> exportedRoots;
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
        addRoot(id, *exportedRoots);
      if (ctx.arg.shared && hasDefaultVisibility && isInterposable(ctx, id))
        ctx.symFlags[id].store(Preempt, relaxed);
    } else if (hasDefaultVisibility && mayBeDynamic(id, state)) {
      ctx.symFlags[id].store(Preempt, relaxed);
    }
  });

  if (ctx.arg.gcSections) {
    Marker marker{ctx, {}, {}, {}};
    gather(exportedRoots, marker.roots);
    for (const string *name : {&ctx.arg.entry, &ctx.arg.init, &ctx.arg.fini})
      addRoot(findSymbol(ctx, *name), marker.roots);
    for (const string &name : ctx.arg.undefined)
      addRoot(findSymbol(ctx, name), marker.roots);
    for (string_view name : ctx.script->referencedSymbols)
      addRoot(findSymbol(ctx, name), marker.roots);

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
