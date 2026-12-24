// Binds definitions to sections, then marks live sections and scans relocations in one walk.
#define XXH_INLINE_ALL
#include "MarkLive.h"
#include "Arch/Scan.h"
#include "Compress.h"
#include "LinkerScript.h"
#include <algorithm>
#include <span>
#include <xxhash.h>

using namespace yauld;

// Pieces of merge sections

// Returns whether the last string has an end.
static bool splitMerge(Ctx &ctx, ObjFile &f, Merge &m, Vec<u32> &off, Vec<u32> &hash) {
  Sec &s = *m.sec;
  auto where = [&] { return f.place(&s) + ": "; };
  if (s.size % s.entsize) {
    diag(ctx, {f.pos, f.indexOf(&s)},
         where() + "SHF_MERGE section size (" + std::to_string(s.size) + ") must be a multiple of sh_entsize (" +
             std::to_string(s.entsize) + ")",
         false, true);
    return true; // the link fails
  }
  if (s.flags & SWrite)
    diag(ctx, {f.pos, f.indexOf(&s)}, where() + "writable SHF_MERGE section is not supported");
  if (s.flags & SCompressed) {
    u8 *data = alloc<u8>(s.size);
    if (const char *e = decompress(f, f.headerOf(&s), data))
      diag(ctx, {f.pos, f.indexOf(&s)}, where() + "decompress failed: " + e);
    m.data = data;
  }
  const u8 *p = m.data;
  u32 live = !(s.flags & SAlloc) || !ctx.arg.gcSections, ent = s.entsize;
  bool terminated = true;
  off.n = hash.n = 0;
  auto add = [&](u32 o, u32 len) __attribute__((always_inline)) {
    off.push(o);
    hash.push((u32(XXH3_64bits(p + o, len)) & ~1u) | live);
  };
  if (!(s.flags & SStrings)) {
    for (u32 o = 0; o < s.size; o += ent)
      add(o, ent);
  } else {
    auto isNull = [&](u32 o) { return std::all_of(p + o, p + o + ent, [](u8 c) { return !c; }); };
    terminated = isNull(s.size - ent);
    if (!terminated) { // as lld, one piece that nothing keeps
      off.push(ent);
      hash.push(0);
    }
    for (u32 o = 0; terminated && o < s.size;) {
      u32 e = o;
      if (ent == 1)
        e += strlen((const char *)p + o);
      else
        while (!isNull(e))
          e += ent;
      add(o, e - o);
      o = e + ent;
    }
  }
  m.numPieces = off.n;
  m.off = alloc<u32>(off.n + 1);
  memcpy(m.off, off.p, off.n * 4);
  m.off[off.n] = s.size;
  m.hash = alloc<atomic<u32>>(off.n);
  memcpy((void *)m.hash, hash.p, off.n * 4);
  m.out = alloc<u32>(off.n);
  m.p2align = s.p2align;
  m.key = mergeKey(s);
  return terminated;
}

u32 yauld::pieceAt(const Merge &m, u64 off) {
  if (!(m.sec->flags & SStrings))
    return std::min<u64>(off / m.sec->entsize, m.numPieces - 1);
  u32 *p = m.off;
  for (u32 n = m.numPieces; n > 1; n -= n / 2)
    p = p[n / 2] <= off ? p + n / 2 : p;
  return p - m.off;
}

static void splitEh(Ctx &ctx, ObjFile &f, EhSec &eh) {
  Sec &s = *eh.sec;
  const u8 *p = f.data + s.off;
  const Rela *rels = f.rels(&s);
  u32 off = 0;
  auto corrupt = [&](const char *why) {
    fatal(ctx,
          withoutRecovery(ctx, string("corrupted .eh_frame: ") + why + "\n>>> defined in " + placeOf(ctx, f, &s, off)));
  };
  for (u32 i = 1; i < s.numRel; ++i)
    if (rels[i - 1].offset > rels[i].offset)
      unsupported(ctx, f.name() + ": .eh_frame with unsorted relocations");
  eh.fdes.reserve(s.numRel / 2 + 1);
  for (u32 rel = 0; off < s.size;) {
    if (s.size - off < 4)
      corrupt("CIE/FDE too small");
    u64 size = read<u32>(p + off);
    if (!size)
      break;
    size += 4;
    if (size > s.size - off)
      corrupt(size == u64(UINT32_MAX) + 4 ? "CIE/FDE too large" : "CIE/FDE ends past the end of the section");
    if (size < 8)
      corrupt("CIE is too small");
    while (rel < s.numRel && rels[rel].offset < off)
      ++rel;
    EhPiece piece{off, u32(size), rel < s.numRel && rels[rel].offset < off + size ? rel : noRel, 0, dead};
    if (u32 id = read<u32>(p + off + 4)) {
      u32 cieOff = off + 4 - id;
      const EhPiece *c = std::partition_point(eh.cies.begin(), eh.cies.end(), [=](auto &c) { return c.off < cieOff; });
      if (c == eh.cies.end() || c->off != cieOff)
        corrupt("invalid CIE reference");
      piece.cie = c - eh.cies.begin();
      eh.fdes.push(piece);
    } else
      eh.cies.push(piece);
    off += size;
  }
  eh.end = off;
}

// Binding

namespace {
struct Binder {
  Ctx &ctx;
  PerThread<Vec<u32>> nonPrevailing, offs, hashes;
  struct Duplicate {
    ObjFile *file;
    u32 sym;
  };
  PerThread<Vec<Duplicate>> duplicates;
  PerThread<Vec<const Merge *>> unterminated;
  void splitFile(ObjFile &f);
  void bindFile(u32 pos);
};
} // namespace

// Discards the members of lost groups and splits sections. Needs nothing from other files.
void Binder::splitFile(ObjFile &f) {
  for (Group &g : f.groups)
    if (!g.kept) {
      for (u32 i = 0; i < g.n; ++i)
        if (u32 s = f.secIdx[read<u32>(f.data + g.off + 4 * i)]; s >= firstSec)
          f.state[s].store(Discarded, relaxed);
    }
  const Group *g = f.groups.begin(); // --just-symbols files have none
  for (u32 h = 1; !ctx.arg.resolveGroups && g != f.groups.end(); ++h)
    if (f.shdrs[h].type == SHT_GROUP && !g++->kept) {
      f.state[f.secIdx[h]].store(Discarded, relaxed);
      f.secIdx[h] = noSec; // so that a local signature, which the assembler defines in the group, becomes absolute
    }
  for (Dependent d : f.dependents)
    if (f.secs[d.sec].type == SHT_RELA && f.state[d.on].load(relaxed) & Discarded)
      f.state[d.sec].store(Discarded, relaxed);
  for (Merge &m : f.merges)
    if (!(f.stateOf(m.sec) & Discarded) && !splitMerge(ctx, f, m, *offs, *hashes))
      (*unterminated).push(&m);
  for (EhSec &eh : f.ehs)
    if (!(f.stateOf(eh.sec) & Discarded))
      splitEh(ctx, f, eh);
}

void Binder::bindFile(u32 pos) {
  ObjFile &f = *ctx.liveObjs[pos];
  splitFile(f);
  u32 first = f.firstGlobal, n = f.numSyms - first;
  auto checkTls = [&](u32 i) {
    u32 id = f.symId[i];
    if (f.syms[first + i].type() == STT_NOTYPE || kindOf(ctx, id) < KShared || !ctx.symDef[id].file ||
        (elfSym(ctx, id).type() == STT_TLS) == bool(f.symInfo[i] & ITls))
      return;
    diag(ctx, {pos, i},
         "TLS attribute mismatch: " + demangle(ctx, fullName(ctx, id)) + "\n>>> in " + fileOf(ctx, id) + "\n>>> in " +
             f.name());
  };
  auto checkBinding = [&](u32 i) {
    u32 bind = f.syms[first + i].binding();
    if (bind == STB_GLOBAL || bind == STB_WEAK || bind == STB_GNU_UNIQUE)
      return;
    string msg = f.name() + ": symbol (" + std::to_string(first + i) + ") has invalid binding: " + std::to_string(bind);
    if (ctx.e.noinhibitExec)
      fatal(ctx, withoutRecovery(ctx, msg));
    diag(ctx, {pos, i}, msg);
  };
  for (u32 i = 0; i < n; ++i) {
    u8 info = f.symInfo[i];
    if (unlikely(info & ITls || f.checkGlobals)) {
      checkTls(i);
      checkBinding(i);
    }
    if ((info & (IDefined | ICommon)) != IDefined)
      continue;
    u32 id = f.symId[i], s = f.secOf(f.syms[first + i]);
    SymDef d = ctx.symDef[id];
    bool wins = d.file == f.id; // also for a second name of the symbol, foo@@v
    if (!wins && d.file && (d.file & dsoBit || ctx.objs[d.file]->definesTls))
      checkTls(i);
    if (f.state[s].load(relaxed) & Discarded) {
      traceSymbol(ctx, id, ctx.symState[id], f.id, "reference to");
      if (wins)
        (*nonPrevailing).push(id);
    } else if (wins) {
      if (s) {
        ctx.symSec[id] = &f.secs[s];
        if (!(info & ITls) && !(f.definesIfunc && f.syms[first + i].type() == STT_GNU_IFUNC))
          ctx.symFlags[id].store(Plain, relaxed);
      }
    } else if (!(info & IWeak) && !(ctx.symState[id] & Weak) && kindOf(ctx, id) == KDefined &&
               !ctx.arg.allowMultipleDefinition)
      (*duplicates).push({&f, first + i});
  }
}

// Whether two definitions of the symbol are no error: absolute ones with the same value.
static bool mayRepeat(Ctx &ctx, u32 id, const ElfSym &sym) {
  const ElfSym &first = elfSym(ctx, id);
  return first.shndx == SHN_ABS && sym.shndx == SHN_ABS && sym.value && first.value == sym.value;
}

void yauld::bindSymbols(Ctx &ctx) {
  Binder b{ctx, {}, {}, {}, {}, {}};
  parallelFor(ctx, ctx.liveObjs.n, [&](size_t i) { b.bindFile(i); });
  // The messages need the sections of all symbols. They come after those of bindFile().
  b.duplicates.each([&](Vec<Binder::Duplicate> &v) {
    for (auto &d : v)
      if (DiagKey key{1ull << 32 | d.file->pos, d.sym - d.file->firstGlobal};
          !mayRepeat(ctx, d.file->symId[key.minor], d.file->syms[d.sym]) && isWanted(ctx, key))
        diag(ctx, key, duplicateSymbol(ctx, d.file->symId[key.minor], *d.file, d.sym));
  });
  checkErrors(ctx);
  b.unterminated.each([&](Vec<const Merge *> &v) {
    for (const Merge *m : v) {
      ObjFile &f = *ctx.objs[m->sec->file];
      diag(ctx, {f.pos, f.indexOf(m->sec)}, f.place(m->sec) + ": string is not null terminated");
    }
  });
  reportDiags(ctx);
  b.nonPrevailing.each([&](Vec<u32> &v) {
    for (u32 id : v) {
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

static inline void markSection(ObjFile &f, u32 s, Vec<Sec *> &stack) {
  atomic<u8> &st = f.state[s];
  if (st.load(relaxed) || st.exchange(Live, relaxed))
    return;
  const Sec &sec = f.secs[s];
  if (!(sec.flags & (SPieces | SEh)) && (sec.numRel || sec.group || sec.flags & SHasDependents))
    stack.push(&f.secs[s]);
}

// section: the reference is through a section symbol. Returns false if the offset is in no piece: that keeps nothing.
static inline bool markTarget(ObjFile &f, u32 s, u64 off, bool section, Vec<Sec *> &stack) {
  const Sec &sec = f.secs[s];
  if (sec.flags & SPieces) {
    const Merge &m = f.merges[sec.relOff];
    if ((section && off >= sec.size) || !m.numPieces)
      return false;
    atomic<u32> &h = m.hash[pieceAt(m, off)];
    if (!(h.load(relaxed) & 1))
      h.fetch_or(1, relaxed);
  }
  markSection(f, s, stack);
  return true;
}

[[gnu::noinline]] static void firstReference(Ctx &ctx, u32 id, Vec<Sec *> &stack) {
  if (ctx.symFlags[id].fetch_or(Marked, relaxed) & Marked)
    return;
  if (Sec *s = ctx.symSec[id]) {
    ObjFile &f = *ctx.objs[s->file];
    markTarget(f, f.indexOf(s), s->flags & SPieces ? elfSym(ctx, id).value : 0, false, stack);
    return;
  }
  if (kindOf(ctx, id) == KShared && !(ctx.symState[id] & Weak))
    dsoOf(ctx, id).needed.store(true, relaxed);
  if (unlikely(!ctx.startStop.empty()) && kindOf(ctx, id) != KDefined)
    if (auto it = ctx.startStop.find(id); it != ctx.startStop.end())
      for (Sec *s : it->second)
        markSection(*ctx.objs[s->file], ctx.objs[s->file]->indexOf(s), stack);
}

std::span<Dependent> yauld::dependentsOf(ObjFile &f, u32 s) {
  auto [begin, end] = std::equal_range(f.dependents.begin(), f.dependents.end(), Dependent{s, 0},
                                       [](Dependent a, Dependent b) { return a.on < b.on; });
  return {begin, end};
}

static inline void need(Ctx &ctx, u32 id, u16 flags, u16 flag) {
  if (!(flags & flag))
    ctx.symFlags[id].fetch_or(flag, relaxed);
}

// Marks what the relocation refers to. An FDE keeps no code and nothing that code keeps: members of groups and
// SHF_LINK_ORDER sections.
[[gnu::always_inline]] static inline void follow(Ctx &ctx, ObjFile &f, const Rela &r, bool fromFde, Vec<Sec *> &stack) {
  if (r.sym >= f.numSyms)
    fatal(ctx, f.name() + ": invalid symbol index");
  if (r.sym >= f.firstGlobal) {
    u32 id = f.symId[r.sym - f.firstGlobal];
    Sec *s = ctx.symSec[id];
    if (!fromFde || !s) {
      firstReference(ctx, id, stack);
      return;
    }
    if (!(s->flags & (SExec | SLinkOrder)) && !s->group)
      markTarget(*ctx.objs[s->file], ctx.objs[s->file]->indexOf(s), elfSym(ctx, id).value, false, stack);
    return;
  }
  const ElfSym &sym = f.syms[r.sym];
  u32 t = f.secOf(sym);
  u64 off = sym.value + (sym.type() == STT_SECTION ? r.addend : 0);
  if (t >= firstSec && !(fromFde && (f.secs[t].flags & (SExec | SLinkOrder) || f.secs[t].group)))
    markTarget(f, t, off, sym.type() == STT_SECTION, stack);
}

// For sections whose references need no GOT or PLT entries, without SHF_ALLOC or with -r, and sections with dependents.
// Returns whether the relocations are left to scan().
[[gnu::noinline]] static bool followUnusual(Ctx &ctx, ObjFile &f, const Sec *s, Vec<Sec *> &stack) {
  if (s->flags & SHasDependents)
    for (Dependent d : dependentsOf(f, f.indexOf(s)))
      markSection(f, d.sec, stack);
  if (s->flags & SAlloc && !ctx.arg.relocatable)
    return true;
  for (const Rela &r : std::span(f.rels(s), s->numRel))
    follow(ctx, f, r, false, stack);
  return false;
}

template <class Scan, bool Gc, bool Pic> static void scan(Ctx &ctx, Sec *s, Vec<Sec *> &stack) {
  ObjFile &f = *ctx.objs[s->file];
  if (Gc && s->group)
    markSection(f, s->group, stack);
  if (Gc && unlikely((s->flags & (SAlloc | SHasDependents)) != SAlloc) && !followUnusual(ctx, f, s, stack))
    return;
  const Rela *r = f.rels(s), *end = r + s->numRel;
  const u8 *data = f.data + s->off;
  const u32 first = f.firstGlobal;
  constexpr RelClass lastTrivial = Pic ? CPlt : CWord;
  bool tag = ctx.arg.tagAll;
  bool hasRelative = false;
  for (; r != end; ++r) {
    RelClass cls = r->type < Scan::classes.size() ? Scan::classes[r->type] : CUnknown;
    if (cls == CNone)
      continue;
    auto relaxesGot = [&] {
      return ctx.arg.relax && r->offset < s->size && Scan::relaxesGot(Pic, data + r->offset, *r);
    };
    const bool wordFits = !Pic || s->flags & SWrite;
    if (r->sym >= first) {
      if (unlikely(r->sym >= f.numSyms))
        fatal(ctx, f.name() + ": invalid symbol index");
      u32 id = f.symId[r->sym - first];
      u16 fl = ctx.symFlags[id].load(relaxed);
      if (Gc && !(fl & Marked))
        firstReference(ctx, id, stack);
      if (likely(fl & Plain)) {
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
            tag = true; // An equal section may load the address of another, equal function.
          else
            need(ctx, id, fl, NeedGot);
          continue;
        }
      } else if (fl & Preempt) {
        if (cls == CPlt || cls == CGotRelaxed || cls == CGot) {
          need(ctx, id, fl, cls == CPlt ? NeedPlt : NeedGot);
          continue;
        }
      }
    } else {
      const ElfSym &sym = f.syms[r->sym];
      u32 t = f.secOf(sym);
      if (t >= firstSec) {
        u8 st = f.state[t].load(relaxed);
        bool inPiece = true;
        if (Gc && (!st || f.secs[t].flags & SPieces))
          inPiece = markTarget(f, t, sym.value + (sym.type() == STT_SECTION ? r->addend : 0), sym.type() == STT_SECTION,
                               stack);
        if (inPiece && !(st & Discarded) && sym.type() < STT_TLS) { // nor STT_GNU_IFUNC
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
    tag = true;
    // The call to __tls_get_addr disappears, but it is a reference.
    if ((cls == CTlsGd || cls == CTlsLd) && r + 1 != end) {
      ++r;
      if (Gc && r->sym >= first && r->sym < f.numSyms)
        firstReference(ctx, f.symId[r->sym - first], stack);
    }
  }
  if (tag)
    (*ctx.tagged).push(s);
  else if (hasRelative)
    (*ctx.relative).push(s);
}

// Sections of a file that are kept without a reference.
static void markRoots(Ctx &ctx, ObjFile &f, Vec<Sec *> &stack) {
  for (u32 s = firstSec; s < f.numSecs; ++s) {
    u16 fl = f.secs[s].flags;
    if (!(fl & (SAlloc | SRetain | SLinkOrder)) && !f.secs[s].group) {
      if (unlikely(f.state[s].load(relaxed) & Discarded) || f.secs[s].type == SHT_RELA)
        continue;
      f.state[s].store(Live, relaxed); // keeps nothing that it refers to, not even as a root
      if (unlikely(fl & SHasDependents) && f.secs[s].osec != OStripped)
        for (Dependent d : dependentsOf(f, s))
          if (!f.state[d.sec].load(relaxed) && !f.state[d.sec].exchange(Live, relaxed) && f.secs[d.sec].flags & SAlloc)
            (*ctx.tagged).push(&f.secs[d.sec]); // a scan would keep what it refers to
    } else if (fl & (SRoot | SEh)) {
      if (fl & SPieces && fl & SRoot)
        markTarget(f, s, 0, false, stack);
      markSection(f, s, stack);
    }
  }
  for (EhSec &eh : f.ehs) {
    const Rela *rels = f.rels(eh.sec);
    for (EhPiece &c : eh.cies)
      if (c.rel != noRel)
        follow(ctx, f, rels[c.rel], false, stack);
    for (EhPiece &d : eh.fdes)
      if (d.rel != noRel)
        for (u32 i = d.rel; i < eh.sec->numRel && rels[i].offset < d.off + d.size; ++i)
          follow(ctx, f, rels[i], true, stack);
  }
}

namespace {
struct Marker {
  Ctx &ctx;
  Vec<Sec *> roots;
  // Work that threads give away, and the number of threads that have some.
  Mutex shareMutex;
  Vec<Sec *> shared;
  atomic<u32> numShared{0}, numActive{0}, numWaiting{0};
  template <class Scan, bool Pic> void run();
};
} // namespace

template <class Scan, bool Pic> void Marker::run() {
  atomic<u32> next{0};
  parallelRun(ctx, [&] {
    Vec<Sec *> stack = threadId ? Vec<Sec *>{} : roots;
    auto drain = [&] {
      while (stack.n) {
        scan<Scan, true, Pic>(ctx, stack.pop(), stack);
        if (stack.n > 32 && numWaiting.load(relaxed) && !numShared.load(relaxed)) {
          u32 half = stack.n / 2;
          shareMutex.lock();
          for (u32 i = 0; i < half; ++i)
            shared.push(stack[i]);
          numShared.store(shared.n, relaxed);
          shareMutex.unlock();
          memmove(stack.p, stack.p + half, (stack.n - half) * sizeof(Sec *));
          stack.n -= half;
        }
      }
    };
    numActive.fetch_add(1);
    drain();
    for (u32 i; (i = next.fetch_add(1)) <= ctx.liveObjs.n;) {
      if (!i) {
        writeDependencyFile(ctx);
        continue;
      }
      markRoots(ctx, *ctx.liveObjs[i - 1], stack);
      drain();
    }
    numActive.fetch_sub(1);
    numWaiting.fetch_add(1);
    for (bool done = false; !done;) {
      spinUntil([&] { return numShared.load(relaxed) || !numActive.load(); });
      shareMutex.lock();
      // A thread that is active may still give work away; numActive only rises under the lock once all roots are taken.
      done = !shared.n && !numActive.load();
      for (u32 k = std::max(1u, shared.n / 4); k && shared.n; --k)
        stack.push(shared.pop());
      numShared.store(shared.n, relaxed);
      if (stack.n)
        numActive.fetch_add(1);
      shareMutex.unlock();
      if (stack.n) {
        numWaiting.fetch_sub(1);
        drain();
        numActive.fetch_sub(1);
        numWaiting.fetch_add(1);
      }
    }
  });
}

template <class Scan, bool Pic> static void markAll(Ctx &ctx) {
  const bool relocatable = ctx.arg.relocatable;
  parallelFor(ctx, ctx.liveObjs.n + 1, [&](size_t i) {
    if (!i)
      return writeDependencyFile(ctx);
    ObjFile &f = *ctx.liveObjs[i - 1];
    Vec<Sec *> stack; // stays empty
    for (u32 s = firstSec; s < f.numSecs; ++s) {
      if (f.state[s].load(relaxed) & Discarded)
        continue;
      f.state[s].store(Live, relaxed);
      Sec &sec = f.secs[s];
      if (sec.numRel && (sec.flags & (SAlloc | SEh)) == SAlloc && !relocatable)
        scan<Scan, false, Pic>(ctx, &sec, stack);
    }
  });
}

template <class T> static void gather(PerThread<Vec<T>> &from, Vec<T> &to) {
  from.each([&](Vec<T> &v) {
    to.reserve(to.n + v.n);
    for (T &x : v)
      to.push(x);
  });
}

// lld: computeIsPreemptible, for an exported definition with default visibility in a shared library
static bool isInterposable(Ctx &ctx, u32 id) {
  bool weak = ctx.symState[id] & Weak;
  auto isFunc = [&] { return typeOf(ctx, id) == STT_FUNC || typeOf(ctx, id) == STT_GNU_IFUNC; };
  if (ctx.symState[id] & InDynamicList)
    return true;
  switch (ctx.arg.symbolicList ? Config::All : ctx.arg.symbolic) {
  case Config::None:
    return true;
  case Config::NonWeakFunctions:
    return weak || !isFunc();
  case Config::Functions:
    return !isFunc();
  case Config::NonWeak:
    return weak;
  case Config::All:
    return false;
  }
}

// lld: markUsedSymbols. Relocations in the output keep the local symbols that --discard-* and others would remove, and
// the undefined ones that only sections without SHF_ALLOC refer to.
static void keepUsedSymbols(Ctx &ctx) {
  parallelFor(ctx, ctx.liveObjs.n, [&](size_t i) {
    ObjFile &f = *ctx.liveObjs[i];
    for (u32 s = firstSec; s < f.numSecs; ++s) {
      const Sec &sec = f.secs[s];
      if (!(f.state[s].load(relaxed) & Live) || sec.flags & SPieces)
        continue;
      const bool keepsUndefined = !(sec.flags & (SAlloc | SLinkOrder)) && ctx.arg.discard != Config::DiscardNone;
      for (const Rela &r : std::span(f.rels(&sec), sec.numRel)) {
        if (r.sym >= f.firstGlobal) {
          if (keepsUndefined && r.sym < f.numSyms)
            ctx.symFlags[f.symId[r.sym - f.firstGlobal]].fetch_or(Marked, relaxed);
          continue;
        }
        const ElfSym &sym = f.syms[r.sym];
        if (f.localLen[r.sym] == noName && sym.type() != STT_SECTION && sym.shndx != SHN_UNDEF &&
            (f.localLen[r.sym] = std::min<size_t>(strlen(f.strtab + sym.name), noName)) == noName)
          unsupported(ctx, f.name() + ": a symbol name longer than 65534 bytes");
      }
    }
  });
}

void yauld::markLive(Ctx &ctx) {
  ctx.hasDynsym = ctx.liveDsos.n || ctx.arg.pic;
  ctx.arg.exportDynamic &= ctx.hasDynsym;
  ctx.dynamicUndefined =
      ctx.hasDynsym && (ctx.arg.zDynamicUndefined < 0 ? ctx.liveDsos.n || ctx.arg.shared : ctx.arg.zDynamicUndefined);
  PerThread<Vec<u32>> exported;
  parallelForSymbols(ctx, [&](u32 id) {
    u32 st = ctx.symState[id], kind = st & KindMask;
    if (isLocalized(st))
      ctx.symState[id] = st &= ~Exported;
    else if (kind == KDefined && ctx.arg.exportDynamic && st & UsedInObj)
      ctx.symState[id] = st |= Exported;
    if (kind == KDefined) {
      if (!(st & Exported))
        return;
      if (ctx.arg.gcSections)
        (*exported).push(id);
      if (ctx.arg.shared && !(st & VisMask) && isInterposable(ctx, id))
        ctx.symFlags[id].store(Preempt, relaxed);
    } else if (!(st & VisMask) && (kind == KShared || // An undefined foo@v is an error.
                                   (!(st & Versioned) &&
                                    (ctx.dynamicUndefined && (st & Weak || ctx.arg.unresolved == Unresolved::Ignore) &&
                                     !symName(ctx, id).starts_with("__"))))) // addSymbolsOfSections() may define it
      ctx.symFlags[id].store(Preempt, relaxed);
  });
  if (ctx.arg.gcSections) {
    Marker m{ctx, {}, {}, {}};
    auto root = [&](u32 id) {
      if (Sec *s = id ? ctx.symSec[id] : nullptr) {
        ObjFile &f = *ctx.objs[s->file];
        markTarget(f, f.indexOf(s), s->flags & SPieces ? elfSym(ctx, id).value : 0, false, m.roots);
      }
    };
    exported.each([&](Vec<u32> &v) {
      for (u32 id : v)
        root(id);
    });
    for (const string *s : {&ctx.arg.entry, &ctx.arg.init, &ctx.arg.fini})
      root(findSymbol(ctx, *s));
    for (const string &s : ctx.arg.undefined)
      root(findSymbol(ctx, s));
    for (string_view s : ctx.script->referencedSymbols)
      root(findSymbol(ctx, s));
    for (u32 i = 0; ctx.hasStartStop && i < ctx.liveObjs.n; ++i)
      for (u32 s : ctx.liveObjs[i]->startStop) {
        Sec *sec = &ctx.liveObjs[i]->secs[s];
        for (const char *prefix : {"__start_", "__stop_"})
          if (u32 id = findSymbol(ctx, prefix + ctx.liveObjs[i]->secName(sec));
              id && !(sec->flags & (SRoot | SLinkOrder)))
            ctx.startStop[id].push(sec);
      }
    withScan(*ctx.arch, [&]<class Scan>(Scan) { ctx.arg.pic ? m.run<Scan, true>() : m.run<Scan, false>(); });
  } else {
    for (u32 id : ctx.symVector)
      if (kindOf(ctx, id) == KShared && ctx.symState[id] & UsedInObj && !(ctx.symState[id] & Weak))
        dsoOf(ctx, id).needed.store(true, relaxed);
    withScan(*ctx.arch, [&]<class Scan>(Scan) { ctx.arg.pic ? markAll<Scan, true>(ctx) : markAll<Scan, false>(ctx); });
  }
  reportDiags(ctx);
  if (ctx.arg.copyRelocs)
    keepUsedSymbols(ctx);
}

void yauld::printGcSections(Ctx &ctx) {
  FILE *out = openReport(ctx, ctx.arg.printGcSections, "cannot open --print-gc-sections= file ");
  if (!out)
    return;
  for (u32 i = 0; i < ctx.commonSyms.n; ++i)
    if (!ctx.commonFile->state[firstSec + i].load(relaxed))
      fprintf(out, "removing unused section %s:(COMMON)\n", fileOf(ctx, ctx.commonSyms[i]).c_str());
  for (ObjFile *f : ctx.liveObjs)
    for (u32 h = 1; h < f->numShdrs; ++h)
      if (u32 s = f->secIdx[h]; s >= firstSec && !f->state[s].load(relaxed) && f->secs[s].osec != OStripped)
        fprintf(out, "removing unused section %s:(%s)\n", f->name().c_str(), f->shstrtab + f->shdrs[h].name);
  closeReport(ctx, out, ctx.arg.printGcSections);
}

// Exact scan

Target yauld::targetOf(Ctx &ctx, u32 id) {
  Target t{};
  t.id = id;
  u16 fl = ctx.symFlags[id].load(relaxed);
  if (fl & Plain)
    return t;
  u32 kind = kindOf(ctx, id), type = typeOf(ctx, id);
  t.preempt = fl & Preempt;
  t.undef = kind != KDefined && kind != KShared;
  t.tls = type == STT_TLS;
  t.absolute = t.undef || (kind == KDefined && !isOfDso(ctx, id) &&
                           (ctx.symDef[id].file ? !ctx.symSec[id] : ctx.linkerSyms[ctx.symDef[id].sym].isAbsolute));
  t.ifunc = type == STT_GNU_IFUNC && !t.preempt && !t.absolute;
  return t;
}

Target yauld::targetOf(Ctx &ctx, const ObjFile &f, u32 sym) {
  if (sym >= f.firstGlobal)
    return targetOf(ctx, f.symId[sym - f.firstGlobal]);
  Target t{};
  const ElfSym &s = f.syms[sym];
  u32 sec = f.secOf(s);
  u8 st = f.state[sec].load(relaxed);
  t.undef = s.shndx == SHN_UNDEF || (sec != noSec && !(st & Live));
  t.absolute = sec < firstSec || t.undef;
  t.tls = s.type() == STT_TLS;
  t.ifunc = s.type() == STT_GNU_IFUNC && !t.absolute;
  return t;
}

namespace {
struct ExactScanner {
  Ctx &ctx;
  PerThread<Vec<UndefRef>> undefRefs;
  PerThread<Vec<DynReloc>> dynRelocs;
  PerThread<Vec<LocalNeed>> localNeeds;
  void scanRange(Sec *s, u32 first, u32 last); // of its relocations
  void scanEhFrames(ObjFile &f);
};
} // namespace

// lld: RelocScan. All decisions that the loop in scan() leaves open.
void ExactScanner::scanRange(Sec *s, u32 first, u32 last) {
  ObjFile &f = *ctx.objs[s->file];
  const bool pic = ctx.arg.pic, shared = ctx.arg.shared;
  bool hasRelative = false;
  const Rela *rels = f.rels(s);
  for (u32 i = first; i < last; ++i) {
    const Rela &r = rels[i];
    RelClass cls = ctx.arch->classOf(r.type);
    if (cls == CNone)
      continue;
    if (r.sym >= f.numSyms)
      fatal(ctx, f.name() + ": invalid symbol index");
    DiagKey key = scanKey(f, s, i);
    auto ignore = [&] { // the relocation, if the message is a warning
      if (ctx.e.noinhibitExec)
        overwrite(&r.type, 0u);
    };
    if (cls == CUnknown) {
      diag(ctx, key, "unknown relocation (" + std::to_string(r.type) + ") against symbol " + symbolName(ctx, f, r.sym));
      ignore();
      continue;
    }
    Target t = targetOf(ctx, f, r.sym);
    auto need = [&](u16 flags) {
      if (t.id)
        ctx.symFlags[t.id].fetch_or(flags, relaxed);
      else
        (*localNeeds).push({{f.pos, r.sym}, flags, {}});
    };
    auto name = [&] {
      string s = symbolName(ctx, f, r.sym);
      return s.empty() ? "local symbol" : "symbol '" + s + "'";
    };
    auto where = [&] {
      return "\n>>> defined in " + (t.id ? fileOf(ctx, t.id) : f.name()) +
             referencedBy(ctx, f, s, r.offset, rawName(ctx, f, r.sym));
    };
    auto needPic = [&] {
      if (!isWanted(ctx, key))
        return;
      diag(ctx, key,
           "relocation " + ctx.arch->relocName(r.type) + " cannot be used against " + name() +
               "; recompile with -fPIC" + where());
      ignore();
    };
    if (Unresolved u = t.undef && r.sym ? policyFor(ctx, t.id) : Unresolved::Ignore; u != Unresolved::Ignore) {
      (*undefRefs).push({key, r.sym, &f, s, r.offset});
      if (u == Unresolved::Error)
        continue;
    }
    if (r.offset >= s->size)
      unsupported(ctx, locationOf(ctx, f, s, r.offset) + ": a relocation past the end of the section");
    if (cls >= CGotBasePc) {
      setFlag(ctx.needsGotBase);
      if (cls == CGotBasePc)
        continue;
      cls = cls == CGotBaseRel ? CPc : cls == CGotBaseGot ? CGot : CPlt;
    }
    // The code of an executable may refer to a symbol of a shared library as if it were its own.
    auto needAddress = [&] {
      u32 type = typeOf(ctx, t.id);
      if (t.undef || shared || (pic && cls != CPc && cls != CSize))
        return needPic();
      if ((elfSym(ctx, t.id).other & 3) == STV_PROTECTED && !(type == STT_FUNC && ctx.arg.ignoreFunctionAddress) &&
          !(type == STT_OBJECT && ctx.arg.ignoreDataAddress)) {
        diag(ctx, key, "cannot preempt symbol: " + symbolName(ctx, f, r.sym) + where());
        ignore();
        return;
      }
      if (type != STT_OBJECT && type != STT_FUNC && type != STT_GNU_IFUNC)
        return needPic();
      if (type == STT_OBJECT && !ctx.arg.zCopyreloc)
        diag(ctx, key,
             "unresolvable relocation " + ctx.arch->relocName(r.type) + " against symbol '" +
                 symbolName(ctx, f, r.sym) + "'; recompile with -fPIC or remove '-z nocopyreloc'" + where());
      need(type == STT_OBJECT ? NeedCopy : NeedAddress | NeedPlt);
      setFlag(ctx.definesShared);
    };
    auto needGot = [&](GotUse use) {
      if (use == GotAddress ? t.tls : !t.tls && !t.undef)
        unsupported(ctx, ctx.arch->relocName(r.type) + " against " + (t.tls ? "TLS " : "") + name());
      need(NeedGot << use);
    };
    if (t.ifunc && cls == CPlt) {
      need(NeedPlt);
      continue;
    }
    if (t.ifunc && (cls == CPc || cls == CAbs || cls == CWord || cls == CSize))
      need(NeedAddress);
    switch (cls) {
    case CPc:
    case CPlt:
      if (t.tls && !pic)
        unsupported(ctx, ctx.arch->relocName(r.type) + " against TLS " + name() + where());
      if (t.preempt) {
        if (cls == CPlt)
          need(NeedPlt);
        else if (pic || !t.undef)
          needAddress();
      } else if (pic && (t.absolute || t.tls) && !t.undef && !(t.id && !ctx.symDef[t.id].file)) // not of a script
        diag(ctx, key,
             "relocation " + ctx.arch->relocName(r.type) +
                 " cannot refer to absolute symbol: " + symbolName(ctx, f, r.sym) + where());
      break;
    case CAbs:
      if (t.preempt) {
        if (pic || !t.undef)
          needAddress();
      } else if (pic && !t.absolute && !t.tls)
        needPic();
      break;
    case CWord:
      if (t.preempt ? !pic && t.undef : !pic || !t.inImage())
        break;
      if (s->flags & SEh && s->flags & SWrite)
        unsupported(ctx, "a dynamic relocation in .eh_frame" + where());
      if (!mayHaveDynRel(ctx, *s))
        t.preempt ? needAddress() : needPic();
      else if (t.preempt)
        (*dynRelocs).push({t.id, ctx.arch->symbolicRel, s, r.offset, r.addend});
      else
        hasRelative = true;
      break;
    case CGotRelaxed:
      if (t.inImage() && !t.ifunc && ctx.arg.relax && ctx.arch->relaxesGot(pic, f.data + s->off + r.offset, r)) {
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
             "relocation " + ctx.arch->relocName(r.type) + " against " + symbolName(ctx, f, r.sym) +
                 " cannot be used with -shared" + where());
        ignore();
        break;
      }
      if (t.preempt && (pic || !t.undef))
        needPic();
      break;
    case CTlsOff:
      if (t.preempt && !shared)
        unsupported(ctx, ctx.arch->relocName(r.type) + " against preemptible " + name());
      break;
    case CTlsIe:
      if (t.preempt || shared)
        needGot(GotTlsIe);
      break;
    case CTlsDesc:
    case CTlsGd:
      if (shared)
        needGot(cls == CTlsGd ? GotTlsGd : GotTlsDesc);
      else if (t.preempt)
        needGot(GotTlsIe);
      i += cls == CTlsGd && !shared; // the call to __tls_get_addr
      break;
    case CTlsLd:
      if (shared)
        setFlag(ctx.needsTlsLd);
      i += !shared;
      break;
    case CSize:
      if (t.undef) // lld reads a stale field
        unsupported(ctx, locationOf(ctx, f, s, r.offset) + ": the size of an undefined symbol");
      if (t.preempt && mayHaveDynRel(ctx, *s))
        (*dynRelocs).push({t.id, r.type, s, r.offset, r.addend});
      else if (t.preempt)
        needAddress();
      break;
    default:
      break;
    }
  }
  if (hasRelative)
    (*ctx.relative).push(s);
}

const Sec *yauld::functionOf(Ctx &ctx, const ObjFile &f, const Sec &s, const EhPiece &fde) {
  if (fde.rel == noRel)
    return nullptr;
  const u32 sym = f.rels(&s)[fde.rel].sym;
  const Sec *to = sym < f.firstGlobal ? &f.secs[f.secOf(f.syms[sym])] : ctx.symSec[f.symId[sym - f.firstGlobal]];
  const ObjFile &g = sym < f.firstGlobal || !to ? f : *ctx.objs[to->file];
  return to && (g.stateOf(to) & (Live | Folded)) == Live ? to : nullptr;
}

// Also assigns the offsets of the live FDEs, relative to the first one of the file.
void ExactScanner::scanEhFrames(ObjFile &f) {
  for (EhSec &eh : f.ehs) {
    if (!(f.stateOf(eh.sec) & Live))
      continue;
    const Rela *rels = f.rels(eh.sec);
    for (u32 i = eh.sec->numRel; i && rels[i - 1].offset >= eh.end; --i)
      if (ctx.arch->classOf(rels[i - 1].type) != CNone)
        diag(ctx, scanKey(f, eh.sec, i - 1), ".eh_frame: relocation is not in any piece");
    // Most relocations: PC-relative to a local symbol of a live section, for which scanRange() has nothing to do.
    auto isTrivial = [&](const Rela &r) {
      if (ctx.arch->classOf(r.type) != CPc || r.sym >= f.firstGlobal || f.syms[r.sym].type() >= STT_TLS)
        return false;
      u32 s = f.secOf(f.syms[r.sym]);
      return s >= firstSec && f.state[s].load(relaxed) & Live;
    };
    auto scan = [&](const EhPiece &p) {
      for (u32 i = p.rel; i < eh.sec->numRel && rels[i].offset < p.off + p.size; ++i)
        if (!isTrivial(rels[i]))
          scanRange(eh.sec, i, i + 1);
    };
    for (EhPiece &c : eh.cies)
      if (c.rel != noRel)
        scan(c);
    for (EhPiece &d : eh.fdes)
      if (functionOf(ctx, f, *eh.sec, d)) {
        scan(d);
        d.out = f.ehSize;
        f.ehSize += d.size;
        ++f.numFdes;
      }
  }
}

void yauld::scanExact(Ctx &ctx) {
  if (ctx.arg.relocatable)
    return;
  if (ctx.rescan)
    ctx.tagged.each([](Vec<Sec *> &v) { v.n = 0; });
  for (ObjFile *f : ctx.liveObjs)
    for (u32 i = firstSec; ctx.rescan && i < f->numSecs; ++i)
      if (const Sec &s = f->secs[i];
          f->state[i].load(relaxed) & Live && s.numRel && (s.flags & (SAlloc | SEh)) == SAlloc)
        (*ctx.tagged).push(&f->secs[i]);
  if (ctx.arg.tagAll || ctx.rescan) { // Forget what the fast loop has found. --tag-all-sections checks it.
    for (u32 id : ctx.symVector)
      ctx.symFlags[id].fetch_and(~NeedMask, relaxed);
    ctx.relative.each([](Vec<Sec *> &v) { v.n = 0; });
    ctx.gotRelaxed = false;
  }
  Vec<Sec *> secs;
  gather(ctx.tagged, secs);
  ExactScanner x{ctx, {}, {}, {}};
  parallelFor(ctx, secs.n, [&](size_t i) { x.scanRange(secs[i], 0, secs[i]->numRel); }, 16);
  parallelFor(ctx, ctx.liveObjs.n, [&](size_t i) { x.scanEhFrames(*ctx.liveObjs[i]); }, 16);
  gather(ctx.relative, ctx.relativeSections);
  gather(x.dynRelocs, ctx.dynRelocs);
  Vec<LocalNeed> localNeeds;
  gather(x.localNeeds, localNeeds);
  std::sort(localNeeds.begin(), localNeeds.end(),
            [](const LocalNeed &a, const LocalNeed &b) { return a.local < b.local; });
  for (const LocalNeed &n : localNeeds)
    if (ctx.localNeeds.empty() || ctx.localNeeds.back().local != n.local)
      ctx.localNeeds.push_back(n);
    else
      ctx.localNeeds.back().flags |= n.flags;
  reportDiags(ctx);
  Vec<UndefRef> undefRefs;
  gather(x.undefRefs, undefRefs);
  reportUndefined(ctx, undefRefs);
  reportDiags(ctx);
}
