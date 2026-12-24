// Identical code folding: of equal read-only sections, only the first one has a place in the output. (lld: ICF.cpp)
#include "Arch.h"
#include "DWARF.h"
#include "Layout.h"
#include "LinkerScript.h"
#include <algorithm>
#define XXH_INLINE_ALL
#include <xxhash.h>

using namespace yauld;

namespace {
// What a relocation refers to, in its canonical form: equal ones go to the same address. So do those in equal sections.
struct Place {
  enum Kind : u32 { Symbol, Absolute, Merged, Section } kind;
  u64 base; // depends on the kind; a Sec * for a section
  u64 off;
  bool operator==(const Place &) const = default;
};
struct Range { // of Folder::order
  u32 begin, end;
};
// Tells which of many hashes are there more than once, with some false positives.
class Filter {
  std::vector<atomic<u64>> words; // two bits for each slot: once, more than once
  u64 mask;

public:
  Filter(size_t n) : words(std::bit_ceil(n / 8 + 1)), mask(words.size() * 32 - 1) {} // at least four slots for each
  void add(u64 h) {
    atomic<u64> &w = words[(h & mask) / 32];
    const u64 once = 1ull << h % 32 * 2, twice = once * 2;
    u64 old = w.load(relaxed);
    if (!(old & once))
      old = w.fetch_or(once, relaxed);
    if ((old & (once | twice)) == once)
      w.fetch_or(twice, relaxed);
  }
  bool isShared(u64 h) const { return words[(h & mask) / 32].load(relaxed) & 2ull << h % 32 * 2; }
};
class Folder {
  Ctx &ctx;
  Vec<Sec *> secs;           // the candidates that may have an equal, in input order
  std::vector<u64> hashes;   // by index into secs
  std::vector<u32> order;    // the candidates by class. Indices into secs, increasing within a class
  std::vector<u32> classes;  // by index into secs: the position in order where the class starts
  std::vector<Range> ranges; // the classes with more than one section
  const Rela *rels(const Sec &s) const { return ctx.objs[s.file]->rels(&s); }
  void collect();
  void hash();
  bool equalContents(const Sec &a, const Sec &b) const;
  bool equalTargets(const Sec &a, const Sec &b) const;
  bool split(bool comparesContents);
  void apply();

public:
  Folder(Ctx &ctx) : ctx(ctx) {}
  void run();
};
} // namespace

// Sections that have to stay unique

static bool hasLsda(const ObjFile &f, const Sec &s, const EhPiece &cie) {
  const char *p = (const char *)f.data + s.off + cie.off;
  string_view aug = cie.size > 9 ? string_view(p + 9, strnlen(p + 9, cie.size - 9)) : "";
  return aug.substr(0, aug.find_first_not_of("zRPLBSG")).find('L') != aug.npos;
}

// lld: findKeepUniqueSections, iterateFDEWithLSDA
static void findUnique(Ctx &ctx) {
  auto keep = [&](const Sec *s) {
    const ObjFile &f = *ctx.objs[s->file];
    if (!(f.stateOf(s) & KeepUnique))
      f.state[f.indexOf(s)].fetch_or(KeepUnique, relaxed);
  };
  for (const string &name : ctx.arg.keepUnique)
    if (u32 id = findSymbol(ctx, name); id && kindOf(ctx, id) == KDefined && ctx.symSec[id])
      keep(ctx.symSec[id]);
    else
      warn(ctx, "could not find symbol " + name + " to keep unique");

  const bool all = ctx.arg.icf == Config::FoldAll, ignoresAddresses = all && ctx.arg.ignoreDataAddress;
  // The address of the section may matter.
  auto keepAddress = [&](const Sec *s) {
    if (s && !(all && s->flags & SExec))
      keep(s);
  };
  parallelForSymbols(ctx, [&](u32 id) {
    if (!ignoresAddresses && ctx.symState[id] & Exported)
      keepAddress(ctx.symSec[id]);
  });
  parallelFor(ctx, ctx.liveObjs.n, [&](size_t i) {
    ObjFile &f = *ctx.liveObjs[i];
    // Two functions may be equal except for their exception tables.
    for (const EhSec &eh : f.ehs)
      for (const EhPiece &fde : eh.fdes)
        if (hasLsda(f, *eh.sec, eh.cies[fde.cie]))
          if (const Sec *s = functionOf(ctx, f, *eh.sec, fde))
            keep(s);
    if (ignoresAddresses || !f.isObject())
      return;
    auto keepSymbol = [&](u32 sym) {
      if (sym >= f.firstGlobal)
        keepAddress(ctx.symSec[f.symId[sym - f.firstGlobal]]);
      else if (u32 s = f.secOf(f.syms[sym]); s >= firstSec)
        keepAddress(&f.secs[s]);
    };
    const Shdr *addrsig = f.addrsig ? &f.shdrs[f.addrsig] : nullptr;
    if (!addrsig || !addrsig->link) { // The indices of symbols are out of date without sh_link.
      for (u32 sym = 1; sym < f.numSyms; ++sym)
        keepSymbol(sym);
      return;
    }
    const u8 *p = f.data + addrsig->offset, *end = p + addrsig->size;
    for (unsigned n; p != end; p += n) {
      const char *problem = nullptr;
      const u64 sym = dwarf::decodeULEB128(p, &n, end, &problem);
      if (problem || sym >= f.numSyms) {
        diag(ctx, {i},
             f.name() + (problem ? ": could not decode addrsig section: " + str(problem)
                                 : ": out of range symbol index " + std::to_string(sym) + " in addrsig section"));
        break;
      }
      keepSymbol(sym);
    }
  });
  reportDiags(ctx);
}

namespace {
struct Rule { // for the sections with a name, or those of a class
  bool mayFold, isRelRo;
};
} // namespace

static Rule ruleFor(string_view name) {
  // __start_ and __stop_ symbols may enumerate sections with the name of a C identifier.
  return {name != ".init" && name != ".fini" && !isCIdentifier(name),
          name == ".data.rel.ro" || name.starts_with(".data.rel.ro.")};
}

static bool isEligible(const ObjFile &f, u32 i, Rule rule) {
  const Sec &s = f.secs[i];
  return rule.mayFold && (!(s.flags & SWrite) || rule.isRelRo) &&
         (s.flags & (SAlloc | SPieces | SEh | SLinkOrder)) == SAlloc && !(s.flags & SNobits && s.size) &&
         (f.state[i].load(relaxed) & (Live | KeepUnique)) == Live;
}

static u64 mix(u64 h, u64 v) { return std::rotl((h ^ v) * 0x9e3779b97f4a7c15, 29); }

// Until there is a layout, ObjFile::secOff has the index of a candidate + 1. The sections without one, which are equal
// only to themselves, include those with a size or contents that no other section has.
void Folder::collect() {
  struct Candidate {
    u32 sec;
    u64 hash;
  };
  std::vector<std::vector<Candidate>> found(ctx.liveObjs.n);
  auto forEachFile = [&](auto fn) {
    parallelFor(ctx, found.size(), [&](size_t pos) { fn(*ctx.liveObjs[pos], found[pos]); });
  };
  auto dropUnique = [&] {
    size_t n = 0;
    for (const auto &v : found)
      n += v.size();
    Filter filter(n);
    forEachFile([&](ObjFile &, auto &v) {
      for (const Candidate &c : v)
        filter.add(c.hash);
    });
    forEachFile([&](ObjFile &, auto &v) { std::erase_if(v, [&](auto &c) { return !filter.isShared(c.hash); }); });
  };
  std::vector<Rule> rules; // by class, unless a linker script decides about the classes
  for (u32 c = 0; !ctx.script->hasDescriptions && c < numClasses(ctx); ++c)
    rules.push_back(ruleFor(className(ctx, c)));
  forEachFile([&](ObjFile &f, auto &v) {
    for (u32 h = 1; f.shdrs && h < f.numShdrs; ++h)
      if (u32 i = f.secIdx[h];
          i >= firstSec &&
          isEligible(f, i, rules.empty() ? ruleFor(f.shstrtab + f.shdrs[h].name) : rules[f.secs[i].osec]))
        v.push_back({i, mix(mix(0, f.secs[i].size), u64(f.secs[i].osec) << 32 | f.secs[i].numRel)});
  });
  dropUnique();
  forEachFile([](ObjFile &f, auto &v) {
    for (Candidate &c : v)
      if (const Sec &s = f.secs[c.sec]; !(s.flags & SNobits))
        c.hash = mix(c.hash, XXH3_64bits(f.data + s.off, s.size));
  });
  dropUnique();
  std::vector<u32> first; // by file: into secs
  for (const auto &v : found) {
    first.push_back(secs.n);
    secs.n += v.size();
  }
  secs.p = alloc<Sec *>(secs.n);
  hashes.resize(secs.n);
  parallelFor(ctx, found.size(), [&](size_t pos) {
    ObjFile &f = *ctx.liveObjs[pos];
    for (u32 k = first[pos]; auto [i, h] : found[pos]) {
      secs[k] = &f.secs[i];
      hashes[k] = h;
      f.secOff[i] = ++k;
    }
  });
}

static u64 &indexOf(Ctx &ctx, const Sec &s) { return ctx.objs[s.file]->secOff[ctx.objs[s.file]->indexOf(&s)]; }

static Place resolve(Ctx &ctx, const ObjFile &f, const Rela &r) {
  const u64 addend = r.addend;
  Place self{Place::Symbol, 1ull << 63 | u64(f.id) << 32 | r.sym, addend};
  const ElfSym *sym;
  const Sec *s = nullptr;
  if (r.sym >= f.firstGlobal) {
    const u32 id = f.symId[r.sym - f.firstGlobal];
    self.base = id;
    if (kindOf(ctx, id) != KDefined || !ctx.symDef[id].file || ctx.symFlags[id].load(relaxed) & Preempt ||
        std::any_of(ctx.wrapped.begin(), ctx.wrapped.end(), [&](auto &w) { return id == w.sym || id == w.real; }))
      return self;
    sym = &elfSym(ctx, id);
    s = ctx.symSec[id];
  } else {
    sym = &f.syms[r.sym];
    const u32 i = f.secOf(*sym);
    if (i == discardedSec || sym->shndx == SHN_UNDEF)
      return self;
    if (i >= firstSec)
      s = &f.secs[i];
  }
  if (!s)
    return {Place::Absolute, 0, sym->value + addend};
  const ObjFile &g = *ctx.objs[s->file];
  if (s->flags & SEh || s->osec == OStripped)
    return self;
  if (!(s->flags & SPieces))
    return {Place::Section, u64(s), (&g == ctx.commonFile ? 0 : sym->value) + addend};
  const Merge &m = g.merges[s->relOff];
  const bool isSection = sym->type() == STT_SECTION;
  const u64 off = isSection ? addend : sym->value;
  if (!m.numPieces || !(g.stateOf(s) & Live) || (isSection && off >= s->size))
    return self;
  const u32 k = pieceAt(m, off);
  return {Place::Merged, m.parent, m.out[k] + (off - m.off[k]) + (isSection ? 0 : addend)};
}

// Adds what the relocations refer to. Equal sections have equal hashes.
void Folder::hash() {
  constexpr u32 chunkSize = 1024;
  const u32 numChunks = (secs.n + chunkSize - 1) / chunkSize;
  std::vector<u64> next(secs.n);
  std::vector<std::vector<u32>> edges(numChunks); // the candidates that those of a chunk refer to
  std::vector<u32> edgeEnd(secs.n);
  auto forEach = [&](auto fn) {
    parallelFor(ctx, numChunks, [&](size_t c) {
      for (u32 i = c * chunkSize, end = std::min(secs.n, i + chunkSize); i < end; ++i)
        fn(c, i);
    });
  };
  forEach([&](u32 c, u32 i) {
    const Sec &s = *secs[i];
    const ObjFile &f = *ctx.objs[s.file];
    u64 h = hashes[i];
    for (const Rela &r : std::span(rels(s), s.numRel)) {
      const Place p = resolve(ctx, f, r);
      h = mix(mix(h, r.offset << 32 | r.type), p.off);
      if (const u64 to = p.kind == Place::Section ? indexOf(ctx, *(const Sec *)p.base) : 0)
        edges[c].push_back(to - 1);
      else
        h = mix(h, p.base);
    }
    hashes[i] = h;
    edgeEnd[i] = edges[c].size();
  });
  // Each round takes references one step further into account, which spares split() one.
  for (int round = 0; round < 7; ++round) {
    forEach([&](u32 c, u32 i) {
      u64 h = hashes[i];
      for (u32 e = i % chunkSize ? edgeEnd[i - 1] : 0; e < edgeEnd[i]; ++e)
        h = mix(h, hashes[edges[c][e]]);
      next[i] = h;
    });
    hashes.swap(next);
  }
}

// Except for what relocations refer to
bool Folder::equalContents(const Sec &a, const Sec &b) const {
  constexpr u16 mask = SAlloc | SWrite | SExec | STls | SMerge | SStrings | SRetain | SLarge; // SHF_*
  if (a.size != b.size || a.numRel != b.numRel || a.osec != b.osec || (a.flags ^ b.flags) & mask ||
      memcmp(ctx.objs[a.file]->data + a.off, ctx.objs[b.file]->data + b.off, a.size))
    return false;
  return std::equal(rels(a), rels(a) + a.numRel, rels(b),
                    [](const Rela &x, const Rela &y) { return x.offset == y.offset && x.type == y.type; });
}

bool Folder::equalTargets(const Sec &a, const Sec &b) const {
  return std::equal(rels(a), rels(a) + a.numRel, rels(b), [&](const Rela &x, const Rela &y) {
    const Place p = resolve(ctx, *ctx.objs[a.file], x), q = resolve(ctx, *ctx.objs[b.file], y);
    if (p == q)
      return true;
    if (p.kind != Place::Section || q.kind != Place::Section || p.off != q.off)
      return false;
    const u64 i = indexOf(ctx, *(const Sec *)p.base), k = indexOf(ctx, *(const Sec *)q.base);
    return i && k && classes[i - 1] == classes[k - 1];
  });
}

// Splits the classes whose sections differ. Returns whether there were any, so that sections that refer to them may
// differ now.
bool Folder::split(bool comparesContents) {
  PerThread<Vec<Range>> remaining;
  PerThread<Vec<std::pair<u32, u32>>> changes; // of classes
  parallelFor(ctx, ranges.size(), [&](size_t i) {
    for (auto [begin, end] = ranges[i]; begin < end;) {
      const Sec &first = *secs[order[begin]];
      const u32 mid = std::stable_partition(order.begin() + begin + 1, order.begin() + end,
                                            [&](u32 k) {
                                              return (!comparesContents || equalContents(first, *secs[k])) &&
                                                     equalTargets(first, *secs[k]);
                                            }) -
                      order.begin();
      if (mid - begin > 1)
        (*remaining).push({begin, mid});
      for (u32 k = begin; begin != ranges[i].begin && k < mid; ++k)
        (*changes).push({order[k], begin});
      begin = mid;
    }
  });
  ranges.clear();
  remaining.each([&](Vec<Range> &v) { ranges.insert(ranges.end(), v.begin(), v.end()); });
  bool changed = false;
  changes.each([&](auto &v) {
    changed |= v.n;
    for (auto [k, cls] : v)
      classes[k] = cls;
  });
  return changed;
}

void Folder::run() {
  collect();
  hash();
  order.resize(secs.n);
  classes.resize(secs.n);
  std::vector<u32> starts(257);
  for (u64 h : hashes)
    ++starts[(h >> 56) + 1];
  for (u32 b = 0; b < 256; ++b)
    starts[b + 1] += starts[b];
  std::vector<u32> at(starts.begin(), starts.end() - 1);
  for (u32 i = 0; i < secs.n; ++i)
    order[at[hashes[i] >> 56]++] = i;
  PerThread<Vec<Range>> found;
  parallelFor(ctx, 256, [&](size_t b) {
    std::sort(order.begin() + starts[b], order.begin() + starts[b + 1],
              [&](u32 x, u32 y) { return hashes[x] != hashes[y] ? hashes[x] < hashes[y] : x < y; });
    for (u32 begin = starts[b], k = begin; k < starts[b + 1]; ++k) {
      if (hashes[order[k]] != hashes[order[begin]])
        begin = k;
      classes[order[k]] = begin;
      if (k != begin && (k + 1 == starts[b + 1] || hashes[order[k + 1]] != hashes[order[k]]))
        (*found).push({begin, k + 1});
    }
  });
  found.each([&](Vec<Range> &v) { ranges.insert(ranges.end(), v.begin(), v.end()); });
  for (bool changed = split(true); changed;)
    changed = split(false);
  parallelFor(ctx, secs.n, [&](size_t i) { indexOf(ctx, *secs[i]) = 0; }, 1024);
  apply();
}

void Folder::apply() {
  std::sort(ranges.begin(), ranges.end(), [&](Range a, Range b) { return order[a.begin] < order[b.begin]; });
  std::vector<u32> first; // by range: into Ctx::folded
  for (auto [begin, end] : ranges) {
    first.push_back(ctx.folded.n);
    ctx.folded.n += end - begin - 1;
    for (u32 k = begin; ctx.arg.printIcfSections && k < end; ++k)
      printf("%s section %s\n", k == begin ? "selected" : "  removing identical",
             ctx.objs[secs[order[k]]->file]->place(secs[order[k]]).c_str());
  }
  ctx.folded.p = alloc<Ctx::FoldedSec>(ctx.folded.n);
  auto foldRange = [&](size_t i) {
    auto [begin, end] = ranges[i];
    Sec &kept = *secs[order[begin]];
    for (u32 k = begin + 1; k < end; ++k) {
      Sec &s = *secs[order[k]];
      ObjFile &f = *ctx.objs[s.file];
      kept.p2align = std::max(kept.p2align, s.p2align);
      f.state[f.indexOf(&s)].fetch_or(Folded, relaxed);
      for (Dependent d : dependentsOf(f, f.indexOf(&s))) {
        f.state[d.sec].store(Folded, relaxed);
        setFlag(ctx.rescan); // References to it are errors now.
      }
      s.relOff = first[i] + (k - begin - 1);
      s.numRel = 0; // spares scanExact() the section
      ctx.folded[s.relOff] = {&s, &kept};
    }
  };
  parallelFor(ctx, ranges.size(), foldRange, 16);
}

void yauld::foldSections(Ctx &ctx) {
  findUnique(ctx);
  Folder(ctx).run();
  phase(ctx, "icf");
}
