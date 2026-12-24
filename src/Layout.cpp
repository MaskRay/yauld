// Merge sections, output sections, synthetic sections and addresses.
#include "Layout.h"
#include "Compress.h"
#include "LinkerScript.h"
#include <algorithm>
#include <array>
#include <charconv>
#include <numeric>
#include <span>
#include <unordered_map>
#include <utility>

using namespace yauld;

// Symbols that the linker defines

static bool define(Ctx &ctx, string_view name, u32 vis, LinkerSym::Kind kind, int cls = elfHeader) {
  u32 id = findSymbol(ctx, name);
  if (!id || !(ctx.symState[id] & Inserted) || kindOf(ctx, id) == KDefined)
    return false;
  ctx.symState[id] =
      (mergeVisibility(ctx.symState[id], vis) & ~(KindMask | BindingMask | TypeMask)) | KDefined | UsedInObj;
  if (ctx.arg.exportDynamic && !isLocalized(ctx.symState[id]))
    ctx.symState[id] |= Exported;
  ctx.symDef[id] = {0, u32(ctx.linkerSyms.size())};
  ctx.symFlags[id].store(ctx.symFlags[id].load(relaxed) & ~Preempt, relaxed);
  ctx.linkerSyms.push_back({id, kind, cls});
  traceSymbol(ctx, id, ctx.symState[id], 0, "definition of");
  return true;
}

void yauld::addSymbolsOfLinker(Ctx &ctx) {
  if (u32 id = findSymbol(ctx, "_GLOBAL_OFFSET_TABLE_"); id && ctx.symState[id] & Inserted) {
    if (kindOf(ctx, id) == KDefined)
      fatal(ctx, fileOf(ctx, id) + " cannot redefine linker defined symbol '_GLOBAL_OFFSET_TABLE_'");
    bool used = ctx.symState[id] & UsedInObj;
    define(ctx, "_GLOBAL_OFFSET_TABLE_", STV_HIDDEN, LinkerSym::GotPlt);
    if (!used)
      ctx.symState[id] &= ~UsedInObj;
  }
  for (const char *s : {"__ehdr_start", "__executable_start", "__dso_handle"})
    define(ctx, s, STV_HIDDEN, LinkerSym::Header);
  if (ctx.script->hasSections)
    return;
  define(ctx, "__bss_start", STV_DEFAULT, LinkerSym::Bss);
  for (const char *s : {"end", "_end"})
    define(ctx, s, STV_DEFAULT, LinkerSym::End);
  for (const char *s : {"etext", "_etext"})
    define(ctx, s, STV_DEFAULT, LinkerSym::Etext);
  for (const char *s : {"edata", "_edata"})
    define(ctx, s, STV_DEFAULT, LinkerSym::Edata);
}

static void addSymbolsOfSections(Ctx &ctx) {
  auto addRange = [&](const string &start, const string &end, u32 vis, int cls) {
    if (bool a = define(ctx, start, vis, LinkerSym::ClassStart, cls),
        b = define(ctx, end, vis, LinkerSym::ClassEnd, cls);
        a || b)
      ctx.script->usedClasses.insert(cls);
  };
  for (auto [cls, start, end] : {std::tuple(OPreinitArray, "__preinit_array_start", "__preinit_array_end"),
                                 std::tuple(OInitArray, "__init_array_start", "__init_array_end"),
                                 std::tuple(OFiniArray, "__fini_array_start", "__fini_array_end")})
    addRange(start, end, STV_HIDDEN, cls);
  for (OutSec &o : ctx.outs)
    if (o.cls >= numKnownClasses && isCIdentifier(o.name))
      addRange("__start_" + str(o.name), "__stop_" + str(o.name), ctx.arg.startStopVisibility, o.cls);
  if (synSec(ctx, SynDynamic).type) {
    u32 id = insertSymbol(ctx, "_DYNAMIC");
    if (define(ctx, "_DYNAMIC", STV_HIDDEN, LinkerSym::Dynamic))
      ctx.symState[id] |= Weak;
    ctx.symState[id] = mergeVisibility(ctx.symState[id], STV_HIDDEN);
  }
  // Only for IRELATIVE relocations: a position-dependent static executable has no others.
  if (!ctx.arg.pic) {
    define(ctx, "__rela_iplt_start", STV_HIDDEN, LinkerSym::RelaDyn);
    define(ctx, "__rela_iplt_end", STV_HIDDEN, LinkerSym::RelaDynEnd);
  }
  if (u32 id = findSymbol(ctx, "_TLS_MODULE_BASE_"); id && ctx.symState[id] & UsedInObj && kindOf(ctx, id) == KUndef)
    if (define(ctx, "_TLS_MODULE_BASE_", STV_HIDDEN, LinkerSym::TlsBase, absoluteBase))
      ctx.symState[id] = withType(ctx.symState[id], STT_TLS);
}

// Merge sections

// Sets the offsets of the 32 shards and returns the size of all.
static u64 placeShards(Shard *shards, u64 align) {
  u64 off = 0;
  for (Shard &s : std::span(shards, 32)) {
    if (s.size)
      off = alignTo(off, align);
    s.off = off;
    off += s.size;
  }
  return off;
}

// Compares the reversed strings of n and m bytes that end at p and q, by 8 bytes at a time while both have that many.
static bool tailGreater(const u8 *p, u32 n, const u8 *q, u32 m) {
  u32 i = 0, common = std::min(n, m);
  for (; i + 8 <= common; i += 8)
    if (u64 a = read<u64>(p - i - 8), b = read<u64>(q - i - 8); a != b)
      return a > b;
  for (; i < common; ++i)
    if (u8 a = *(p - i - 1), b = *(q - i - 1); a != b)
      return a > b;
  return n > m;
}

// lld: MergeTailSection. For -O2: a string that is the end of another one needs no space. Returns the new shards and
// sets the offsets of all pieces of the old ones, which have the different strings.
static Shard *mergeTails(Ctx &ctx, Merged &g) {
  struct Tail {
    u64 key; // the last 8 bytes
    const u8 *end;
    u32 len;
    Shard::Piece *piece;
    bool operator<(const Tail &t) const { return key != t.key ? key > t.key : tailGreater(end, len, t.end, t.len); }
    bool endsWith(const Tail &t) const { return len >= t.len && !memcmp(end - t.len, t.end - t.len, t.len); }
  };
  u32 first[33] = {};
  for (u32 i = 0; i < 32; ++i)
    first[i + 1] = first[i] + g.shards[i].pieces.n;
  const u32 n = first[32];
  Vec<Tail> v{alloc<Tail>(n), n, n};
  parallelFor(ctx, 32, [&](size_t i) {
    Tail *t = &v[first[i]];
    for (Shard::Piece &p : g.shards[i].pieces) {
      u32 len = p.len - 1; // All strings end with a byte of 0.
      u64 key = 0;
      memcpy((u8 *)&key + 8 - std::min(len, 8u), p.p + len - std::min(len, 8u), std::min(len, 8u));
      *t++ = {key, p.p + len, len, &p};
    }
  });

  // Sample sort
  constexpr u32 numBuckets = 256;
  if (n < 8192)
    std::sort(v.begin(), v.end());
  else {
    std::vector<Tail> splitters;
    for (u32 i = 0; i < numBuckets * 16; ++i)
      splitters.push_back(v[u64(n) * i / (numBuckets * 16)]);
    std::sort(splitters.begin(), splitters.end());
    for (u32 i = 1; i < numBuckets; ++i)
      splitters[i - 1] = splitters[i * 16];
    splitters.resize(numBuckets - 1);
    std::vector<std::array<u32, numBuckets>> at(32); // counts, then positions, by shard and bucket
    u8 *bucket = alloc<u8>(n);
    parallelFor(ctx, 32, [&](size_t i) {
      for (u32 k = first[i]; k < first[i + 1]; ++k)
        ++at[i][bucket[k] = std::upper_bound(splitters.begin(), splitters.end(), v[k]) - splitters.begin()];
    });
    u32 begin[numBuckets + 1], pos = 0;
    for (u32 b = 0; b < numBuckets; ++b) {
      begin[b] = pos;
      for (u32 i = 0; i < 32; ++i)
        pos += std::exchange(at[i][b], pos);
    }
    begin[numBuckets] = n;
    Tail *sorted = alloc<Tail>(n);
    parallelFor(ctx, 32, [&](size_t i) {
      for (u32 k = first[i]; k < first[i + 1]; ++k)
        sorted[at[i][bucket[k]]++] = v[k];
    });
    parallelFor(ctx, numBuckets, [&](size_t b) { std::sort(sorted + begin[b], sorted + begin[b + 1]); });
    v.p = sorted;
  }

  // Strings with a common end are neighbors, the longest first. So one that does not end its predecessor ends none.
  u32 bound[33] = {};
  for (u32 i = 1; i <= 32; ++i) {
    bound[i] = std::max(bound[i - 1], u32(u64(n) * i / 32));
    while (bound[i] < n && bound[i] && v[bound[i] - 1].endsWith(v[bound[i]]))
      ++bound[i];
  }
  const u64 align = 1ull << g.p2align;
  Shard *shards = alloc<Shard>(32);
  parallelFor(ctx, 32, [&](size_t i) {
    Shard &s = shards[i];
    s.pieces.reserve(bound[i + 1] - bound[i]);
    const Tail *last = nullptr;
    for (u32 k = bound[i]; k < bound[i + 1]; ++k) {
      const Tail &t = v[k];
      if (u64 off = s.size - t.piece->len; last && last->endsWith(t) && !(off & (align - 1))) {
        t.piece->off = off;
        continue;
      }
      last = &t;
      t.piece->off = alignTo(s.size, align);
      s.size = t.piece->off + t.piece->len;
      s.pieces.push(*t.piece);
    }
  });
  g.size = placeShards(shards, align);
  parallelFor(ctx, 32, [&](size_t i) {
    for (u32 k = bound[i]; k < bound[i + 1]; ++k)
      v[k].piece->off += shards[i].off;
  });
  return shards;
}

static void mergeSections(Ctx &ctx) {
  std::unordered_map<u64, u32> parents; // Merge::key -> index into mergedSecs
  auto addMember = [&](Merge &m) {
    auto [it, inserted] = parents.try_emplace(m.key, ctx.mergedSecs.n);
    m.parent = it->second;
    if (inserted) {
      ctx.mergedSecs.push(new (alloc<Merged>()) Merged{});
      ctx.mergedSecs.back()->leader = m.sec;
    }
    Merged &g = *ctx.mergedSecs[m.parent];
    g.p2align = std::max(g.p2align, m.p2align);
    g.members.push(&m);
  };
  if (ctx.script->hasDescriptions)
    for (Merge *m : mergesInOrder(ctx))
      addMember(*m);
  else
    for (ObjFile *f : ctx.liveObjs)
      for (Merge &m : f->merges)
        if (f->stateOf(m.sec) & Live)
          addMember(m);

  // Sort the live pieces into shards, a chunk of members at a time, so that the lists of a shard are in input order.
  struct Ref {
    const u8 *p;
    u32 *out;
    u32 len, hash; // later len is the offset in the shard, or for -O2 the index of the piece
  };
  struct Chunk {
    Merged *parent;
    u32 first, last;
    Vec<Ref> refs[32];
  };
  std::vector<Chunk> chunks;
  struct Task {
    Merged *parent;
    u32 shard, firstChunk, lastChunk;
  };
  std::vector<Task> tasks;
  auto mergesTails = [&](const Merged &g) { return ctx.arg.optimize == 2 && g.leader->flags & SStrings; };
  for (Merged *g : ctx.mergedSecs) {
    u32 firstChunk = chunks.size(), pieces = 0;
    for (u32 i = 0, first = 0; i < g->members.n; ++i)
      if ((pieces += g->members[i]->numPieces) >= 4096 || i + 1 == g->members.n) {
        chunks.push_back({g, first, i + 1, {}});
        first = i + 1;
        pieces = 0;
      }
    for (u32 s = 0; s < 32; ++s)
      tasks.push_back({g, s, firstChunk, u32(chunks.size())});
  }
  parallelFor(ctx, chunks.size(), [&](size_t i) {
    Chunk &c = chunks[i];
    u32 numLive[32] = {};
    for (u32 k = c.first; k < c.last; ++k)
      for (const atomic<u32> &hash : std::span(c.parent->members[k]->hash, c.parent->members[k]->numPieces))
        if (u32 h = hash.load(relaxed); h & 1)
          ++numLive[h >> 27];
    for (u32 s = 0; s < 32; ++s)
      c.refs[s].reserve(numLive[s]);
    for (u32 k = c.first; k < c.last; ++k) {
      const Merge &m = *c.parent->members[k];
      const u8 *data = m.data;
      for (u32 i = 0; i < m.numPieces; ++i)
        if (u32 h = m.hash[i].load(relaxed); h & 1)
          c.refs[h >> 27].push({data + m.off[i], &m.out[i], m.off[i + 1] - m.off[i], h});
    }
  });
  parallelFor(ctx, tasks.size(), [&](size_t i) {
    Task &t = tasks[i];
    Shard &shard = t.parent->shards[t.shard];
    u64 align = u64(1) << t.parent->p2align;
    const bool tails = mergesTails(*t.parent);
    u32 num = 0;
    for (u32 c = t.firstChunk; c < t.lastChunk; ++c)
      num += chunks[c].refs[t.shard].n;
    if (!num)
      return;
    struct Slot {
      u32 hash, piece; // piece: index + 1
    };
    u32 mask = std::bit_ceil(num * 3 / 2) - 1;
    Slot *slots = alloc<Slot>(mask + 1);
    shard.pieces.reserve(num);
    for (u32 c = t.firstChunk; c < t.lastChunk; ++c) {
      Vec<Ref> &refs = chunks[c].refs[t.shard];
      for (u32 k = 0; k < refs.n; ++k) {
        if (k + 8 < refs.n)
          prefetch(&slots[refs[k + 8].hash >> 1 & mask]);
        Ref &r = refs[k];
        for (u32 at = r.hash >> 1 & mask;; at = (at + 1) & mask) {
          Slot &slot = slots[at];
          if (!slot.piece) {
            shard.size = alignTo(shard.size, align);
            shard.pieces.push({r.p, r.len, u32(shard.size)});
            slot = {r.hash, shard.pieces.n};
            shard.size += r.len;
            if (shard.size > UINT32_MAX)
              unsupported(ctx, "a merged section of 4 GiB or more");
          } else if (Shard::Piece &q = shard.pieces[slot.piece - 1];
                     slot.hash != r.hash || q.len != r.len || memcmp(q.p, r.p, r.len))
            continue;
          r.len = tails ? slot.piece - 1 : shard.pieces[slot.piece - 1].off;
          break;
        }
      }
    }
  });
  for (Merged *g : ctx.mergedSecs) {
    g->size = placeShards(g->shards, u64(1) << g->p2align);
    if (g->size > UINT32_MAX)
      unsupported(ctx, "a merged section of 4 GiB or more");
  }
  std::vector<Shard *> merged(ctx.mergedSecs.n);
  for (u32 i = 0; i < merged.size(); ++i)
    if (mergesTails(*ctx.mergedSecs[i]))
      merged[i] = mergeTails(ctx, *ctx.mergedSecs[i]);
  parallelFor(ctx, chunks.size(), [&](size_t i) {
    const bool tails = mergesTails(*chunks[i].parent);
    for (u32 s = 0; s < 32; ++s)
      for (const Shard &shard = chunks[i].parent->shards[s]; Ref &r : chunks[i].refs[s])
        *r.out = tails ? shard.pieces[r.len].off : r.len + shard.off;
  });
  for (u32 i = 0; i < merged.size(); ++i)
    if (merged[i])
      std::copy_n(merged[i], 32, ctx.mergedSecs[i]->shards);
}

u64 yauld::mergedOffset(Ctx &ctx, const ObjFile &f, const Sec &s, u64 off) {
  const Merge &m = f.merges[s.relOff];
  u32 k = pieceAt(m, off);
  return offsetOf(ctx, *ctx.mergedSecs[m.parent]->leader) + m.out[k] + (off - m.off[k]);
}

// Output sections from input sections

namespace {
struct ClassInfo {
  u64 first = ~0ull; // position of its first section
  u32 type = 0;
  u16 flags = 0;
  i32 entsize = -1;
  u8 p2align = 0;
  bool badType = false;
};
struct ClassInfos {
  std::vector<ClassInfo> v;
  Vec<std::tuple<u32, i64, u32, u32, u32>> ordered; // class, priority, position in liveObjs, RunRef::first, linkedTo
};
} // namespace

static void commit(Ctx &ctx, ClassInfo &c, const ClassInfo &d) {
  if (c.entsize < 0) {
    u64 first = std::min(c.first, d.first);
    c = d;
    c.first = first;
    return;
  }
  c.first = std::min(c.first, d.first);
  if (c.type != d.type) {
    c.badType |= !mergesToProgbits(ctx, c.type) || !mergesToProgbits(ctx, d.type);
    c.type = SHT_PROGBITS;
  }
  c.badType |= d.badType;
  c.badType |= (c.flags ^ d.flags) & STls;
  c.flags |= d.flags;
  c.p2align = std::max(c.p2align, d.p2align);
  if (c.entsize != d.entsize)
    c.entsize = 0;
}

static u64 place(const Run &r, u64 pos) {
  for (u32 k = 0; k < r.numSegs; ++k)
    pos = alignTo(pos, 1ull << r.segs[k].p2) + r.segs[k].size;
  return pos;
}

// lld: getPriority. The N of .init_array.N, 65535 - N for .ctors.N, or 65536
int yauld::priority(string_view name) {
  size_t pos = name.rfind('.');
  int v = 65536;
  const char *b = name.data() + pos + 1, *e = name.data() + name.size();
  if (int n; pos != string::npos && std::from_chars(b, e, n).ptr == e && b != e)
    v = pos == strlen(".ctors") && (name.starts_with(".ctors") || name.starts_with(".dtors")) ? 65535 - n : n;
  return v;
}

// lld: compCtors. .ctors and .dtors run backwards. The sections in crtbegin.o and crtend.o mark their ends.
i64 yauld::ctorsPriority(const ObjFile &f, string_view name) {
  string_view s = f.member.empty() ? f.path : f.member;
  s.remove_prefix(s.rfind('/') + 1);
  auto isCrt = [&](string_view which) {
    string_view t = s;
    if (!t.ends_with(".o"))
      return false;
    t.remove_suffix(2);
    if (t.starts_with("clang_rt."))
      return t.substr(strlen("clang_rt.")).starts_with(which);
    return t.starts_with(which) && t.size() <= which.size() + 1;
  };
  return (isCrt("crtbegin") ? -1ll << 40 : isCrt("crtend") ? 1ll << 40 : 0) - priority(name);
}

// Returns the size of the output section.
static u64 placeOrdered(Ctx &ctx, u32 cls) {
  u64 at = 0;
  for (RunRef &r : ctx.classRuns[cls]) {
    const Sec &s = r.file->secs[r.first];
    at = alignTo(at, 1ull << placedAlign(ctx, *r.file, s));
    r.file->secOff[r.first] = at;
    r.end = at += placedSize(ctx, *r.file, s);
  }
  return at;
}

[[noreturn]] static void failTypes(Ctx &ctx, u32 cls) {
  fatal(ctx, withoutRecovery(ctx, "incompatible types or flags of input sections for " + str(className(ctx, cls))));
}

// Adds a section of synFile or copyFile to the end of its output section. As in lld, one that is not needed still has a
// say in the attributes of the output section.
static void append(Ctx &ctx, ObjFile &f, u32 i, bool needed = true) {
  const Sec &s = f.secs[i];
  if (needed)
    f.state[i].store(Live, relaxed);
  if (ctx.script->hasDescriptions) { // which has a place for those of synFile already
    if (&f == ctx.copyFile)
      addSection(ctx, f, i);
    return;
  }
  int &out = ctx.outOfClass[s.osec];
  const bool isNew = out < 0;
  if (isNew && !needed)
    return;
  if (isNew) {
    out = ctx.outs.size();
    ctx.outs.emplace_back();
  }
  OutSec &o = ctx.outs[out];
  const u32 type = secType(s.type);
  if (isNew) {
    o.name = className(ctx, s.osec);
    o.cls = s.osec;
    o.type = type;
    o.entsize = s.entsize;
  } else {
    if (o.type != type && (!mergesToProgbits(ctx, o.type) || !mergesToProgbits(ctx, type)))
      failTypes(ctx, s.osec);
    o.type = o.type == type ? type : u32(SHT_PROGBITS);
    o.entsize = o.entsize == s.entsize ? s.entsize : 0;
  }
  o.flags |= outFlags(s.flags);
  o.align = std::max(o.align, 1u << s.p2align);
  if (!needed)
    return;
  f.state[i].store(Live, relaxed);
  f.secOff[i] = alignTo(o.size, 1ull << s.p2align);
  o.size = f.secOff[i] + placedSize(ctx, f, s);
  ctx.classRuns[s.osec].push({&f, o.size, i, i});
}

static u32 checkedSize(Ctx &ctx, u64 size, string_view name) {
  if (size > UINT32_MAX)
    unsupported(ctx, "a size of 4 GiB or more for " + str(name));
  return size;
}

// Without SECTIONS it is the last section of its output section.
static void resize(Ctx &ctx, Synthetic s, u64 size) {
  Sec &sec = synSec(ctx, s);
  sec.size = checkedSize(ctx, size, ctx.synFile->names[firstSec + s]);
  if (ctx.script->hasDescriptions)
    return;
  u64 end = ctx.synFile->secOff[firstSec + s] + size;
  ctx.classRuns[sec.osec].back().end = synOut(ctx, s)->size = end;
}

static void layoutInputs(Ctx &ctx) {
  u32 nc = numClasses(ctx);
  PerThread<ClassInfos> infos;
  PerThread<Vec<u32>> runOf;
  std::vector<u8> isOrdered(nc);
  for (u32 c : {OInitArray, OFiniArray, OCtors, ODtors})
    isOrdered[c] = true;
  for (u32 i = 0; ctx.hasLinkOrder && i < ctx.liveObjs.n; ++i)
    for (Dependent d : ctx.liveObjs[i]->dependents)
      if (hasPlace(ctx, *ctx.liveObjs[i], d.sec))
        isOrdered[ctx.liveObjs[i]->secs[d.sec].osec] = true;
  std::vector<Vec<Run>> fileRuns(ctx.liveObjs.n);
  parallelFor(ctx, ctx.liveObjs.n, [&](size_t pos) {
    ObjFile &f = *ctx.liveObjs[pos];
    Vec<Run> &runs = fileRuns[pos];
    auto &[info, orderedSecs] = *infos;
    info.resize(nc);
    Vec<u32> &of = *runOf;
    of.reserve(nc); // zeros
    bool anyOrdered = false;
    for (u32 i = firstSec; i < f.numSecs; ++i) {
      const bool isFolded = f.state[i].load(relaxed) & Folded; // as in lld, it still has a say in the attributes
      if (!hasPlace(ctx, f, i) && !isFolded)
        continue;
      const Sec &s = f.secs[i];
      u8 p2 = placedAlign(ctx, f, s);
      commit(ctx, info[s.osec], {u64(pos) << 32 | i, secType(s.type), s.flags, s.entsize, p2, false});
      if (isFolded)
        continue;
      if (!of[s.osec]) {
        if (isOrdered[s.osec]) {
          anyOrdered = true;
          continue;
        }
        runs.push({s.osec, 0, i, i, {}, 0});
        of[s.osec] = runs.n;
      }
      Run &r = runs[of[s.osec] - 1];
      r.last = i;
      u64 size = placedSize(ctx, f, s);
      if (!r.numSegs || p2 > r.segs[r.numSegs - 1].p2) {
        if (r.numSegs == std::size(r.segs))
          unsupported(ctx, f.name() + ": more than 8 increasing alignments");
        r.segs[r.numSegs++] = {size, p2};
      } else
        r.segs[r.numSegs - 1].size = alignTo(r.segs[r.numSegs - 1].size, 1ull << p2) + size;
    }
    for (Run &r : runs)
      of[r.cls] = 0;
    for (u32 h = 1; anyOrdered && h < f.numShdrs; ++h)
      if (u32 i = f.secIdx[h]; i >= firstSec && hasPlace(ctx, f, i) && isOrdered[f.secs[i].osec]) {
        const char *name = f.shstrtab + f.shdrs[h].name;
        u32 cls = f.secs[i].osec;
        orderedSecs.push({cls,
                          cls == OInitArray || cls == OFiniArray ? priority(name)
                          : cls == OCtors || cls == ODtors       ? ctorsPriority(f, name)
                                                                 : 0,
                          u32(pos), i, f.secs[i].flags & SLinkOrder ? f.secIdx[f.shdrs[h].link] : 0});
      }
  });

  std::vector<ClassInfo> info(nc);
  infos.each([&](ClassInfos &c) {
    for (u32 i = 0; i < c.v.size(); ++i)
      if (c.v[i].entsize >= 0)
        commit(ctx, info[i], c.v[i]);
  });
  std::vector<u32> order;
  for (u32 c = 0; c < nc; ++c)
    if (info[c].entsize >= 0 && c != OStripped)
      order.push_back(c);
  std::sort(order.begin(), order.end(), [&](u32 a, u32 b) { return info[a].first < info[b].first; });
  ctx.outOfClass.assign(nc, -1);
  for (u32 c : order) {
    const ClassInfo &i = info[c];
    if (i.badType)
      failTypes(ctx, c);
    ctx.outOfClass[c] = ctx.outs.size();
    OutSec &o = ctx.outs.emplace_back();
    o.name = className(ctx, c);
    o.cls = c;
    o.type = i.type;
    o.align = 1u << i.p2align;
    o.entsize = i.entsize;
    o.flags = outFlags(i.flags);
  }

  ctx.classRuns.resize(nc);
  std::vector<u64> at(nc);
  for (u32 pos = 0; pos < ctx.liveObjs.n; ++pos)
    for (Run &r : fileRuns[pos]) {
      r.start = at[r.cls];
      at[r.cls] = place(r, r.start);
      ctx.classRuns[r.cls].push({ctx.liveObjs[pos], at[r.cls], r.first, r.last});
    }

  parallelFor(ctx, ctx.liveObjs.n, [&](size_t pos) {
    ObjFile &f = *ctx.liveObjs[pos];
    Vec<u32> &of = *runOf;
    of.reserve(nc);
    Vec<Run> &runs = fileRuns[pos];
    for (u32 k = 0; k < runs.n; ++k)
      of[runs[k].cls] = k + 1;
    for (u32 i = firstSec; i < f.numSecs; ++i) {
      const Sec &s = f.secs[i];
      if (!hasPlace(ctx, f, i) || !of[s.osec]) // or its class is ordered
        continue;
      u64 &p = runs[of[s.osec] - 1].start;
      p = alignTo(p, 1ull << placedAlign(ctx, f, s));
      f.secOff[i] = p;
      p += placedSize(ctx, f, s);
    }
  });

  std::vector<std::tuple<u32, i64, u32, u32, u32>> found;
  infos.each([&](ClassInfos &c) { found.insert(found.end(), c.ordered.begin(), c.ordered.end()); });
  std::sort(found.begin(), found.end());
  for (auto [c, prio, pos, i, linkedTo] : found)
    ctx.classRuns[c].push({ctx.liveObjs[pos], 0, i, i, linkedTo});
  for (u32 c : order)
    ctx.outs[ctx.outOfClass[c]].size = isOrdered[c] ? placeOrdered(ctx, c) : at[c];
  // Folding may leave no section with SHF_LINK_ORDER of an output section.
  if (ctx.folded.n && std::erase_if(ctx.outs, [&](const OutSec &o) { return !ctx.classRuns[o.cls].n; })) {
    std::fill(ctx.outOfClass.begin(), ctx.outOfClass.end(), -1);
    for (u32 i = 0; i < ctx.outs.size(); ++i)
      ctx.outOfClass[ctx.outs[i].cls] = i;
  }
}

// Demotion, GOT and PLT slots, .symtab, .dynsym

static void demoteSymbols(Ctx &ctx) {
  parallelForSymbols(ctx, [&](u32 id) {
    u32 st = ctx.symState[id], kind = st & KindMask;
    if (kind == KDefined) {
      if (Sec *s = ctx.symSec[id]; s && !(ctx.objs[s->file]->stateOf(s) & Live)) {
        st = (st & ~(KindMask | UsedInObj)) | KUndef;
        if (st & Weak)
          st &= ~BindingMask;
        ctx.symSec[id] = nullptr;
        ctx.symFlags[id].store(ctx.symFlags[id].load(relaxed) & ~Plain, relaxed);
      }
    } else if (kind == KLazy) {
      st = (st & ~(KindMask | VersionLocal)) | KUndef;
      ctx.symDef[id] = {};
    } else if (kind == KShared && !dsoOf(ctx, id).needed.load(relaxed)) {
      // The dynamic linker resolves an ifunc of a shared library; here it is a function.
      u32 type = typeOf(ctx, id);
      st = withType((st & ~(KindMask | BindingMask)) | KUndef | Weak, type == STT_GNU_IFUNC ? STT_FUNC : type);
      ctx.symDef[id] = {};
    }
    ctx.symState[id] = st;
    if ((st & KindMask) == KUndef && kind != KUndef)
      traceSymbol(ctx, id, st, ctx.symDef[id].file, "reference to");
    // lld: isPreemptible, also for undefined symbols that are not weak
    if ((st & KindMask) != KDefined && !(st & VisMask) && ((st & KindMask) == KShared || ctx.dynamicUndefined) &&
        !(ctx.symFlags[id].load(relaxed) & Preempt))
      ctx.symFlags[id].fetch_or(Preempt, relaxed);
  });
}

bool yauld::localInSymtab(const ObjFile &f, u32 i) {
  if (f.localLen[i] == noName)
    return false;
  const ElfSym &sym = f.syms[i];
  u32 s = f.secOf(sym);
  if (s < firstSec)
    return s == noSec;
  if (!(f.state[s].load(relaxed) & Live))
    return false;
  if (!(f.secs[s].flags & SPieces))
    return true;
  const Merge &m = f.merges[f.secs[s].relOff];
  return m.hash[pieceAt(m, sym.value)].load(relaxed) & 1;
}

namespace {
struct Vernaux {
  u32 id = 0;
  bool weak = true;
};
} // namespace

constexpr u32 verdefSize = sizeof(Elf64_Verdef) + sizeof(Elf64_Verdaux);

static u32 hashSysV(string_view s) {
  u32 h = 0;
  for (char c : s) {
    h = (h << 4) + u8(c);
    h ^= h >> 24 & 0xf0;
  }
  return h & 0x0fffffff;
}

// lld: addCopyRelSymbol. Whether the symbol of the shared library is read-only at run time
static bool isReadOnly(const DsoFile &d, u64 va) {
  const Ehdr &eh = *(const Ehdr *)d.data;
  for (const Phdr &p : std::span((const Phdr *)(d.data + eh.phoff), eh.phnum))
    if ((p.type == PT_LOAD || p.type == PT_GNU_RELRO) && !(p.flags & PF_W) && va - p.vaddr < p.memsz)
      return true;
  return false;
}

namespace {
struct CopySlot {
  Sec sec;
  u64 size;
  string_view name;
};
} // namespace

static void copySymbol(Ctx &ctx, u32 id, Vec<CopySlot> &secs) {
  const DsoFile &d = dsoOf(ctx, id);
  const ElfSym &sym = elfSym(ctx, id);
  const Ehdr &eh = *(const Ehdr *)d.data;
  u64 align = sym.value ? sym.value & -sym.value : 1ull << 63;
  if (sym.shndx && sym.shndx < eh.shnum)
    align = std::min<u64>(align, ((const Shdr *)(d.data + eh.shoff))[sym.shndx].addralign);
  if (!sym.size || !align || align > UINT32_MAX) {
    string msg = "cannot create a copy relocation for symbol " + demangleId(ctx, id);
    if (sym.size)
      fatal(ctx, withoutRecovery(ctx, msg));
    diag(ctx, {ctx.copiedSyms.n}, msg);
  }
  const Synthetic place = isReadOnly(d, sym.value) ? SynBssRelRo : SynBss;
  Sec s{};
  s.osec = synSec(ctx, place).osec;
  s.flags = SAlloc | SWrite | SNobits;
  s.p2align = __builtin_ctzll(align | 1ull << 32);
  s.type = SHT_NOBITS;
  secs.push({s, sym.size, place == SynBss ? ".bss" : ".bss.rel.ro"});
  auto define = [&](u32 id, bool alias) {
    ctx.symState[id] = (ctx.symState[id] & ~KindMask) | KDefined | UsedInObj;
    if (ctx.symFlags[id].load(relaxed) & NeedPlt)
      unsupported(ctx, "a call to " + str(symName(ctx, id)) + ", which has a copy relocation");
    ctx.copiedSyms.push({id, firstSec + secs.n - 1, alias});
  };
  define(id, false);
  // The aliases move, too.
  for (u32 i = d.firstGlobal; i < d.numSyms; ++i) {
    const ElfSym &s = d.syms[i];
    if (s.shndx == SHN_UNDEF || s.shndx == SHN_ABS || s.type() == STT_TLS || s.value != sym.value)
      continue;
    u32 alias = d.symId[i - d.firstGlobal];
    if (!alias)
      alias = findSymbol(ctx, d.strtab + s.name);
    if (alias && kindOf(ctx, alias) == KShared)
      define(alias, true);
  }
}

// Defines the symbols of shared libraries that the code of an executable refers to as if it had them.
static void defineSharedSymbols(Ctx &ctx) {
  Vec<CopySlot> secs;
  for (u32 id : ctx.symVector)
    if (u16 fl = ctx.symFlags[id].load(relaxed); fl & (NeedCopy | NeedAddress) && kindOf(ctx, id) == KShared) {
      if (fl & NeedCopy)
        copySymbol(ctx, id, secs);
      else
        ctx.symState[id] = (ctx.symState[id] & ~KindMask) | KDefined;
    }
  ObjFile &f = *(ctx.copyFile = addInternalObj(ctx, secs.n));
  for (u32 i = 0; i < secs.n; ++i) {
    Sec &s = f.secs[firstSec + i] = secs[i].sec;
    s.file = f.id;
    setSize(ctx, s, secs[i].size);
    f.names[firstSec + i] = secs[i].name;
    append(ctx, f, firstSec + i);
  }
  for (const CopiedSym &c : ctx.copiedSyms)
    ctx.symSec[c.id] = &f.secs[c.sec];
}

// lld: addSectionSymbols. Returns the id of the file of the symbol: that of the first section of the last description
// with one, or 0, the linker, for .interp and merged sections. An output section with other synthetic sections only has
// no symbol.
static std::optional<u32> fileOfSectionSym(Ctx &ctx, const OutSec &o) {
  std::optional<u32> file;
  forEachOf<InputDesc>(o.desc->commands, [&](InputDesc &in) {
    for (const RunRef &r : in.sections) {
      const Sec &s = r.file->secs[r.first];
      const bool isInterp = &s == &synSec(ctx, SynInterp); // not live yet, but it will be
      if (isInterp || (s.type != SHT_RELA && hasPlace(ctx, *r.file, r.first) && (r.file->shdrs || s.flags & SPieces))) {
        file = isInterp || s.flags & SPieces ? 0 : r.file->id;
        break;
      }
    }
  });
  return file;
}

// lld: sortSymTabSymbols. The symbols of sections and resolvers follow the other local symbols of their file, as do
// localized ones without an STT_FILE symbol.
static void orderLocals(Ctx &ctx, const std::vector<u32> &sectionFiles) {
  std::vector<std::vector<u32>> groups; // of indices
  std::unordered_map<u32, u32> groupOf; // by the id of the file
  u32 next = 1;
  auto add = [&](u32 file, u32 n = 1) {
    auto [it, inserted] = groupOf.try_emplace(file, groups.size());
    if (inserted)
      groups.emplace_back();
    for (; n; --n)
      groups[it->second].push_back(next++);
  };
  for (ObjFile *f : ctx.liveObjs)
    if (f->numLocals)
      add(f->id, f->numLocals);
  if (next == ctx.numLocalSyms)
    return;
  for (u32 file : sectionFiles)
    add(file);
  for (const Ifunc &f : ctx.ifuncs)
    if (f.isCanonical)
      add(fileOfIfunc(ctx, f).id);
  for (u32 id : ctx.symVector)
    if (!ctx.hasFileSym && symtabPart(ctx, id) == Localized)
      add(ctx.symDef[id].file);
  ctx.localOrder.resize(ctx.numLocalSyms);
  std::iota(ctx.localOrder.begin(), ctx.localOrder.end(), 0);
  u32 to = 1;
  for (auto &g : groups)
    for (u32 from : g)
      ctx.localOrder[from] = to++;
}

// For relocations in the output
static void indexSymbols(Ctx &ctx) {
  auto final = [&](u32 i) { return i < ctx.localOrder.size() ? ctx.localOrder[i] : i; };
  ctx.symIndex = allocBound<u32>(ctx.symBound);
  parallelFor(ctx, ctx.symChunks.n, [&](size_t c) {
    SymChunk s = ctx.symChunks[c];
    for (size_t i = c * symChunkSize, e = std::min<size_t>(ctx.symVector.n, i + symChunkSize); i < e; ++i)
      if (u32 id = ctx.symVector[i]; SymtabPart part = symtabPart(ctx, id))
        ctx.symIndex[id] = final(part == Global ? s.global++ : s.localized++);
  });
  std::vector<u32> ofClass(numClasses(ctx));
  for (u32 i = 0; i < ctx.sectionSyms.size(); ++i)
    ofClass[ctx.sectionSyms[i]] = final(ctx.firstResolver - ctx.sectionSyms.size() + i);
  parallelFor(ctx, ctx.liveObjs.n, [&](size_t pos) {
    ObjFile &f = *ctx.liveObjs[pos];
    f.localIndex = alloc<u32>(f.firstGlobal);
    u32 next = f.localStart + !f.fileSym.empty();
    for (u32 i = 1; i < f.firstGlobal; ++i)
      if (localInSymtab(f, i))
        f.localIndex[i] = final(next++);
      else if (u32 s = f.secOf(f.syms[i]); f.syms[i].type() == STT_SECTION && f.state[s].load(relaxed) & Live)
        f.localIndex[i] = ofClass[f.secs[s].osec];
  });
}

static Slots &addSlots(Ctx &ctx, u32 id) {
  u32 &i = ctx.slotsOfSym[id];
  if (!i) {
    i = ctx.slots.n;
    ctx.slots.push({});
  }
  return ctx.slots[i];
}

static void countSymbols(Ctx &ctx) {
  if (ctx.definesShared)
    defineSharedSymbols(ctx);
  ctx.symChunks.reserve(divCeil(ctx.symVector.n, symChunkSize));
  ctx.symChunks.n = divCeil(ctx.symVector.n, symChunkSize);
  std::vector<Vec<u32>> dyn(ctx.symChunks.n), needs(ctx.symChunks.n);
  parallelFor(ctx, ctx.symChunks.n + ctx.liveObjs.n, [&](size_t c) {
    if (c >= ctx.symChunks.n) {
      ObjFile &f = *ctx.liveObjs[c - ctx.symChunks.n];
      u32 n = 0;
      u64 names = 0;
      for (u32 i = 1; i < f.firstGlobal; ++i)
        if (localInSymtab(f, i)) {
          ++n;
          names += f.localLen[i] ? f.localLen[i] + 1 : 0;
        }
      if (ctx.arg.relocatable && n && !f.hasFile && ctx.arg.discard != Config::DiscardAll) {
        f.fileSym = f.member.empty() ? f.path : f.member;
        f.fileSym.remove_prefix(f.fileSym.rfind('/') + 1);
        ++n;
        names += f.fileSym.size() + 1;
      }
      f.numLocals = n;
      f.localNameSize = names;
      return;
    }
    SymChunk s{};
    for (size_t i = c * symChunkSize, e = std::min<size_t>(ctx.symVector.n, i + symChunkSize); i < e; ++i) {
      u32 id = ctx.symVector[i];
      u16 fl = ctx.symFlags[id].load(relaxed);
      if (fl & NeedMask)
        needs[c].push(id);
      SymtabPart part = symtabPart(ctx, id);
      if (part == NotInSymtab)
        continue;
      ++(part == Global ? s.global : s.localized);
      u32 len = nameInSymtab(ctx, id).size();
      s.name += len ? len + 1 : 0;
      if (ctx.hasDynsym && part == Global && (ctx.symState[id] & Exported || fl & Preempt))
        dyn[c].push(id);
    }
    ctx.symChunks[c] = s;
  });

  auto addGot = [&](u32 id, LocalSym local, GotUse use) {
    ctx.gotEntries.push({id, local, use, false});
    u32 slot = ctx.gotEntries.n;
    if (use != GotAddress && use != GotTlsIe)
      ctx.gotEntries.push({id, local, use, true});
    return slot;
  };
  if (ctx.needsTlsLd)
    addGot(0, {}, GotTlsLd); // the first entry
  ctx.slotsOfSym = allocBound<u32>(ctx.symBound);
  ctx.slots.push({});
  auto allocate = [&](u32 id, LocalSym local, bool isIfunc, u16 fl, Slots &s) {
    if (isIfunc) {
      ctx.ifuncs.push({id, local, bool(fl & NeedAddress), 0});
      fl = fl & NeedAddress ? fl & ~NeedPlt : 0;
    }
    for (GotUse use : {GotAddress, GotTlsDesc, GotTlsGd, GotTlsIe})
      if (fl & NeedGot << use)
        s.got[use] = addGot(id, local, use);
    if (fl & NeedPlt) {
      ctx.pltSyms.push(id);
      s.plt = ctx.pltSyms.n;
    }
  };
  for (auto &v : needs)
    for (u32 id : v) {
      u16 fl = ctx.symFlags[id].load(relaxed);
      allocate(id, {}, !(fl & Preempt) && targetOf(ctx, id).ifunc, fl,
               addSlots(ctx, id)); // spares typeOf() a cache miss
    }
  for (LocalNeed &n : ctx.localNeeds)
    allocate(0, n.local, ctx.liveObjs[n.local.file]->syms[n.local.sym].type() == STT_GNU_IFUNC, n.flags, n.slots);
  for (u32 i = 0; i < ctx.ifuncs.n; ++i) {
    Ifunc &f = ctx.ifuncs[i];
    f.plt = ctx.pltSyms.n + i + 1;
    ctx.numResolvers += f.isCanonical;
    Slots &s = f.id ? addSlots(ctx, f.id) : findLocalNeed(ctx, f.local)->slots;
    s.plt = f.plt;
    if (!f.isCanonical)
      s.got[GotAddress] = inGotPlt | f.plt;
  }

  // Indices in .symtab and offsets in .strtab: locals, localized globals, globals.
  u32 index = 1, localized = 0;
  u64 name = 1;
  bool anyFile = false;
  for (ObjFile *f : ctx.liveObjs) {
    f->localStart = index;
    if (name > UINT32_MAX)
      unsupported(ctx, "a string table of 4 GiB or more");
    f->localName = name;
    index += f->numLocals;
    name += f->localNameSize;
    anyFile |= f->hasFile;
  }
  std::vector<u32> sectionFiles;
  for (u32 i = 0; ctx.arg.copyRelocs && i < ctx.outs.size(); ++i)
    if (auto file = fileOfSectionSym(ctx, ctx.outs[i])) {
      ctx.sectionSyms.push_back(ctx.outs[i].cls);
      sectionFiles.push_back(*file);
    }
  index += ctx.sectionSyms.size();
  ctx.firstResolver = index;
  ctx.resolverNames = name;
  index += ctx.numResolvers;
  for (const Ifunc &f : ctx.ifuncs)
    name += f.isCanonical ? nameOfIfunc(ctx, f).size() + 1 : 0;
  for (SymChunk &s : ctx.symChunks)
    localized += s.localized;
  ctx.hasFileSym = localized && anyFile;
  index += ctx.hasFileSym;
  u32 global = index + localized;
  ctx.numLocalSyms = global;
  for (SymChunk &s : ctx.symChunks) {
    SymChunk n = s;
    s = {index, global, name};
    index += n.localized;
    global += n.global;
    name += n.name;
  }
  ctx.numSymtab = global;
  if (name > UINT32_MAX)
    unsupported(ctx, "a string table of 4 GiB or more");
  ctx.strtabSize = name;
  if (!ctx.arg.stripAll && (!ctx.hasFileSym || ctx.numResolvers || ctx.arg.copyRelocs))
    orderLocals(ctx, sectionFiles);
  if (ctx.arg.copyRelocs)
    indexSymbols(ctx);

  u32 lastVersion = ctx.arg.versions.size() - 1;
  std::vector<std::vector<Vernaux>> vernauxs(ctx.dsos.size());
  for (auto &v : dyn)
    for (u32 id : v) {
      ctx.dynSyms.push({id, u32(ctx.dynstr.data.size())});
      ctx.dynstr.data.append(symName(ctx, id));
      ctx.dynstr.data += '\0';
      if (!isOfDso(ctx, id))
        continue;
      DsoFile &d = dsoOf(ctx, id);
      u32 ver = d.versionOf(ctx.symDef[id].sym) & 0x7fff;
      if (ver == VER_NDX_GLOBAL)
        continue;
      auto &x = vernauxs[d.id];
      x.resize(d.verdefs.n);
      if (!x[ver].id)
        x[ver].id = ++lastVersion;
      x[ver].weak &= bool(ctx.symState[id] & Weak);
    }

  // .gnu.version_d: the file, then the named versions
  if (u32 n = ctx.arg.versions.size() - 1; n > 1 && ctx.hasDynsym) {
    ctx.verdef.reserve(verdefSize * n);
    ctx.verdef.n = verdefSize * n;
    for (u32 i = 1; i <= n; ++i) {
      string_view name = i > 1 ? ctx.arg.versions[i].name : ctx.arg.soname.empty() ? ctx.arg.output : ctx.arg.soname;
      u8 *p = ctx.verdef.p + verdefSize * (i - 1);
      write<Elf64_Verdef>(p,
                          {1, u16(i == 1 ? VER_FLG_BASE : 0), u16(i), 1, hashSysV(name), 20, i < n ? verdefSize : 0});
      write<Elf64_Verdaux>(p + 20, {ctx.dynstr.add(str(name)), 0});
    }
  }
  struct Aux {
    u32 hash;
    u16 flags, id;
    u32 name;
  };
  std::vector<std::pair<u32, std::vector<Aux>>> needed;
  for (DsoFile *d : ctx.liveDsos) {
    auto &x = vernauxs[d->id];
    if (x.empty())
      continue;
    auto &[file, auxs] = needed.emplace_back();
    file = ctx.dynstr.add(str(d->soname));
    bool glibc2 = false;
    d->vernaux = alloc<u32>(x.size());
    for (u32 i = 0; i < x.size(); ++i) {
      if (!x[i].id)
        continue;
      d->vernaux[i] = x[i].id;
      glibc2 |= d->soname.starts_with("libc.so.") && string_view(d->verdefs[i]).starts_with("GLIBC_2.");
      auxs.push_back(
          {hashSysV(d->verdefs[i]), u16(x[i].weak ? VER_FLG_WEAK : 0), u16(x[i].id), ctx.dynstr.add(d->verdefs[i])});
    }
    if (glibc2 && ctx.arg.relrGlibc) {
      const char *v = "GLIBC_ABI_DT_RELR";
      auxs.push_back({hashSysV(v), 0, u16(++lastVersion), ctx.dynstr.add(v)});
    }
  }
  u32 total = 0, k = 0;
  for (auto &n : needed)
    total += 16 + 16 * n.second.size();
  ctx.verneed.reserve(total);
  ctx.verneed.n = total;
  u8 *vn = ctx.verneed.p, *va = vn + 16 * needed.size();
  for (auto &[file, auxs] : needed) {
    write<Elf64_Verneed>(vn, {1, u16(auxs.size()), file, u32(va - vn), ++k == needed.size() ? 0u : 16u});
    vn += 16;
    for (u32 i = 0; i < auxs.size(); ++i, va += 16)
      write<Elf64_Vernaux>(va,
                           {auxs[i].hash, auxs[i].flags, auxs[i].id, auxs[i].name, i + 1 == auxs.size() ? 0u : 16u});
  }
  ctx.numVerneed = needed.size();
}

// Also sorts the symbols.
static void buildGnuHash(Ctx &ctx) {
  auto mid = std::stable_partition(ctx.dynSyms.begin(), ctx.dynSyms.end(),
                                   [&](const DynSym &s) { return kindOf(ctx, s.id) != KDefined; });
  u32 numHashed = ctx.dynSyms.end() - mid;
  u32 nb = std::max(numHashed / 4, 1u);
  struct Entry {
    u32 bucket, name, hash, id;
  };
  std::vector<Entry> v;
  for (DynSym *s = mid; s != ctx.dynSyms.end(); ++s) {
    u32 h = 5381;
    for (char c : symName(ctx, s->id))
      h = h * 33 + u8(c);
    v.push_back({h % nb, s->name, h, s->id});
  }
  std::sort(v.begin(), v.end(),
            [](const Entry &a, const Entry &b) { return std::tie(a.bucket, a.name) < std::tie(b.bucket, b.name); });
  for (u32 i = 0; i < v.size(); ++i)
    mid[i] = {v[i].id, v[i].name};

  u32 words = numHashed ? std::bit_floor(numHashed * 12 / 64) * 2 : 1, first = ctx.dynSyms.n + 1 - numHashed;
  words = std::max(words, 1u);
  ctx.gnuHash.reserve(4 + 2 * words + nb + numHashed);
  ctx.gnuHash.n = 4 + 2 * words + nb + numHashed;
  u32 *g = ctx.gnuHash.p, *buckets = g + 4 + 2 * words, *values = buckets + nb;
  g[0] = nb;
  g[1] = first;
  g[2] = words;
  g[3] = 26;
  for (u32 i = 0; i < v.size(); ++i) {
    u32 h = v[i].hash, w = h / 64 & (words - 1);
    u8 *b = (u8 *)(g + 4) + 8 * w;
    write<u64>(b, read<u64>(b) | 1ull << h % 64 | 1ull << (h >> 26) % 64);
    bool last = i + 1 == v.size() || v[i + 1].bucket != v[i].bucket;
    values[i] = last ? h | 1 : h & ~1u;
    if (!buckets[v[i].bucket])
      buckets[v[i].bucket] = first + i;
  }
}

static void buildSysvHash(Ctx &ctx) {
  u32 n = ctx.dynSyms.n + 1;
  ctx.sysvHash.reserve(2 + 2 * n);
  ctx.sysvHash.n = 2 + 2 * n;
  u32 *buckets = ctx.sysvHash.p + 2, *chains = buckets + n;
  ctx.sysvHash[0] = ctx.sysvHash[1] = n;
  for (u32 i = 1; i < n; ++i) {
    u32 &bucket = buckets[hashSysV(symName(ctx, ctx.dynSyms[i - 1].id)) % n];
    chains[i] = bucket;
    bucket = i;
  }
}

// .eh_frame

constexpr u8 ehAbs = 0, ehPcRel = 0x10; // DW_EH_PE_*

// lld: EhReader, which goes on after an error
static u8 fdeEncoding(Ctx &ctx, const ObjFile &f, const Sec &s, const EhPiece &cie) {
  const u8 *data = f.data + s.off, *p = data + cie.off, *end = p + cie.size;
  auto corrupt = [&](const u8 *at, const string &why) {
    errorOrWarn(ctx, "corrupted .eh_frame: " + why + "\n>>> defined in " + placeOf(ctx, f, &s, at - data));
  };
  auto byte = [&]() -> u8 {
    if (p < end)
      return *p++;
    corrupt(p, "unexpected end of CIE");
    return 0;
  };
  auto leb = [&] {
    const u8 *start = p;
    while (p < end)
      if (!(*p++ & 0x80))
        return;
    corrupt(start, "corrupted CIE (failed to read LEB128)");
  };
  auto augmentation = [&]() -> string_view {
    p += 8;
    u8 version = byte();
    if (version != 1 && version != 3) {
      corrupt(p - 1, "FDE version 1 or 3 expected, but got " + std::to_string(version));
      return "";
    }
    string_view aug((const char *)p, strnlen((const char *)p, end - p));
    if (p + aug.size() == end) {
      corrupt(p, "corrupted CIE (failed to read string)");
      aug = "";
    } else
      p += aug.size() + 1;
    leb();
    leb();
    if (version == 1)
      byte();
    else
      leb();
    return aug;
  };
  auto personality = [&] {
    u8 enc = byte();
    u32 size = ehPointerSize(enc);
    if ((enc & 0xf0) == 0x50)
      corrupt(p - 1, "DW_EH_PE_aligned encoding is not supported");
    else if (!size)
      corrupt(p - 1, "unknown FDE encoding");
    else if (size >= end - p)
      corrupt(p - 1, "corrupted CIE");
    else
      p += size;
  };
  string_view aug = augmentation();
  for (char c : aug) {
    if (c == 'R')
      return byte();
    if (c == 'z')
      leb();
    else if (c == 'L')
      byte();
    else if (c == 'P')
      personality();
    else if (c != 'B' && c != 'S' && c != 'G') {
      corrupt((const u8 *)aug.data(), "unknown .eh_frame augmentation string: " + str(aug));
      break;
    }
  }
  return ehAbs;
}

// Returns the size of the output section.
static u64 layoutEhFrame(Ctx &ctx) {
  struct Key {
    string_view bytes;
    u64 personality;
    bool operator==(const Key &) const = default;
  };
  struct Hash {
    size_t operator()(const Key &k) const {
      return std::hash<string_view>()(k.bytes) ^ k.personality * 0x9e3779b97f4a7c15;
    }
  };
  std::unordered_map<Key, u32, Hash> cies;
  u32 off = 0;
  u8 p2align = 0;
  for (ObjFile *f : ctx.liveObjs)
    for (EhSec &eh : f->ehs) {
      if (!(f->stateOf(eh.sec) & Live))
        continue;
      p2align = std::max(p2align, eh.sec->p2align);
      for (EhPiece &c : eh.cies) {
        string_view bytes((const char *)f->data + eh.sec->off + c.off, c.size);
        u64 personality = 0;
        if (c.rel != noRel) {
          u32 sym = f->rels(eh.sec)[c.rel].sym;
          personality = sym >= f->firstGlobal ? f->symId[sym - f->firstGlobal] : u64(f->id) << 32 | sym;
        }
        auto [it, inserted] = cies.try_emplace({bytes, personality}, off);
        // cie holds the offset of the first equal CIE; only that one is written.
        c.cie = it->second;
        if (inserted) {
          c.out = off;
          off += c.size;
          u8 enc = ctx.fdeEncodings[c.out] = fdeEncoding(ctx, *f, *eh.sec, c);
          if (enc &= 0x70; enc && enc != ehPcRel)
            errorOrWarn(ctx, "unknown FDE size encoding");
        }
      }
    }
  if (!ctx.script->hasDescriptions) // which may have SUBALIGN
    synSec(ctx, SynEhFrame).p2align = p2align;
  u64 at = off;
  std::vector<u64> starts;
  for (ObjFile *f : ctx.liveObjs) {
    starts.push_back(at);
    ctx.firstFde.push(ctx.numFdes);
    at += f->ehSize;
    ctx.numFdes += f->numFdes;
  }
  if (at > INT32_MAX)
    unsupported(ctx, ".eh_frame of 2 GiB or more");
  parallelFor(ctx, ctx.liveObjs.n, [&](size_t i) {
    for (EhSec &eh : ctx.liveObjs[i]->ehs)
      for (EhPiece &d : eh.fdes)
        if (d.out != dead)
          d.out += starts[i];
  });
  return at + 4;
}

// In the output section.
static u64 ehOffset(const ObjFile &f, const Sec &s, u64 off) {
  for (const EhSec &eh : f.ehs) {
    if (eh.sec != &s)
      continue;
    const EhPiece *best = nullptr;
    auto find = [&](const Vec<EhPiece> &v) {
      const EhPiece *p = std::upper_bound(v.begin(), v.end(), off, [](u64 o, const EhPiece &p) { return o < p.off; });
      return p == v.begin() ? nullptr : p - 1;
    };
    best = find(eh.fdes);
    if (!best || best->off + best->size <= off)
      best = find(eh.cies);
    if (!best)
      return off;
    return (best->out == dead ? 0 : best->out) + (off - best->off);
  }
  return off;
}

// Section order, segments, addresses

namespace {
enum : u32 {
  RankNoStart = 1 << 27,
  RankNotAlloc = 1 << 26,
  RankLargeExecWrite = 1 << 16,
  RankLargeAlt = 1 << 15,
  RankWrite = 1 << 14,
  RankExecWrite = 1 << 13,
  RankExec = 1 << 12,
  RankRodata = 1 << 11,
  RankLargeExec = 1 << 10,
  RankLarge = 1 << 9,
  RankNotRelro = 1 << 8,
  RankNotTls = 1 << 7,
  RankBss = 1 << 6
};
} // namespace

static const u64 *startOf(Ctx &ctx, string_view name) {
  const u64 *start = nullptr; // the last one wins
  for (auto &[section, va] : ctx.arg.sectionStarts)
    if (section == name)
      start = &va;
  return start;
}

static bool isRelro(Ctx &ctx, const OutSec &o) {
  if (!ctx.arg.zRelro)
    return false;
  if (o.relro)
    return true;
  if ((o.flags & (SHF_ALLOC | SHF_WRITE)) != (SHF_ALLOC | SHF_WRITE))
    return false;
  if (o.flags & SHF_TLS || o.type == SHT_INIT_ARRAY || o.type == SHT_FINI_ARRAY || o.type == SHT_PREINIT_ARRAY)
    return true;
  for (Synthetic s : {SynGot, SynDynamic, SynRelroPadding, SynGotPlt})
    if (synSec(ctx, s).type && synSec(ctx, s).osec == o.cls && (s != SynGotPlt || ctx.arg.zNow))
      return true;
  for (const char *s : {".data.rel.ro", ".bss.rel.ro", ".jcr", ".eh_frame", ".fini_array", ".init_array",
                        ".preinit_array", ".toc", ".ctors", ".dtors"})
    if (o.name == s)
      return true;
  return ctx.arg.zKeepDataPrefix && (o.name == ".data.rel.ro.hot" || o.name == ".data.rel.ro.unlikely");
}

// Large sections are away from the small ones, after .bss by default.
u32 yauld::rankOf(Ctx &ctx, OutSec &o) {
  if (o.startVA)
    return 0;
  if (!(o.flags & SHF_ALLOC))
    return RankNoStart | RankNotAlloc;
  bool exec = o.flags & SHF_EXECINSTR, write = o.flags & SHF_WRITE, large = o.flags & shfLarge,
       afterBss = ctx.arg.zLrodataAfterBss;
  u32 rank = RankNoStart;
  if (!write && !exec) {
    rank |= o.name == ".interp" ? 1 : o.type == SHT_NOTE ? 2 : o.type != SHT_PROGBITS ? 3 : RankRodata;
    if (large == afterBss)
      rank |= large ? RankLargeAlt : RankLarge;
  } else if (exec) {
    rank |= !large ? (write ? RankExecWrite : RankExec)
                   : (write ? RankLargeExecWrite : RankLargeExec) | (afterBss ? RankLargeAlt : 0);
  } else {
    const bool relro = isRelro(ctx, o);
    o.relro |= relro;
    rank |= RankWrite | (o.flags & SHF_TLS ? 0 : RankNotTls) | (relro ? 0 : RankNotRelro);
    if (large)
      rank |= afterBss ? RankLargeAlt : RankLarge;
  }
  return rank | (o.type == SHT_NOBITS ? RankBss : 0);
}

bool yauld::precedes(const OutSec &a, const OutSec &b) {
  return a.rank != b.rank ? a.rank < b.rank : a.startVA && *a.startVA < *b.startVA;
}

u32 yauld::phdrFlags(const OutSec &o) {
  return PF_R | (o.flags & SHF_WRITE ? PF_W : 0) | (o.flags & SHF_EXECINSTR ? PF_X : 0);
}

void yauld::extend(Ctx &ctx, OutPhdr &p, int out) {
  if (p.first == -3)
    p.first = out;
  p.last = out;
  p.align = std::max<u64>(p.align, ctx.outs[out].align);
}

static void createPhdrs(Ctx &ctx) {
  const Config &c = ctx.arg;
  const int n = ctx.outs.size();
  auto add = [&](u32 type, u32 flags, int first = -3) -> OutPhdr & {
    return ctx.phdrs.emplace_back(OutPhdr{type, flags, type == PT_LOAD ? ctx.maxPageSize : 1, first, first});
  };
  auto single = [&](u32 type, int i) {
    if (i >= 0)
      extend(ctx, add(type, phdrFlags(ctx.outs[i])), i);
  };
  auto needsLoad = [](const OutSec &o) { return o.flags & SHF_ALLOC && !(o.flags & SHF_TLS && o.type == SHT_NOBITS); };

  u32 flags = c.omagic ? PF_R | PF_W | PF_X : PF_R;
  int load = -1;
  if (!c.nmagic && !c.omagic) {
    add(PT_PHDR, PF_R, -2).align = 8;
    int interp = n - 1; // may be of input sections, as in libc.so.6
    while (interp >= 0 && ctx.outs[interp].name != ".interp")
      --interp;
    single(PT_INTERP, interp);
    load = ctx.phdrs.size();
    add(PT_LOAD, flags, -1).last = -2;
  }

  std::vector<OutPhdr> relros; // one for each run of RELRO sections
  std::vector<bool> followsRelro(n);
  bool inRelro = false;
  for (int i = 0; i < n; ++i) {
    if (!needsLoad(ctx.outs[i]))
      continue;
    if (isRelro(ctx, ctx.outs[i])) {
      if (!inRelro)
        relros.push_back({PT_GNU_RELRO, PF_R, 1, i, i});
      relros.back().last = i;
      inRelro = true;
    } else
      followsRelro[i] = std::exchange(inRelro, false);
  }

  for (int i = 0; i < n; ++i) {
    OutSec &o = ctx.outs[i];
    if (!needsLoad(o))
      continue;
    u32 f = c.omagic ? PF_R | PF_W | PF_X : phdrFlags(o), incompatible = f ^ flags;
    if (!c.roSegment && !(f & PF_W))
      incompatible &= ~PF_X;
    const int first = load < 0 ? -1 : ctx.phdrs[load].first, last = load < 0 ? -1 : ctx.phdrs[load].last;
    // SECTIONS has no space for the alignment of another segment after SHT_NOBITS.
    bool isSeparate =
        !ctx.script->hasSections && last >= 0 && ctx.outs[last].type == SHT_NOBITS && o.type != SHT_NOBITS;
    const OutputDesc *d = o.desc, *p = first >= 0 ? ctx.outs[first].desc : nullptr;
    isSeparate |= d->region != (p ? p->region : nullptr) ||
                  (last >= 0 && (d->lma || d->lmaRegion != (p ? p->lmaRegion : nullptr)));
    if (load < 0 || incompatible || followsRelro[i] || isSeparate) {
      load = ctx.phdrs.size();
      add(PT_LOAD, flags = f);
    }
    ctx.phdrs[load].flags |= f;
    extend(ctx, ctx.phdrs[load], i);
    o.load = load;
  }

  OutPhdr tls{PT_TLS, PF_R, 1, -3, -3};
  for (int i = 0; i < n; ++i)
    if (ctx.outs[i].flags & SHF_TLS)
      extend(ctx, tls, i);
  if (tls.first != -3)
    ctx.phdrs.push_back(tls);
  single(PT_DYNAMIC, ctx.syn[SynDynamic].out);
  ctx.phdrs.insert(ctx.phdrs.end(), relros.begin(), relros.end());
  single(PT_GNU_EH_FRAME, ctx.syn[SynEhFrameHdr].out);
  if (c.gnuStack != Config::NoGnuStack)
    add(PT_GNU_STACK, PF_R | PF_W | (c.gnuStack == Config::ExecStack ? PF_X : 0)).align = 0;
  single(PT_GNU_PROPERTY, ctx.syn[SynGnuProperty].out);
  int note = -1;
  for (int i = 0; i < n; ++i) {
    if (ctx.outs[i].type != SHT_NOTE || !(ctx.outs[i].flags & SHF_ALLOC)) {
      note = -1;
      continue;
    }
    if (note < 0 || ctx.outs[ctx.phdrs[note].last].align != ctx.outs[i].align || ctx.outs[i].desc->lma) {
      note = ctx.phdrs.size();
      add(PT_NOTE, PF_R);
    }
    extend(ctx, ctx.phdrs[note], i);
  }
}

// lld: Writer::fixSectionAlignments. The address of the first section of a segment. Where the segments may share a
// page of the file, the address skips a page instead of the file having a hole.
u64 yauld::loadStart(Ctx &ctx, const OutPhdr &load, u64 dot) {
  const u64 page = ctx.maxPageSize;
  const Config &c = ctx.arg;
  const OutPhdr *previous = nullptr, *tls = nullptr;
  for (const OutPhdr &p : ctx.phdrs)
    if (p.type == PT_TLS)
      tls = &p;
    else if (p.type == PT_LOAD && &p < &load && p.first != -3)
      previous = &p;
  if (c.separate == Config::SeparateLoadable ||
      (c.separate == Config::SeparateCode && previous && (previous->flags ^ load.flags) & PF_X))
    return alignTo(dot, page);
  return alignTo(dot, page) + (tls && tls->first == load.first ? alignTo(dot % page, tls->align) : dot % page);
}

void yauld::placeSynthetics(Ctx &ctx) {
  for (int s = 0; s < numSynthetics; ++s)
    if (SynPlace &p = ctx.syn[s]; p.out >= 0)
      p.va = ctx.outs[p.out].addr + ctx.synFile->secOff[firstSec + s];
}

// lld: Writer::resolveShfLinkOrder. Sections with SHF_LINK_ORDER get the order of the sections they are linked to and
// precede others.
static void resolveLinkOrder(Ctx &ctx) {
  std::vector<OutSec *> outs;
  auto sort = [&](OutSec &o, std::span<RunRef> runs) {
    if (std::none_of(runs.begin(), runs.end(), [](const RunRef &r) { return r.linkedTo; }))
      return;
    if (!ctx.script->hasDescriptions)
      outs.push_back(&o);
    using Key = std::tuple<bool, u64, int, u64>;
    std::vector<std::pair<Key, RunRef>> v;
    for (const RunRef &r : runs) {
      const ObjFile &f = *r.file;
      Key key{true, 0, 0, 0};
      if (r.linkedTo) {
        const Sec &to = f.secs[r.linkedTo];
        const u8 state = f.state[r.linkedTo].load(relaxed);
        if (int out = ctx.outOfClass[to.osec]; state & Live && to.osec != OStripped)
          key = {false, ctx.outs[out].addr, out, f.secOff[r.linkedTo]};
        else
          error(ctx, f.place(&f.secs[r.first]) + ": sh_link points to discarded section " +
                         (state & Discarded ? "<internal>:()" : f.place(&to)));
      }
      v.push_back({key, r});
    }
    std::stable_sort(v.begin(), v.end(), [](auto &a, auto &b) { return a.first < b.first; });
    // lld's map has them unsorted after an error. With -r, their offsets remain, so that the order has no effect.
    for (size_t i = 0; i < v.size() && !ctx.e.count && !ctx.arg.relocatable; ++i)
      runs[i] = v[i].second;
    if (!std::get<0>(v[0].first) && runs.data() == ctx.classRuns[o.cls].p) // as in lld, the first section counts
      o.link = std::get<2>(v[0].first) + 1;
  };
  for (OutSec &o : ctx.outs) {
    if (!(o.flags & SHF_LINK_ORDER) || !(ctx.arg.sectionHeader || o.flags & SHF_ALLOC))
      continue;
    std::span<RunRef> runs{ctx.classRuns[o.cls].p, ctx.classRuns[o.cls].n};
    forEachOf<InputDesc>(o.desc->commands, [&](InputDesc &in) { sort(o, runs.subspan(in.first, in.num)); });
  }
  for (OutSec *o : outs)
    o->size = placeOrdered(ctx, o->cls);
}

// lld: finalizeShtGroup. Members may be in the same output section, or in none.
std::vector<u32> yauld::membersInOutput(Ctx &ctx, const ObjFile &f, const Sec &group) {
  std::vector<u32> v;
  for (u32 i = 4; i < group.size; i += 4)
    if (u32 s = f.secIdx[read<u32>(f.data + group.off + i)]; s >= firstSec && f.state[s].load(relaxed) & Live)
      if (u32 out = ctx.outOfClass[f.secs[s].osec] + 1; std::find(v.begin(), v.end(), out) == v.end())
        v.push_back(out);
  return v;
}

// Relocation sections and groups. lld: OutputSection::finalize
static void linkCopiedSections(Ctx &ctx) {
  for (OutSec &o : ctx.outs) {
    const auto &runs = ctx.classRuns[o.cls];
    const ObjFile *f = ctx.arg.copyRelocs && runs.n && runs[0].file->shdrs ? runs[0].file : nullptr;
    if (o.type == SHT_GROUP || (o.type == SHT_RELA && f))
      o.link = ctx.syn[SynSymtab].out + 1;
    if (o.type == SHT_GROUP && f)
      o.info = symtabIndex(ctx, *f, f->shdrs[f->headerOf(&f->secs[runs[0].first])].info);
    else if (o.type == SHT_RELA && f) {
      o.info = ctx.outOfClass[f->secs[f->secs[runs[0].first].relOff].osec] + 1;
      o.flags |= SHF_INFO_LINK;
    }
  }
}

static string rangeToString(u64 start, u64 size) {
  char buf[60];
  snprintf(buf, sizeof buf, "[0x%lX, 0x%lX]", start, start + size - 1);
  return buf;
}

// lld: Writer::checkSections
static void checkSections(Ctx &ctx) {
  auto check = [&](const char *what, auto startOf, bool isFile, bool nobits) {
    std::vector<std::pair<u64, const OutSec *>> v;
    for (const OutSec &o : ctx.outs)
      if (o.size && (nobits || o.type != SHT_NOBITS) && (isFile || (o.flags & SHF_ALLOC && !(o.flags & SHF_TLS))))
        v.push_back({startOf(o), &o});
    std::sort(v.begin(), v.end(), [&](auto &a, auto &b) { return a.first < b.first; });
    for (size_t i = 1; i < v.size(); ++i) {
      auto [start, a] = v[i - 1];
      auto [next, b] = v[i];
      if (next < start + a->size && !(nobits && a->desc->inOverlay && b->desc->inOverlay))
        errorOrWarn(ctx, "section " + str(a->name) + " " + what + " range overlaps with " + str(b->name) + "\n>>> " +
                             str(a->name) + " range is " + rangeToString(start, a->size) + "\n>>> " + str(b->name) +
                             " range is " + rangeToString(next, b->size));
    }
  };
  for (const OutSec &o : ctx.outs)
    if (o.flags & SHF_ALLOC && o.addr + o.size < o.addr)
      errorOrWarn(ctx, "section " + str(o.name) + " at " + hex(o.addr) + " of size " + hex(o.size) +
                           " exceeds available address space");
  check("file", [](const OutSec &o) { return o.off; }, true, false);
  if (ctx.arg.relocatable)
    return;
  check("virtual address", [](const OutSec &o) { return o.addr; }, false, true);
  check("load address", [&](const OutSec &o) { return loadAddress(ctx, o); }, false, false);
}

static void checkSupported(Ctx &ctx) {
  u64 end = 0;
  for (const OutSec &o : ctx.outs)
    if (o.flags & SHF_ALLOC)
      end = std::max(end, o.addr + o.size);
  if (end > vaMask)
    unsupported(ctx, "an address of 2^62 or more");
  if (ctx.gotRelaxed && end > INT32_MAX && !(ctx.arg.pic && end - ctx.imageBase <= INT32_MAX))
    unsupported(ctx, "relaxed GOT relocations at addresses of 2 GiB or more");
}

// The addresses and the size of PT_PHDR keep the space for the program headers.
static void removeEmptyLoads(Ctx &ctx) {
  std::vector<int> index;
  int kept = 0;
  for (OutPhdr &p : ctx.phdrs) {
    const OutSec &last = ctx.outs[std::max(p.last, 0)];
    bool empty =
        p.first == -4 ||
        (p.type == PT_LOAD && (p.first == -3 || (p.first >= 0 && last.addr + last.size == ctx.outs[p.first].addr)));
    index.push_back(empty ? -1 : kept);
    if (!empty)
      ctx.phdrs[kept++] = p;
  }
  ctx.phdrs.resize(kept);
  for (OutSec &o : ctx.outs)
    o.load = o.load < 0 ? -1 : index[o.load];
}

static void assignFileOffsets(Ctx &ctx) {
  u64 off = ctx.headerSize;
  int tls = -1, nobitsLoad = -1, lastExec = -1; // lastExec: the last section of the last executable segment
  for (OutPhdr &p : ctx.phdrs)
    if (p.type == PT_TLS)
      tls = p.first;
    else if (p.type == PT_LOAD && p.flags & PF_X)
      lastExec = p.last;
  for (int i = 0; i < int(ctx.outs.size()); ++i) {
    OutSec &o = ctx.outs[i];
    if (!(o.flags & SHF_ALLOC))
      continue;
    const OutPhdr *l = o.load >= 0 ? &ctx.phdrs[o.load] : nullptr;
    if (l && l->first == i)
      off += (o.addr - off) & (l->align - 1);
    else if (o.type == SHT_NOBITS && i != tls)
      ;
    else if (!l)
      off = alignTo(off, o.align);
    else if (o.size == 0 && o.load == nobitsLoad)
      ;
    else if (l->first < 0)
      off = o.addr - ctx.imageBase;
    else
      off = ctx.outs[l->first].off + o.addr - ctx.outs[l->first].addr;
    o.off = off;
    if (o.type != SHT_NOBITS)
      off += o.size;
    else if (l)
      nobitsLoad = o.load;
    // What follows is not to be mapped with the code.
    if (ctx.arg.separate != Config::NoSeparate && i == lastExec)
      off = alignTo(off, ctx.maxPageSize);
  }
  u32 num = 1;
  for (OutSec &o : ctx.outs) // the others
    if (o.flags & SHF_ALLOC)
      ++num;
    else if (ctx.arg.sectionHeader) {
      ++num;
      o.off = alignTo(off, o.align);
      off = o.off + o.size;
    }
  for (int s = 0; s < numSynthetics; ++s)
    if (SynPlace &p = ctx.syn[s]; p.out >= 0)
      p.off = ctx.outs[p.out].off + ctx.synFile->secOff[firstSec + s];
  ctx.shdrOff = alignTo(off, 8);
  ctx.fileSize = ctx.shdrOff + num * sizeof(Shdr); // as in lld also with -z nosectionheader
  // The location counter of SECTIONS may have gone back.
  for (const OutSec &o : ctx.outs)
    if (o.type != SHT_NOBITS && (o.off > ctx.fileSize || o.off + o.size > ctx.fileSize))
      error(ctx, "unable to place section " + str(o.name) + " at file offset " + rangeToString(o.off, o.size) +
                     "; check your linker script for overflows");
}

// Relative relocations

static void sortRelative(Ctx &ctx) {
  struct Item {
    u64 key; // class and offset
    const Sec *sec;
    bool operator<(const Item &o) const { return key < o.key; }
  };
  constexpr u32 offsetBits = 40, numRuns = 8;
  const u32 n = ctx.relativeSections.n;
  Item *items = alloc<Item>(n), *merged = alloc<Item>(n);
  auto start = [&](u64 run) { return n * run / numRuns; };
  parallelFor(ctx, numRuns, [&](size_t r) {
    for (u32 i = start(r); i < start(r + 1); ++i) {
      const Sec *s = ctx.relativeSections[i];
      items[i] = {u64(s->osec) << offsetBits | offsetOf(ctx, *s), s};
    }
    std::sort(items + start(r), items + start(r + 1));
  });
  for (u32 width = 1; width < numRuns; width *= 2) {
    parallelFor(ctx, numRuns / width / 2, [&](size_t i) {
      const u64 first = start(2 * i * width), mid = start((2 * i + 1) * width), last = start((2 * i + 2) * width);
      std::merge(items + first, items + mid, items + mid, items + last, merged + first);
    });
    std::swap(items, merged);
  }
  ctx.relativeWords.reserve(n + 1);
  ctx.relativeWords.n = n;
  parallelFor(ctx, n, [&](size_t i) { ctx.relativeWords[i].sec = items[i].sec; }, 1024);
  for (u32 i = 0; i < n;) {
    const u32 first = i, cls = items[i].key >> offsetBits;
    i = std::partition_point(items + i, items + n, [&](const Item &x) { return x.key >> offsetBits == cls; }) - items;
    ctx.relativeParts.push_back({int(cls), 0, first, i, 0});
  }
}

static bool isRelative(Ctx &ctx, const ObjFile &f, const Rela &r) {
  if (r.type != ctx.arch->symbolicRel || !ctx.arg.pic)
    return false;
  if (r.sym >= f.firstGlobal && ctx.symFlags[f.symId[r.sym - f.firstGlobal]].load(relaxed) & Plain)
    return true;
  return targetOf(ctx, f, r.sym).inImage();
}

u32 yauld::gotRelType(Ctx &ctx, const GotEntry &g) {
  const Arch &arch = *ctx.arch;
  const bool preempt = ctx.symFlags[g.id].load(relaxed) & Preempt;
  if (g.second)
    return g.use == GotTlsGd && preempt ? arch.tlsOffsetRel : 0;
  switch (g.use) {
  case GotAddress:
    if (preempt)
      return arch.gotRel;
    return ctx.arg.pic &&
                   (g.id ? targetOf(ctx, g.id) : targetOf(ctx, *ctx.liveObjs[g.local.file], g.local.sym)).inImage()
               ? arch.relativeRel
               : 0;
  case GotTlsDesc:
    return arch.tlsDescRel;
  case GotTlsIe:
    return arch.tlsGotRel;
  case GotTlsGd:
  case GotTlsLd:
    return arch.tlsModuleRel;
  default:
    return 0;
  }
}

static void collectRelative(Ctx &ctx) {
  sortRelative(ctx);
  Vec<RelativeWords> &all = ctx.relativeWords;
  auto count = [&](const RelativeWords &w) {
    if (w.relr.n)
      setFlag(ctx.hasRelr);
    if (w.rela.n)
      ctx.numRelative.fetch_add(w.rela.n, relaxed);
  };
  parallelFor(
      ctx, all.n,
      [&](size_t i) {
        RelativeWords &w = all[i];
        const ObjFile &f = *ctx.objs[w.sec->file];
        const Rela *rels = f.rels(w.sec);
        if (ctx.arg.relrPack)
          w.relr.reserve(w.sec->numRel);
        for (u32 k = 0; k < w.sec->numRel; ++k)
          if (isRelative(ctx, f, rels[k])) {
            if (usesRelr(ctx, *w.sec, rels[k].offset))
              w.relr.push(u64(rels[k].offset)); // may be misaligned
            else
              w.rela.push(k);
          }
        if (!std::is_sorted(w.relr.begin(), w.relr.end()))
          std::sort(w.relr.begin(), w.relr.end());
        std::sort(w.rela.begin(), w.rela.end(), [&](u32 a, u32 b) { return rels[a].offset < rels[b].offset; });
        count(w);
      },
      16);
  RelativeWords got{ctx.synFile->secs + firstSec + SynGot, {}, {}, 0};
  for (u32 i = 0; i < ctx.gotEntries.n; ++i)
    if (gotRelType(ctx, ctx.gotEntries[i]) == ctx.arch->relativeRel) {
      if (ctx.arg.relrPack)
        got.relr.push(8 * i);
      else
        got.rela.push(i);
    }
  if (got.relr.n || got.rela.n) {
    count(got);
    all.push(got);
    ctx.relativeParts.push_back({got.sec->osec, 0, all.n - 1, all.n, 0});
  }
}

// In the order of the addresses
static void orderRelative(Ctx &ctx) {
  auto byOffset = [&](auto &a, auto &b) { return offsetOf(ctx, *a.sec) < offsetOf(ctx, *b.sec); };
  for (RelativePart &p : ctx.relativeParts) {
    p.out = ctx.outOfClass[p.cls];
    if (ctx.outs[p.out].flags & SHF_LINK_ORDER || ctx.script->hasDescriptions) // Their order was not known before.
      if (auto b = ctx.relativeWords.begin() + p.first, e = ctx.relativeWords.begin() + p.last;
          !std::is_sorted(b, e, byOffset))
        std::sort(b, e, byOffset);
  }
  std::stable_sort(
      ctx.relativeParts.begin(), ctx.relativeParts.end(),
      [&](const RelativePart &a, const RelativePart &b) { return ctx.outs[a.out].addr < ctx.outs[b.out].addr; });
  u32 n = 0;
  for (RelativePart &p : ctx.relativeParts)
    for (u32 k = p.first; k < p.last && ctx.numRelative; ++k) {
      ctx.relativeWords[k].firstRela = n;
      n += ctx.relativeWords[k].rela.n;
    }
}

// Returns whether the size changed.
static bool encodeRelr(Ctx &ctx) {
  u32 old = ctx.relr.n;
  u64 moved = 0;
  bool together = old && !ctx.script->hasDescriptions; // whose offsets in output sections may change
  for (RelativePart &p : ctx.relativeParts) {
    u64 addr = ctx.outs[p.out].addr, by = addr - p.addr;
    together &= &p == &ctx.relativeParts[0] || by == moved;
    moved = by;
    p.addr = addr;
  }
  if (together) { // the bitmaps stay
    for (u64 &w : ctx.relr)
      w += w & 1 ? 0 : moved;
    return false;
  }
  ctx.relr.n = 0;
  u64 base = 0, bitmap = 0;
  bool open = false; // words relative to base may follow
  for (RelativePart &p : ctx.relativeParts)
    for (u32 k = p.first; k < p.last; ++k) {
      const RelativeWords &w = ctx.relativeWords[k];
      u64 start = p.addr + offsetOf(ctx, *w.sec);
      for (u64 off : w.relr) {
        u64 a = start + off;
        for (;;) {
          u64 d = a - base;
          if (open && d < 63 * 8 && d % 8 == 0) {
            bitmap |= 1ull << (d / 8);
            break;
          }
          if (open && bitmap) {
            ctx.relr.push(bitmap << 1 | 1);
            bitmap = 0;
            base += 63 * 8;
            continue;
          }
          ctx.relr.push(a);
          base = a + 8;
          open = true;
          break;
        }
      }
    }
  if (bitmap)
    ctx.relr.push(bitmap << 1 | 1);
  while (ctx.relr.n < old)
    ctx.relr.push(1);
  return ctx.relr.n != old;
}

// lld: setReservedSymbolSections. As in lld, segments that turn out to be empty count.
static void placeLinkerSyms(Ctx &ctx) {
  int load = elfHeader, readOnly = elfHeader, data = elfHeader, lastOut = -1;
  for (const OutPhdr &p : ctx.phdrs)
    if (p.type == PT_LOAD) {
      load = p.last < 0 ? programHeaders : ctx.outs[p.last].cls;
      lastOut = p.last < 0 ? int(ctx.outs.size()) : p.last;
    }
  for (int i = 0; i < int(ctx.outs.size()); ++i) {
    const OutSec &o = ctx.outs[i];
    if (o.flags & shfLarge)
      continue;
    if (o.load >= 0 && !(ctx.phdrs[o.load].flags & PF_W))
      readOnly = o.cls;
    if (i <= lastOut && o.type != SHT_NOBITS)
      data = o.cls;
  }
  for (LinkerSym &s : ctx.linkerSyms) {
    auto synthetic = [&](Synthetic syn) {
      if (ctx.syn[syn].out >= 0) {
        s.cls = synSec(ctx, syn).osec;
        s.syn = syn;
      }
    };
    switch (s.kind) {
    case LinkerSym::Header:
    case LinkerSym::TlsBase:
    case LinkerSym::Assigned:
      break;
    case LinkerSym::GotPlt:
      synthetic(SynGotPlt);
      break;
    case LinkerSym::Dynamic:
      synthetic(SynDynamic);
      break;
    case LinkerSym::Bss:
      s.cls = ctx.outOfClass[OBss] < 0 ? int(absoluteBase) : OBss;
      break;
    case LinkerSym::End:
    case LinkerSym::Etext:
    case LinkerSym::Edata:
      s.cls = s.kind == LinkerSym::End ? load : s.kind == LinkerSym::Etext ? readOnly : data;
      s.end = true;
      break;
    case LinkerSym::RelaDynEnd:
    case LinkerSym::RelaDyn:
      synthetic(SynRelaDyn);
      s.end = s.syn >= 0 && s.kind == LinkerSym::RelaDynEnd;
      break;
    case LinkerSym::ClassEnd:
    case LinkerSym::ClassStart:
      if (ctx.outOfClass[s.cls] < 0)
        s.cls = elfHeader;
      s.end = s.cls >= 0 && s.kind == LinkerSym::ClassEnd;
      break;
    }
  }
}

u64 yauld::offsetOf(Ctx &ctx, const LinkerSym &s) {
  if (s.syn >= 0)
    return ctx.synFile->secOff[firstSec + s.syn] + (s.end ? synSec(ctx, Synthetic(s.syn)).size : 0);
  return !s.end                    ? s.offset
         : s.cls == programHeaders ? ctx.headerSize
         : s.cls == elfHeader      ? sizeof(Ehdr)
                                   : ctx.outs[ctx.outOfClass[s.cls]].size;
}

u64 yauld::offsetInOutput(Ctx &ctx, const ObjFile &f, const Sec &s, u64 off) {
  if (s.flags & SPieces)
    return mergedOffset(ctx, f, s, off);
  if (s.flags & SEh)
    return ctx.synFile->secOff[firstSec + SynEhFrame] + ehOffset(f, s, off);
  return offsetOf(ctx, s) + off;
}

// lld: Writer::finalizeAddressDependentContent
static void finalizeAddresses(Ctx &ctx) {
  assignAddresses(ctx);
  if (ctx.hasLinkOrder)
    resolveLinkOrder(ctx);
  if (ctx.arg.relocatable) {
    for (OutSec &o : ctx.outs) {
      o.addr = 0;
      const auto &runs = ctx.classRuns[o.cls];
      if (o.type != SHT_GROUP || !runs.n)
        continue;
      const Sec &s = runs[0].file->secs[runs[0].first];
      if (runs.n > 1 || s.type != SHT_GROUP) // ld.lld has them overlap others
        unsupported(ctx, "an output section with a section group and other sections");
      else
        o.size = 4 + 4 * membersInOutput(ctx, *runs[0].file, s).size();
    }
    placeSynthetics(ctx);
    return;
  }
  const bool hasDescriptions = ctx.script->hasDescriptions;
  if (!hasDescriptions)
    orderRelative(ctx);
  int passes = 0;
  bool isMoved = hasDescriptions && ctx.hasLinkOrder; // resolveLinkOrder() has moved sections: no new offsets yet
  do {
    if (hasDescriptions)
      orderRelative(ctx);
    const bool resized = synOut(ctx, SynRelrDyn) && encodeRelr(ctx);
    if (resized)
      resize(ctx, SynRelrDyn, 8 * ctx.relr.n);
    auto [section, symbol] = assignAddresses(ctx);
    if (resized)
      continue;
    if (section < 0 && !symbol) {
      if (std::exchange(isMoved, false))
        continue;
      break;
    }
    if (++passes == 5) {
      if (section >= 0)
        errorOrWarn(ctx, "address (" + hex(ctx.outs[section].addr) + ") of section '" + str(ctx.outs[section].name) +
                             "' does not converge");
      if (symbol)
        errorOrWarn(ctx, "assignment to symbol " + demangleId(ctx, symbol) + " does not converge");
      break;
    }
  } while (!ctx.e.count);
  for (OutSec &o : ctx.outs) {
    if (o.addr % o.align)
      warn(ctx, "address (" + hex(o.addr) + ") of section " + str(o.name) + " is not a multiple of alignment (" +
                    std::to_string(o.align) + ")");
    if (!ctx.script->hasSections && o.flags & SHF_ALLOC && o.addr < ctx.imageBase)
      errorOrWarn(ctx, "section '" + str(o.name) + "' address (" + hex(o.addr) + ") is smaller than image base (" +
                           hex(ctx.imageBase) + "); specify --image-base");
  }
}

// .dynamic

static void computeDynamic(Ctx &ctx) {
  ctx.dynamicEntries.n = 0;
  auto add = [&](i64 tag, u64 v) { ctx.dynamicEntries.push({tag, v}); };
  for (const string &s : ctx.arg.filters)
    add(DT_FILTER, ctx.dynstr.add(s));
  for (const string &s : ctx.arg.auxiliaries)
    add(DT_AUXILIARY, ctx.dynstr.add(s));
  if (!ctx.arg.rpath.empty())
    add(ctx.arg.newDtags ? DT_RUNPATH : DT_RPATH, ctx.dynstr.add(ctx.arg.rpath));
  for (DsoFile *d : ctx.liveDsos)
    if (d->needed.load(relaxed))
      add(DT_NEEDED, ctx.dynstr.add(str(d->soname)));
  if (!ctx.arg.soname.empty())
    add(DT_SONAME, ctx.dynstr.add(ctx.arg.soname));
  if (u32 flags = ctx.arg.dtFlags | (ctx.arg.symbolic == Config::All ? DF_SYMBOLIC : 0) |
                  (ctx.arg.zNow ? DF_BIND_NOW : 0) | (ctx.arg.zText ? 0 : DF_TEXTREL))
    add(DT_FLAGS, flags);
  if (u32 flags = ctx.arg.dtFlags1 | (ctx.arg.pie ? DF_1_PIE : 0) | (ctx.arg.zNow ? DF_1_NOW : 0))
    add(DT_FLAGS_1, flags);
  if (!ctx.arg.shared && !ctx.arg.zRodynamic)
    add(DT_DEBUG, 0);
  auto range = [&](Synthetic s, i64 tag, i64 sizeTag) {
    if ((!synOut(ctx, s) && !ctx.syn[s].discarded) || !synSec(ctx, s).size)
      return false;
    add(tag, synAddr(ctx, s));
    const bool hasPlt = s == SynRelaDyn && synOut(ctx, s) && synOut(ctx, s) == synOut(ctx, SynRelaPlt);
    add(sizeTag, synSec(ctx, s).size + (hasPlt ? synSec(ctx, SynRelaPlt).size : 0));
    return true;
  };
  if (range(SynRelaDyn, DT_RELA, DT_RELASZ)) {
    add(DT_RELAENT, 24);
    if (ctx.arg.zCombreloc && ctx.numRelative && synOut(ctx, SynRelaDyn))
      add(DT_RELACOUNT, ctx.numRelative);
  }
  if (ctx.hasRelr && synOut(ctx, SynRelrDyn)) {
    add(36 /*DT_RELR*/, synAddr(ctx, SynRelrDyn));
    add(35 /*DT_RELRSZ*/, synSec(ctx, SynRelrDyn).size);
    add(37 /*DT_RELRENT*/, 8);
  }
  if (range(SynRelaPlt, DT_JMPREL, DT_PLTRELSZ)) {
    add(DT_PLTGOT, synAddr(ctx, SynGotPlt));
    add(DT_PLTREL, DT_RELA);
  }
  add(DT_SYMTAB, synAddr(ctx, SynDynsym));
  add(DT_SYMENT, 24);
  add(DT_STRTAB, synAddr(ctx, SynDynstr));
  add(DT_STRSZ, synSec(ctx, SynDynstr).size);
  if (!ctx.arg.zText)
    add(DT_TEXTREL, 0);
  if (synOut(ctx, SynGnuHash))
    add(DT_GNU_HASH, synAddr(ctx, SynGnuHash));
  if (synOut(ctx, SynHash))
    add(DT_HASH, synAddr(ctx, SynHash));
  for (auto [cls, tag, sizeTag] :
       {std::tuple(OPreinitArray, DT_PREINIT_ARRAY, DT_PREINIT_ARRAYSZ),
        std::tuple(OInitArray, DT_INIT_ARRAY, DT_INIT_ARRAYSZ), std::tuple(OFiniArray, DT_FINI_ARRAY, DT_FINI_ARRAYSZ)})
    // As in lld, an output section that SECTIONS describes counts even if it is removed.
    if (const OutSec *o = outOf(ctx, cls); o || ctx.script->describedClasses.contains(cls)) {
      add(tag, o ? o->addr : 0);
      add(sizeTag, o ? o->size : 0);
    }
  for (auto [name, tag] : {std::pair(ctx.arg.init, DT_INIT), std::pair(ctx.arg.fini, DT_FINI)})
    if (u32 id = findSymbol(ctx, name); id && kindOf(ctx, id) == KDefined)
      add(tag, addressOf(ctx.symVA[id]));
  if (synOut(ctx, SynVersym))
    add(DT_VERSYM, synAddr(ctx, SynVersym));
  if (OutSec *o = synOut(ctx, SynVerdef)) {
    add(DT_VERDEF, synAddr(ctx, SynVerdef));
    add(DT_VERDEFNUM, o->info);
  }
  if (OutSec *o = synOut(ctx, SynVerneed)) {
    add(DT_VERNEED, synAddr(ctx, SynVerneed));
    add(DT_VERNEEDNUM, o->info);
  }
  add(DT_NULL, 0);
}

// Values of symbols

[[gnu::noinline]] static u64 absolute(Ctx &ctx, const ObjFile &f, const ElfSym &sym) {
  if (addressOf(sym.value) != sym.value)
    unsupported(ctx, f.name() + ": the value " + hex(sym.value) + " of absolute symbol " + (f.strtab + sym.name));
  return (sym.value & vaMask) | pcOnlyVA;
}

static void assignValues(Ctx &ctx) {
  for (auto [s, kept] : ctx.folded)
    ctx.objs[s->file]->secOff[ctx.objs[s->file]->indexOf(s)] = offsetOf(ctx, *kept);
  std::vector<u64> classAddr(ctx.outOfClass.size());
  for (u32 c = 0; c < classAddr.size(); ++c)
    classAddr[c] = ctx.outOfClass[c] < 0 ? 0 : ctx.outs[ctx.outOfClass[c]].addr;
  parallelFor(ctx, ctx.liveObjs.n, [&](size_t pos) {
    ObjFile &f = *ctx.liveObjs[pos];
    u64 *secVA = alloc<u64>(f.numSecs);
    for (u32 s = firstSec; s < f.numSecs; ++s)
      secVA[s] = classAddr[f.secs[s].osec] + f.secOff[s];
    auto value = [&](const ElfSym &sym) -> u64 {
      u32 s = f.secOf(sym);
      if (s < firstSec)
        return s == noSec && sym.shndx != SHN_UNDEF ? absolute(ctx, f, sym) : pcOnlyVA;
      u8 st = f.state[s].load(relaxed);
      if (!(st & Live))
        return pcOnlyVA;
      const Sec &sec = f.secs[s];
      if (unlikely(sec.flags & (SPieces | SEh | STls))) {
        if (sec.flags & SPieces) {
          if (sym.type() == STT_SECTION)
            return slowVA;
          return classAddr[sec.osec] + mergedOffset(ctx, f, sec, sym.value);
        }
        if (sec.flags & SEh)
          return synAddr(ctx, SynEhFrame) + ehOffset(f, sec, sym.value);
        return (secVA[s] + sym.value) | pcOnlyVA;
      }
      return secVA[s] + sym.value;
    };
    for (u32 i = 0; i < f.firstGlobal; ++i)
      f.localVA[i] = value(f.syms[i]);
    for (u32 i = f.firstGlobal; i < f.numSyms; ++i)
      if (f.symInfo[i - f.firstGlobal] & IDefined) {
        u32 id = f.symId[i - f.firstGlobal];
        if (ctx.symDef[id].file == f.id && ctx.symDef[id].sym == i && kindOf(ctx, id) == KDefined)
          ctx.symVA[id] = value(f.syms[i]);
      }
    for (auto [id, real, wrap] : ctx.wrapped) // no file has the symbol unless it refers to __real_
      if (ctx.symDef[id].file == f.id && kindOf(ctx, id) == KDefined)
        ctx.symVA[id] = value(f.syms[ctx.symDef[id].sym]);
  });
  for (u32 i = 0; i < ctx.commonSyms.n; ++i)
    if (kindOf(ctx, ctx.commonSyms[i]) == KDefined)
      ctx.symVA[ctx.commonSyms[i]] =
          classAddr[ctx.liveObjs[0]->secs[firstSec + i].osec] + ctx.liveObjs[0]->secOff[firstSec + i];
  const bool mayPreempt = ctx.arg.shared || ctx.definesShared;
  parallelForSymbols(ctx, [&](u32 id) {
    u32 kind = kindOf(ctx, id);
    if (kind == KShared) // only calls use the address
      ctx.symVA[id] = pcOnlyVA | (ctx.symFlags[id].load(relaxed) & NeedPlt ? pltEntryVA(ctx, slotsOf(ctx, id).plt) : 0);
    else if (kind != KDefined)
      ctx.symVA[id] = pcOnlyVA | slowVA;
    else if (mayPreempt && ctx.symFlags[id].load(relaxed) & Preempt)
      ctx.symVA[id] = slowVA | (isOfDso(ctx, id) ? pltEntryVA(ctx, slotsOf(ctx, id).plt) : ctx.symVA[id]);
  });

  for (const CopiedSym &c : ctx.copiedSyms)
    ctx.symVA[c.id] = slowVA | (classAddr[ctx.symSec[c.id]->osec] + offsetOf(ctx, *ctx.symSec[c.id]));
  for (Ifunc &i : ctx.ifuncs) {
    u64 &va = i.id ? ctx.symVA[i.id] : ctx.liveObjs[i.local.file]->localVA[i.local.sym];
    i.resolver = addressOf(va);
    va = slowVA | (i.isCanonical ? pltEntryVA(ctx, i.plt) : i.resolver);
  }
  for (OutPhdr &p : ctx.phdrs)
    if (p.type == PT_TLS && p.first >= 0) {
      const OutSec &a = ctx.outs[p.first], &b = ctx.outs[p.last];
      u64 size = b.addr + b.size - a.addr;
      ctx.tlsBase = a.addr;
      ctx.threadPointer = ctx.arch->threadPointer(a.addr, size, p.align);
      break;
    }
  // PHDRS may lack PT_TLS, which is an error where a symbol is written. Go on with zeros.
  if (!ctx.threadPointer && !ctx.arg.relocatable &&
      std::any_of(ctx.outs.begin(), ctx.outs.end(), [](auto &o) { return o.flags & SHF_TLS; }))
    for (ObjFile *f : ctx.liveObjs)
      for (u32 i = 1; i < f->numSyms; ++i)
        if (f->syms[i].type() == STT_TLS)
          (i < f->firstGlobal ? f->localVA[i] : ctx.symVA[f->symId[i - f->firstGlobal]]) = 0;
  for (const LinkerSym &s : ctx.linkerSyms) {
    u64 va = offsetOf(ctx, s);
    if (s.kind == LinkerSym::TlsBase)
      va = ctx.arg.shared ? ctx.tlsBase : ctx.threadPointer;
    else if (s.cls >= 0)
      va += classAddr[s.cls];
    else if (s.cls == elfHeader || s.cls == programHeaders)
      va += ctx.imageBase;
    if (addressOf(va) != va)
      unsupported(ctx, "the value " + hex(va) + " of symbol " + demangleId(ctx, s.id));
    ctx.symVA[s.id] = (va & vaMask) | (va > vaMask || typeOf(ctx, s.id) == STT_TLS ? pcOnlyVA : 0) |
                      (ctx.symFlags[s.id].load(relaxed) & Preempt ? slowVA : 0);
  }
}

static void assignEntry(Ctx &ctx) {
  if (u32 id = findSymbol(ctx, ctx.arg.entry); id && ctx.symState[id] & Inserted)
    ctx.entryVA = kindOf(ctx, id) == KDefined ? addressOf(ctx.symVA[id]) : 0;
  else if (u64 v; toInteger(ctx.arg.entry, v))
    ctx.entryVA = v;
  else if (ctx.arg.warnMissingEntry)
    warn(ctx, "cannot find entry symbol " + ctx.arg.entry + "; not setting start address");
}

// As in lld, these depend on the options only. That a section is not needed turns out later.
static void createSyntheticSections(Ctx &ctx) {
  ObjFile &f = *(ctx.synFile = addInternalObj(ctx, numSynthetics));
  const LinkerScript &script = *ctx.script;
  auto create = [&](bool condition, Synthetic s, string_view name, u32 type, u16 flags, u8 p2align, u16 entsize) {
    Sec &sec = synSec(ctx, s);
    f.names[firstSec + s] = name;
    sec.osec = internClass(ctx, name);
    sec.file = f.id;
    sec.type = condition ? u8(type) : 0;
    sec.flags = flags;
    sec.p2align = p2align;
    sec.entsize = entsize;
  };
  constexpr u16 A = SAlloc, AW = SAlloc | SWrite, AX = SAlloc | SExec;
  const Config &c = ctx.arg;
  const bool dyn = ctx.hasDynsym;
  const bool interpHasPhdr = script.phdrs.empty() || std::any_of(script.phdrs.begin(), script.phdrs.end(),
                                                                 [](auto &p) { return p.type == PT_INTERP; });
  create(!c.shared && !c.interp.empty() && interpHasPhdr, SynInterp, ".interp", SHT_PROGBITS, A, 0, 0);
  create(true, SynBss, ".bss", SHT_NOBITS, AW, 0, 0);
  create(true, SynBssRelRo, ".bss.rel.ro", SHT_NOBITS, AW, 0, 0);
  create(c.buildId.has_value(), SynBuildId, ".note.gnu.build-id", SHT_NOTE, A, 2, 0);
  create(dyn, SynDynsym, ".dynsym", SHT_DYNSYM, A, 3, 24);
  create(dyn, SynVersym, ".gnu.version", SHT_GNU_versym, A, 1, 2);
  create(dyn && c.versions.size() > 2, SynVerdef, ".gnu.version_d", SHT_GNU_verdef, A, 2, 0);
  create(dyn, SynVerneed, ".gnu.version_r", SHT_GNU_verneed, A, 2, 0);
  create(dyn && c.gnuHash, SynGnuHash, ".gnu.hash", SHT_GNU_HASH, A, 3, 0);
  create(dyn && c.sysvHash, SynHash, ".hash", SHT_HASH, A, 2, 4);
  create(dyn, SynDynamic, ".dynamic", SHT_DYNAMIC, c.zRodynamic ? A : AW, 3, 16);
  create(dyn, SynDynstr, ".dynstr", SHT_STRTAB, A, 0, 0);
  create(!c.relocatable, SynRelaDyn, ".rela.dyn", SHT_RELA, A, 3, 24);
  create(c.relrPack, SynRelrDyn, ".relr.dyn", 19 /*SHT_RELR*/, A, 3, 8);
  create(c.ehFrameHdr, SynEhFrameHdr, ".eh_frame_hdr", SHT_PROGBITS, A, 2, 0);
  create(!c.relocatable, SynEhFrame, ".eh_frame", SHT_PROGBITS, A, 0, 0);
  create(!c.packageMetadata.empty(), SynPackageNote, ".note.package", SHT_NOTE, A, 2, 0);
  create(true, SynGot, ".got", SHT_PROGBITS, AW, 3, 0);
  create(true, SynGotPlt, ".got.plt", SHT_PROGBITS, AW, 3, 0);
  create(c.zRelro && ((!script.hasSections && script.phdrs.empty()) || script.seenRelroEnd), SynRelroPadding,
         ".relro_padding", SHT_NOBITS, AW, 0, 0);
  create(true, SynRelaPlt, ".rela.plt", SHT_RELA, A, 3, 24);
  create(true, SynPlt, ".plt", SHT_PROGBITS, AX, 4, 0);
  create(ctx.arch->pltSec, SynPltSec, ".plt.sec", SHT_PROGBITS, AX, 4, 0);
  create(true, SynIplt, ".iplt", SHT_PROGBITS, AX, 4, 0);
  create(ctx.features, SynGnuProperty, ".note.gnu.property", SHT_NOTE, A, 3, 0);
  create(c.debugNames, SynDebugNames, ".debug_names", SHT_PROGBITS, 0, 2, 0);
  create(c.gdbIndex, SynGdbIndex, ".gdb_index", SHT_PROGBITS, 0, 0, 0);
  create(c.relocatable, SynGnuStack, ".note.GNU-stack", SHT_PROGBITS, 0, 0, 0);
  create(!c.stripAll, SynSymtab, ".symtab", SHT_SYMTAB, 0, 3, 24);
  create(c.sectionHeader, SynShstrtab, ".shstrtab", SHT_STRTAB, 0, 0, 0);
  create(!c.stripAll, SynStrtab, ".strtab", SHT_STRTAB, 0, 0, 0);
  if (script.hasSections && script.describedClasses.contains(ODataRelRo)) // It is to be next to .data.rel.ro.
    f.names[firstSec + SynBssRelRo] = ".data.rel.ro.bss";
}

void yauld::layoutOutput(Ctx &ctx) {
  createSyntheticSections(ctx);
  if (ctx.arg.debugNames)
    mergeDebugNames(ctx);
  if (ctx.arg.gdbIndex)
    createGdbIndex(ctx);
  if (ctx.script->hasDescriptions)
    matchSections(ctx);
  mergeSections(ctx);
  phase(ctx, "merge");
  if (ctx.script->hasDescriptions)
    commitSections(ctx);
  if (ctx.arg.icf)
    foldSections(ctx);
  readCallGraph(ctx);
  if (ctx.arg.branchToBranch)
    redirectBranches(ctx);
  if (!ctx.script->hasDescriptions)
    layoutInputs(ctx);
  phase(ctx, "runs");
  if (!ctx.arg.relocatable)
    addSymbolsOfSections(ctx);
  demoteSymbols(ctx);
  defineSymbols(ctx);
  phase(ctx, "demote");
  scanExact(ctx);
  phase(ctx, "exact scan");

  countSymbols(ctx);
  if (ctx.hasDynsym && ctx.arg.gnuHash)
    buildGnuHash(ctx);
  if (ctx.hasDynsym && ctx.arg.sysvHash)
    buildSysvHash(ctx);
  for (u32 i = 0; i < ctx.dynSyms.n; ++i)
    addSlots(ctx, ctx.dynSyms[i].id).dynsym = i + 1;
  checkSharedReferences(ctx);
  phase(ctx, "symbols");
  u64 ehSize = layoutEhFrame(ctx);
  reportDiags(ctx);
  phase(ctx, "eh_frame");

  bool usesGotSym = ctx.needsGotBase;
  for (LinkerSym &s : ctx.linkerSyms)
    usesGotSym |= s.kind == LinkerSym::GotPlt;
  bool anyEh = synSec(ctx, SynEhFrame).type &&
               std::any_of(ctx.liveObjs.begin(), ctx.liveObjs.end(), [](ObjFile *f) { return f->ehs.n; });
  u64 numGotRels = 0; // not relative
  for (GotEntry &g : ctx.gotEntries) {
    u32 type = gotRelType(ctx, g);
    numGotRels += type && type != ctx.arch->relativeRel;
    if (g.use == GotTlsIe && ctx.arg.shared)
      ctx.arg.dtFlags |= DF_STATIC_TLS;
  }
  u32 numPlt = ctx.pltSyms.n;
  const Arch &arch = *ctx.arch;
  if (ctx.arg.pic)
    collectRelative(ctx);
  u64 numRela = ctx.numRelative + ctx.dynRelocs.n + numGotRels + ctx.ifuncs.n;
  ctx.numGotPlt = numPlt || usesGotSym ? 3 + numPlt : 0;
  for (const CopiedSym &c : ctx.copiedSyms)
    numRela += !c.alias;
  auto add = [&](Synthetic s, u64 size, bool needed = true) {
    Sec &sec = synSec(ctx, s);
    sec.size = checkedSize(ctx, size, ctx.synFile->names[firstSec + s]);
    if (!sec.type) {
      if (ctx.synFile->stateOf(&sec) & Discarded)
        ctx.syn[s].discarded = alloc<u8>(size);
      return;
    }
    append(ctx, *ctx.synFile, firstSec + s, needed);
    if (needed)
      ctx.syn[s].out = 0; // set below
  };
  // Sections of the same rank keep this order. Sizes of 0 are set below.
  const u32 numDyn = ctx.dynSyms.n + 1;
  const Config &c = ctx.arg;
  add(SynInterp, c.interp.size() + 1);
  add(SynBss, 0, false);
  add(SynBssRelRo, 0, false);
  add(SynBuildId, c.buildId ? buildIdOffset + c.buildId->size() : 0);
  add(SynDynsym, 24 * u64(numDyn));
  add(SynVersym, 2 * u64(numDyn), ctx.verdef.n || ctx.verneed.n);
  add(SynVerdef, ctx.verdef.n);
  add(SynVerneed, ctx.verneed.n, ctx.verneed.n);
  add(SynGnuHash, 4 * u64(ctx.gnuHash.n));
  add(SynHash, 4 * u64(ctx.sysvHash.n));
  add(SynDynamic, 0);
  add(SynDynstr, 0);
  add(SynRelaDyn, 24 * numRela, numRela || (c.pic && !c.relrPack && ctx.gotRelaxed));
  add(SynRelrDyn, 0, c.pic && (ctx.hasRelr || ctx.gotRelaxed));
  add(SynEhFrameHdr, 12 + 8 * u64(ctx.numFdes), anyEh);
  add(SynEhFrame, ehSize, anyEh);
  add(SynPackageNote, 16 + alignTo(c.packageMetadata.size() + 1, 4));
  add(SynGot, 8 * u64(ctx.gotEntries.n), ctx.gotEntries.n || ctx.gotRelaxed);
  add(SynGotPlt, 8 * u64(ctx.numGotPlt + ctx.ifuncs.n), ctx.numGotPlt || ctx.ifuncs.n);
  add(SynRelaPlt, 24 * u64(numPlt), numPlt);
  const bool usesHeader = numPlt || (arch.pltSecHeaderSize && ctx.ifuncs.n);
  add(SynPlt, arch.pltHeaderSize + arch.pltEntrySize * u64(numPlt), arch.pltSec ? numPlt : usesHeader);
  add(SynPltSec, arch.pltSecHeaderSize + arch.pltEntrySize * u64(numPlt), usesHeader);
  add(SynIplt, arch.pltEntrySize * u64(ctx.ifuncs.n), ctx.ifuncs.n);
  add(SynGnuProperty, 32);
  add(SynDebugNames, sizeOfDebugNames(ctx), sizeOfDebugNames(ctx));
  add(SynGdbIndex, sizeOfGdbIndex(ctx), sizeOfGdbIndex(ctx));
  add(SynGnuStack, 0);
  add(SynSymtab, 24 * u64(ctx.numSymtab));
  add(SynShstrtab, 0);
  add(SynStrtab, ctx.strtabSize);
  // As in lld, --section-start takes a section out of what the padding is for.
  auto needsRelro = [&](const OutSec &o) {
    return isRelro(ctx, o) && !(o.type == SHT_NOBITS && o.flags & SHF_TLS) && !startOf(ctx, o.name);
  };
  add(SynRelroPadding, 0,
      ctx.script->hasDescriptions ||
          (std::any_of(ctx.outs.begin(), ctx.outs.end(), needsRelro) && !startOf(ctx, ".relro_padding")));

  for (OutSec &o : ctx.outs) {
    if (!ctx.arg.sectionHeader && !(o.flags & SHF_ALLOC))
      o.type = SHT_NOBITS; // is not in the output
    o.startVA = startOf(ctx, o.name);
    o.rank = rankOf(ctx, o);
  }
  if (ctx.script->hasDescriptions)
    orderOutputs(ctx);
  else
    describeOutputs(ctx);
  for (int i = 0; i < int(ctx.outs.size()); ++i) {
    OutSec &o = ctx.outs[i];
    ctx.outOfClass[o.cls] = i;
    o.shName = ctx.shstrtab.add(o.name);
  }
  for (int s = 0; s < numSynthetics; ++s)
    if (SynPlace &p = ctx.syn[s]; p.out >= 0)
      p.out = ctx.outOfClass[ctx.synFile->secs[firstSec + s].osec];
  for (int out : ctx.outOfClass)
    ctx.shndxOfClass.push_back(shndxOf(ctx, out));
  ctx.shndxOfClass[OStripped] = SHN_ABS;
  if (synOut(ctx, SynShstrtab))
    resize(ctx, SynShstrtab, ctx.shstrtab.data.size());
  auto link = [&](Synthetic from, Synthetic to) {
    if (synOut(ctx, from) && synOut(ctx, to))
      synOut(ctx, from)->link = ctx.syn[to].out + 1;
  };
  link(SynDynsym, SynDynstr);
  link(SynVersym, SynDynsym);
  link(SynVerdef, SynDynstr);
  link(SynVerneed, SynDynstr);
  link(SynGnuHash, SynDynsym);
  link(SynHash, SynDynsym);
  link(SynDynamic, SynDynstr);
  if (numRela)
    link(SynRelaDyn, SynDynsym);
  link(SynRelaPlt, SynDynsym);
  link(SynSymtab, SynStrtab);
  linkCopiedSections(ctx);
  if (OutSec *o = synOut(ctx, SynDynsym))
    o->info = 1;
  if (OutSec *o = synOut(ctx, SynVerdef))
    o->info = ctx.verdef.n / verdefSize;
  if (OutSec *o = synOut(ctx, SynVerneed))
    o->info = ctx.numVerneed;
  if (OutSec *o = synOut(ctx, SynSymtab))
    o->info = ctx.numLocalSyms;
  if (OutSec *o = synOut(ctx, SynRelaPlt); o && synOut(ctx, SynGotPlt)) {
    o->info = ctx.syn[SynGotPlt].out + 1;
    o->flags |= SHF_INFO_LINK;
  }

  if (!ctx.arg.relocatable)
    ctx.script->phdrs.empty() ? createPhdrs(ctx) : createDescribedPhdrs(ctx);
  ctx.headerSize = sizeof(Ehdr) + ctx.phdrs.size() * sizeof(Phdr);
  if (ctx.hasDynsym) {
    computeDynamic(ctx);
    resize(ctx, SynDynstr, ctx.dynstr.data.size());
    resize(ctx, SynDynamic, 16 * ctx.dynamicEntries.n);
  }
  placeLinkerSyms(ctx);
  checkCrossRefs(ctx);
  finalizeAddresses(ctx);
  checkScriptConditions(ctx);
  if (ctx.script->hasSections)
    allocateHeaders(ctx);
  removeEmptyLoads(ctx);
  phase(ctx, "addresses");
  assignValues(ctx);
  if (sizeOfDebugNames(ctx))
    relocateDebugNames(ctx);
  if (!ctx.e.count)
    compressSections(ctx);
  assignFileOffsets(ctx);
  writeMapAndCref(ctx);
  if (ctx.arg.printMemoryUsage)
    printMemoryUsage(ctx);
  if (ctx.arg.checkSections)
    checkSections(ctx);
  checkErrors(ctx);
  checkSupported(ctx);
  assignEntry(ctx);
  if (ctx.hasDynsym)
    computeDynamic(ctx);
  phase(ctx, "values");
}
