//===- MergeSections.cpp - Contents of SHF_MERGE sections ---------------===//

// Finds the equal pieces of the sections that are merged and gives the different ones offsets.

#include "Layout.h"
#include "LinkerScript.h"
#include <algorithm>
#include <array>
#include <span>
#include <unordered_map>
#include <utility>

using namespace yauld;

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

void yauld::mergeSections(Ctx &ctx) {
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
