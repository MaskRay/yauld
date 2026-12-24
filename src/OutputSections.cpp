//===- OutputSections.cpp - Output sections from input sections ---------===//

// Without the descriptions of a linker script: which output sections there are, and where the input sections are in
// them.

#include "Layout.h"
#include "LinkerScript.h"
#include <algorithm>
#include <charconv>
#include <span>

using namespace yauld;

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
void yauld::appendSection(Ctx &ctx, ObjFile &f, u32 i, bool needed) {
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

u32 yauld::checkedSize(Ctx &ctx, u64 size, string_view name) {
  if (size > UINT32_MAX)
    unsupported(ctx, "a size of 4 GiB or more for " + str(name));
  return size;
}

// Without SECTIONS it is the last section of its output section.
void yauld::resizeSynthetic(Ctx &ctx, Synthetic s, u64 size) {
  Sec &sec = synSec(ctx, s);
  sec.size = checkedSize(ctx, size, ctx.synFile->names[firstSec + s]);
  if (ctx.script->hasDescriptions)
    return;
  u64 end = ctx.synFile->secOff[firstSec + s] + size;
  ctx.classRuns[sec.osec].back().end = synOut(ctx, s)->size = end;
}

void yauld::layoutInputs(Ctx &ctx) {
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

// lld: Writer::resolveShfLinkOrder. Sections with SHF_LINK_ORDER get the order of the sections they are linked to and
// precede others.
void yauld::resolveLinkOrder(Ctx &ctx) {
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
void yauld::linkCopiedSections(Ctx &ctx) {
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
