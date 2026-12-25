//===- OutputSections.cpp - Output sections from input sections -----------===//

// Without the descriptions of a linker script: which output sections there are, and where the input sections are in
// them. An output section has a class, the number of its name. Its input sections are in the order of the input, except
// for .init_array and the like and sections with SHF_LINK_ORDER.

#include "Layout.h"
#include "LinkerScript.h"
#include <algorithm>
#include <charconv>
#include <span>
#include <utility>

using namespace yauld;

namespace {
// Attributes of the output section of a class
struct ClassInfo {
  u64 first = ~0ull; // position of its first section
  u32 type = 0;
  u16 flags = 0;
  i32 entsizeCode = -1; // -1: there are no sections yet
  u8 p2align = 0;
  bool isIncompatible = false; // types or flags
};
// A section of a class that is ordered
struct OrderedSection {
  u32 cls;
  i64 priority;
  u32 filePos; // in liveObjs
  u32 sec;
  u32 linkedTo; // RunRef::linkedTo
  auto operator<=>(const OrderedSection &) const = default;
};
// What a thread has found
struct ThreadInfo {
  std::vector<ClassInfo> classes;
  Vec<OrderedSection> ordered;
};
} // namespace

// The same as mergeOutFlags() for Sec::flags
static u16 mergeFlags(Ctx &ctx, u16 a, u16 b) {
  const u16 common = ctx.arch->machineFlagIsCommon ? SMachine : 0;
  return (a | b) & ~((a ^ b) & common);
}

// lld: OutputSection::commitSection. Adds the attributes of some sections of the class to those of the others.
static void commit(Ctx &ctx, ClassInfo &info, const ClassInfo &added) {
  const u64 first = std::min(info.first, added.first);
  if (info.entsizeCode < 0) {
    info = added;
    info.first = first;
    return;
  }
  info.first = first;
  if (info.type != added.type) {
    if (!mergesToProgbits(ctx, info.type) || !mergesToProgbits(ctx, added.type))
      info.isIncompatible = true;
    info.type = SHT_PROGBITS;
  }
  if (added.isIncompatible || (info.flags ^ added.flags) & STls)
    info.isIncompatible = true;
  if (info.flags != added.flags)
    info.flags = mergeFlags(ctx, info.flags, added.flags);
  info.p2align = std::max(info.p2align, added.p2align);
  if (info.entsizeCode != added.entsizeCode)
    info.entsizeCode = 0;
}

int yauld::priority(string_view name) {
  constexpr int noPriority = 65536;
  const size_t dot = name.rfind('.');
  if (dot == string_view::npos)
    return noPriority;
  const char *digits = name.data() + dot + 1;
  const char *end = name.data() + name.size();
  int number;
  if (digits == end || std::from_chars(digits, end, number).ptr != end)
    return noPriority;
  const bool isCtors = dot == strlen(".ctors") && (name.starts_with(".ctors") || name.starts_with(".dtors"));
  return isCtors ? 65535 - number : number;
}

// Whether the file is <which>.o, <which>?.o, as in crtbeginS.o, or clang_rt.<which>*.o. (lld: isCrt)
static bool isCrt(const ObjFile &file, string_view which) {
  constexpr string_view clangPrefix = "clang_rt.";
  string_view name = file.member.empty() ? file.path : file.member;
  name.remove_prefix(name.rfind('/') + 1);
  if (!name.ends_with(".o"))
    return false;
  name.remove_suffix(2);
  if (name.starts_with(clangPrefix))
    return name.substr(clangPrefix.size()).starts_with(which);
  return name.starts_with(which) && name.size() <= which.size() + 1;
}

i64 yauld::ctorsPriority(const ObjFile &file, string_view name) {
  constexpr i64 farAway = 1ll << 40;
  i64 end = 0;
  if (isCrt(file, "crtbegin"))
    end = -farAway;
  else if (isCrt(file, "crtend"))
    end = farAway;
  return end - priority(name);
}

// Gives the sections of a class offsets in the order of classRuns, and returns the size of the output section.
static u64 placeOrdered(Ctx &ctx, u32 cls) {
  u64 pos = 0;
  for (RunRef &run : ctx.classRuns[cls]) {
    const Sec &sec = run.file->secs[run.first];
    pos = alignTo(pos, 1ull << placedAlign(ctx, *run.file, sec));
    run.file->secOff[run.first] = pos;
    pos += placedSize(ctx, *run.file, sec);
    run.end = pos;
  }
  return pos;
}

static u64 endOf(const Run &run, u64 pos) {
  for (u32 i = 0; i < run.numSegs; ++i)
    pos = alignTo(pos, 1ull << run.segs[i].p2align) + run.segs[i].size;
  return pos;
}

// The sections of thunks can have a larger alignment than the output section, which then counts from its address.
u64 yauld::placeMoved(Ctx &ctx, const OutSec &out) {
  // Places the sections of a run from an offset on, and returns its end.
  auto place = [&](const RunRef &run, u64 start) {
    ObjFile &file = *run.file;
    u64 dot = out.addr + start;
    for (u32 i = run.first; i <= run.last; ++i) {
      const Sec &sec = file.secs[i];
      if (sec.osec != out.cls || !hasPlace(ctx, file, i))
        continue;
      dot = alignTo(dot, 1ull << placedAlign(ctx, file, sec));
      file.secOff[i] = dot - out.addr;
      dot += placedSize(ctx, file, sec);
    }
    return dot - out.addr;
  };

  // The summaries count from an aligned address, which out.addr is.
  std::vector<const RunRef *> moved;
  u64 pos = 0;
  for (RunRef &run : ctx.classRuns[out.cls]) {
    if (!run.summary) {
      pos = place(run, pos);
    } else {
      if (std::exchange(run.summary->start, pos) != pos)
        moved.push_back(&run);
      pos = endOf(*run.summary, pos);
    }
    run.end = pos;
  }
  parallelFor(ctx, moved.size(), [&](size_t i) { place(*moved[i], moved[i]->summary->start); }, 16);
  return pos;
}

void yauld::appendSection(Ctx &ctx, ObjFile &file, u32 secIndex, bool needed) {
  const Sec &sec = file.secs[secIndex];
  if (needed)
    file.state[secIndex].store(Live, relaxed);
  // Descriptions have a place for the synthetic sections already.
  if (ctx.script->hasDescriptions) {
    if (&file == ctx.copyFile)
      addSection(ctx, file, secIndex);
    return;
  }

  int &outIndex = ctx.outOfClass[sec.osec];
  OutputDesc desc{};
  desc.hasInputs = outIndex >= 0;
  if (outIndex < 0) {
    // As in lld, what an expression refers to exists even if it is empty.
    if (!needed && !ctx.script->usedClasses.contains(sec.osec))
      return;
    outIndex = ctx.outs.size();
    OutSec &out = ctx.outs.emplace_back();
    out.name = className(ctx, sec.osec);
    out.cls = sec.osec;
  }
  OutSec &out = ctx.outs[outIndex];
  out.desc = &desc;
  commitSection(ctx, out, file, sec);
  out.desc = nullptr;
  if (!needed)
    return;
  file.secOff[secIndex] = alignTo(out.size, 1ull << sec.p2align);
  out.size = file.secOff[secIndex] + placedSize(ctx, file, sec);
  ctx.classRuns[sec.osec].push({&file, out.size, secIndex, secIndex});
}

u32 yauld::checkedSize(Ctx &ctx, u64 size, string_view name) {
  if (size > UINT32_MAX)
    unsupported(ctx, "a size of 4 GiB or more for " + str(name));
  return size;
}

void yauld::resizeSynthetic(Ctx &ctx, Synthetic syn, u64 size) {
  Sec &sec = synSec(ctx, syn);
  sec.size = checkedSize(ctx, size, ctx.synFile->names[firstSec + syn]);
  // With descriptions, assignAddresses() does the rest.
  if (ctx.script->hasDescriptions)
    return;
  const u64 end = ctx.synFile->secOff[firstSec + syn] + size;
  ctx.classRuns[sec.osec].back().end = end;
  synOut(ctx, syn)->size = end;
}

namespace {
// Finds the output sections and gives the input sections offsets. The threads work on whole files. Where the sections
// of a file start in an output section depends on the files before, so that a file is first summarized by a Run for
// each output section.
class InputLayout {
public:
  InputLayout(Ctx &ctx) : ctx(ctx), numCls(numClasses(ctx)), isOrdered(numCls), fileRuns(ctx.liveObjs.size) {}
  void run();

private:
  void findOrderedClasses();
  void summarize(u32 filePos);
  void addToRun(Run &run, u64 size, u8 p2align, const ObjFile &file);
  void collectOrdered(ObjFile &file, Vec<OrderedSection> &ordered);
  void createOutputs();
  void reportIncompatible(u32 cls);
  void placeRuns();
  void setOffsets(u32 filePos);
  void placeOrderedClasses();
  void removeEmptyOutputs();

  Ctx &ctx;
  const u32 numCls;
  // Classes whose sections are not in the order of the input
  std::vector<u8> isOrdered;
  std::vector<Vec<Run>> fileRuns; // by position in liveObjs
  PerThread<ThreadInfo> threadInfos;
  // By class: index in the runs of the current file + 1. All are 0 between two files.
  PerThread<Vec<u32>> runOfClass;
  std::vector<u32> classOrder; // of the first sections
  std::vector<u64> sizes;      // by class, without those that are ordered
};
} // namespace

void InputLayout::findOrderedClasses() {
  for (u32 cls : {OInitArray, OFiniArray, OCtors, ODtors})
    isOrdered[cls] = true;
  if (!ctx.hasLinkOrder)
    return;
  for (const ObjFile *file : ctx.liveObjs)
    for (const Dependent &dependent : file->dependents)
      if (hasPlace(ctx, *file, dependent.sec))
        isOrdered[file->secs[dependent.sec].osec] = true;
}

// Adds a section to the end of a run.
void InputLayout::addToRun(Run &run, u64 size, u8 p2align, const ObjFile &file) {
  if (run.numSegs && p2align <= run.segs[run.numSegs - 1].p2align) {
    u64 &segSize = run.segs[run.numSegs - 1].size;
    segSize = alignTo(segSize, 1ull << p2align) + size;
    return;
  }
  if (run.numSegs == std::size(run.segs))
    unsupported(ctx, file.name() + ": more than 8 increasing alignments");
  run.segs[run.numSegs++] = {size, p2align};
}

// Finds the sections of a file in classes that are ordered by priority or by SHF_LINK_ORDER.
void InputLayout::collectOrdered(ObjFile &file, Vec<OrderedSection> &ordered) {
  for (u32 header = 1; header < file.numShdrs; ++header) {
    const u32 secIndex = file.secIdx[header];
    if (secIndex < firstSec || !hasPlace(ctx, file, secIndex))
      continue;
    const Sec &sec = file.secs[secIndex];
    if (!isOrdered[sec.osec])
      continue;
    const char *name = file.shstrtab + file.shdrs[header].name;
    i64 prio = 0;
    if (sec.osec == OInitArray || sec.osec == OFiniArray)
      prio = priority(name);
    else if (sec.osec == OCtors || sec.osec == ODtors)
      prio = ctorsPriority(file, name);
    const u32 linkedTo = sec.flags & SLinkOrder ? file.secIdx[file.shdrs[header].link] : 0;
    ordered.push({sec.osec, prio, file.pos, secIndex, linkedTo});
  }
}

// Computes the runs of a file, and what it contributes to the attributes of output sections.
void InputLayout::summarize(u32 filePos) {
  ObjFile &file = *ctx.liveObjs[filePos];
  Vec<Run> &runs = fileRuns[filePos];
  ThreadInfo &info = *threadInfos;
  info.classes.resize(numCls);
  Vec<u32> &runOf = *runOfClass;
  runOf.reserve(numCls); // zeros
  bool hasOrdered = false;
  for (u32 i = firstSec; i < file.numSecs; ++i) {
    // As in lld, a section that is folded still has a say in the attributes.
    const bool isFolded = file.state[i].load(relaxed) & Folded;
    if (!isFolded && !hasPlace(ctx, file, i))
      continue;
    const Sec &sec = file.secs[i];
    const u32 cls = sec.osec;
    const u8 p2align = placedAlign(ctx, file, sec);
    const u64 pos = u64(filePos) << 32 | i;
    commit(ctx, info.classes[cls], {pos, secType(ctx, sec.type), sec.flags, sec.entsizeCode, p2align, false});
    if (isFolded)
      continue;
    if (!runOf[cls]) {
      if (isOrdered[cls]) {
        hasOrdered = true;
        continue;
      }
      runs.push({cls, 0, i, i, {}, 0});
      runOf[cls] = runs.size;
    }
    Run &run = runs[runOf[cls] - 1];
    run.last = i;
    addToRun(run, placedSize(ctx, file, sec), p2align, file);
  }
  for (const Run &run : runs)
    runOf[run.cls] = 0;
  if (hasOrdered)
    collectOrdered(file, info.ordered);
}

// Adds the sections of a class to an output section one by one for the messages.
void InputLayout::reportIncompatible(u32 cls) {
  OutputDesc desc{};
  OutSec out;
  out.name = className(ctx, cls);
  out.desc = &desc;
  for (const ObjFile *file : ctx.liveObjs)
    for (u32 i = firstSec; i < file->numSecs; ++i)
      if (file->secs[i].osec == cls && (hasPlace(ctx, *file, i) || file->state[i].load(relaxed) & Folded))
        commitSection(ctx, out, *file, file->secs[i]);
}

// Creates the output sections, in the order of their first input sections.
void InputLayout::createOutputs() {
  std::vector<ClassInfo> classes(numCls);
  threadInfos.each([&](ThreadInfo &info) {
    for (u32 cls = 0; cls < info.classes.size(); ++cls)
      if (info.classes[cls].entsizeCode >= 0)
        commit(ctx, classes[cls], info.classes[cls]);
  });
  for (u32 cls = 0; cls < numCls; ++cls)
    if (classes[cls].entsizeCode >= 0 && cls != OStripped)
      classOrder.push_back(cls);
  std::sort(classOrder.begin(), classOrder.end(), [&](u32 a, u32 b) { return classes[a].first < classes[b].first; });

  ctx.outOfClass.assign(numCls, -1);
  for (u32 cls : classOrder) {
    const ClassInfo &info = classes[cls];
    if (info.isIncompatible)
      reportIncompatible(cls);
    ctx.outOfClass[cls] = ctx.outs.size();
    OutSec &out = ctx.outs.emplace_back();
    out.name = className(ctx, cls);
    out.cls = cls;
    out.type = info.type;
    out.align = 1u << info.p2align;
    out.entsize = entsizeOf(ctx, info.entsizeCode);
    out.flags = outFlags(ctx, info.flags);
  }
}

void InputLayout::placeRuns() {
  ctx.classRuns.resize(numCls);
  sizes.resize(numCls);
  for (u32 filePos = 0; filePos < ctx.liveObjs.size; ++filePos)
    for (Run &run : fileRuns[filePos]) {
      u64 &size = sizes[run.cls];
      run.start = size;
      size = endOf(run, run.start);
      ctx.classRuns[run.cls].push(
          {ctx.liveObjs[filePos], size, run.first, run.last, /*linkedTo=*/0, /*nopsBefore=*/0, &run});
    }
}

// Gives the sections of a file offsets, now that the starts of its runs are known.
void InputLayout::setOffsets(u32 filePos) {
  ObjFile &file = *ctx.liveObjs[filePos];
  Vec<Run> &runs = fileRuns[filePos];
  u64 *positions = alloc<u64>(runs.size);
  Vec<u32> &runOf = *runOfClass;
  runOf.reserve(numCls);
  for (u32 i = 0; i < runs.size; ++i) {
    runOf[runs[i].cls] = i + 1;
    positions[i] = runs[i].start;
  }
  for (u32 i = firstSec; i < file.numSecs; ++i) {
    const Sec &sec = file.secs[i];
    if (!hasPlace(ctx, file, i))
      continue;
    const u32 run = runOf[sec.osec];
    // A class without a run is ordered.
    if (!run)
      continue;
    u64 &pos = positions[run - 1];
    pos = alignTo(pos, 1ull << placedAlign(ctx, file, sec));
    file.secOff[i] = pos;
    pos += placedSize(ctx, file, sec);
  }
  for (const Run &run : runs)
    runOf[run.cls] = 0;
}

void InputLayout::placeOrderedClasses() {
  std::vector<OrderedSection> ordered;
  threadInfos.each([&](ThreadInfo &info) { ordered.insert(ordered.end(), info.ordered.begin(), info.ordered.end()); });
  std::sort(ordered.begin(), ordered.end());
  for (const OrderedSection &section : ordered)
    ctx.classRuns[section.cls].push({ctx.liveObjs[section.filePos], 0, section.sec, section.sec, section.linkedTo});
  for (u32 cls : classOrder)
    ctx.outs[ctx.outOfClass[cls]].size = isOrdered[cls] ? placeOrdered(ctx, cls) : sizes[cls];
}

// Folding may leave no section with SHF_LINK_ORDER of an output section.
void InputLayout::removeEmptyOutputs() {
  if (!ctx.folded.size)
    return;
  if (!std::erase_if(ctx.outs, [&](const OutSec &out) { return !ctx.classRuns[out.cls].size; }))
    return;
  std::fill(ctx.outOfClass.begin(), ctx.outOfClass.end(), -1);
  for (u32 i = 0; i < ctx.outs.size(); ++i)
    ctx.outOfClass[ctx.outs[i].cls] = i;
}

void InputLayout::run() {
  findOrderedClasses();
  parallelFor(ctx, ctx.liveObjs.size, [&](size_t filePos) { summarize(filePos); });
  createOutputs();
  placeRuns();
  parallelFor(ctx, ctx.liveObjs.size, [&](size_t filePos) { setOffsets(filePos); });
  placeOrderedClasses();
  removeEmptyOutputs();
}

void yauld::layoutInputs(Ctx &ctx) { InputLayout(ctx).run(); }

// SHF_LINK_ORDER

namespace {
// Orders sections as the ones that they are linked to. Sections without a link follow.
struct LinkOrderKey {
  bool hasNoLink = true;
  u64 addr = 0; // of the output section
  int out = 0;
  u64 off = 0;
  auto operator<=>(const LinkOrderKey &) const = default;
};
} // namespace

static LinkOrderKey linkOrderKey(Ctx &ctx, const RunRef &run) {
  if (!run.linkedTo)
    return {};
  const ObjFile &file = *run.file;
  const Sec &linked = file.secs[run.linkedTo];
  const u8 state = file.state[run.linkedTo].load(relaxed);
  if (state & Live && linked.osec != OStripped) {
    const int out = ctx.outOfClass[linked.osec];
    return {/*hasNoLink=*/false, ctx.outs[out].addr, out, file.secOff[run.linkedTo]};
  }
  const string name = state & Discarded ? "<internal>:()" : file.place(&linked);
  error(ctx, file.place(&file.secs[run.first]) + ": sh_link points to discarded section " + name);
  return {};
}

// Sorts some sections of an output section. Returns false if none of them has a link.
static bool sortByLink(Ctx &ctx, OutSec &out, std::span<RunRef> runs) {
  if (std::none_of(runs.begin(), runs.end(), [](const RunRef &run) { return run.linkedTo; }))
    return false;
  using Item = std::pair<LinkOrderKey, RunRef>;
  std::vector<Item> items;
  for (const RunRef &run : runs)
    items.push_back({linkOrderKey(ctx, run), run});
  std::stable_sort(items.begin(), items.end(), [](const Item &a, const Item &b) { return a.first < b.first; });
  // lld's map has them unsorted after an error. With -r, their offsets remain, so that the order has no effect.
  if (!ctx.e.count && !ctx.arg.relocatable)
    for (size_t i = 0; i < items.size(); ++i)
      runs[i] = items[i].second;
  // As in lld, the first section of the output section decides about sh_link.
  const LinkOrderKey &first = items[0].first;
  if (!first.hasNoLink && runs.data() == ctx.classRuns[out.cls].data)
    out.link = first.out + 1;
  return true;
}

void yauld::resolveLinkOrder(Ctx &ctx) {
  std::vector<OutSec *> sorted;
  for (OutSec &out : ctx.outs) {
    if (!(out.flags & SHF_LINK_ORDER) || !(ctx.arg.sectionHeader || out.flags & SHF_ALLOC))
      continue;
    const Vec<RunRef> &runs = ctx.classRuns[out.cls];
    const std::span<RunRef> all{runs.data, runs.size};
    forEachOf<InputDesc>(out.desc->commands, [&](InputDesc &in) {
      if (sortByLink(ctx, out, all.subspan(in.first, in.num)) && !ctx.script->hasDescriptions)
        sorted.push_back(&out);
    });
  }
  // The keys depend on the old offsets.
  for (OutSec *out : sorted)
    out->size = placeOrdered(ctx, out->cls);
}

// -r and --emit-relocs

std::vector<u32> yauld::membersInOutput(Ctx &ctx, const ObjFile &file, const Sec &group) {
  std::vector<u32> members;
  for (u32 off = 4; off < group.size; off += 4) {
    const u32 secIndex = file.secIdx[read<u32>(file.data + group.off + off)];
    if (secIndex < firstSec || !(file.state[secIndex].load(relaxed) & Live))
      continue;
    // Members may be in the same output section, or in none.
    const u32 shndx = ctx.outOfClass[file.secs[secIndex].osec] + 1;
    if (std::find(members.begin(), members.end(), shndx) == members.end())
      members.push_back(shndx);
  }
  return members;
}

void yauld::linkCopiedSections(Ctx &ctx) {
  for (OutSec &out : ctx.outs) {
    // The first section, if it is from an input file
    const Vec<RunRef> &runs = ctx.classRuns[out.cls];
    const ObjFile *file = nullptr;
    if (ctx.arg.copyRelocs && runs.size && runs[0].file->shdrs)
      file = runs[0].file;

    if (out.type == SHT_GROUP) {
      out.link = ctx.syn[SynSymtab].out + 1;
      if (file) {
        const Sec &group = file->secs[runs[0].first];
        out.info = symtabIndex(ctx, *file, file->shdrs[file->headerOf(&group)].info);
      }
    } else if (isRelocType(out.type) && file) {
      const Sec &target = file->secs[file->secs[runs[0].first].relOff];
      out.link = ctx.syn[SynSymtab].out + 1;
      out.info = ctx.outOfClass[target.osec] + 1;
      out.flags |= SHF_INFO_LINK;
    }
  }
}
