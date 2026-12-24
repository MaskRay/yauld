// The layout that linker scripts describe: which input sections an output section has, and the order of the output
// sections. Addresses, also those of the default layout.
#include "Arch.h"
#include "Layout.h"
#include "LinkerScript.h"
#include <algorithm>
#include <bit>
#include <span>
#include <utility>

using namespace yauld;

// Matching

static bool matchesAny(const std::vector<NamePattern> &patterns, string_view s) {
  return std::any_of(patterns.begin(), patterns.end(), [&](const NamePattern &p) { return p.match(s); });
}

static bool matchesFile(const InputDesc &in, const SectionPattern &p, const ObjFile &f) {
  if (in.fileKind == InputDesc::AnyFile && in.file.text == "*" && !in.file.isExact && p.excludedFiles.empty())
    return true;
  const string name = f.member.empty() ? str(f.path) : str(f.path) + ":" + str(f.member);
  const bool matches =
      in.fileKind == InputDesc::Archive ? in.file.match(f.member.empty() ? "" : f.path) : in.file.match(name);
  return matches && !(in.fileKind == InputDesc::NoArchive && !f.member.empty()) && !matchesAny(p.excludedFiles, name);
}

static bool matchesFlags(const InputDesc &in, u64 flags) {
  return (flags & in.withFlags) == in.withFlags && !(flags & in.withoutFlags);
}

void yauld::collectPatterns(Ctx &ctx) {
  LinkerScript &script = *ctx.script;
  script.hasDescriptions = script.hasSections || !script.phdrs.empty() || !script.regions.empty() || ctx.arg.unique ||
                           ctx.arg.copyRelocs || !ctx.symbolOrder.empty() || !ctx.arg.callGraphFile.empty() ||
                           !ctx.arg.shuffleSections.empty();
  auto collect = [&](OutputDesc &o) {
    script.hasDescriptions = true;
    forEachOf<InputDesc>(o.commands, [&](InputDesc &in) {
      script.keeps |= in.keep && ctx.arg.gcSections;
      for (const SectionPattern &p : in.patterns)
        script.patterns.push_back({&in, &p});
    });
  };
  for (OutputDesc *o : script.overwrites)
    collect(*o);
  forEachOf<OutputDesc>(script.commands, [&](OutputDesc &o) {
    auto by = std::find_if(script.overwrites.begin(), script.overwrites.end(),
                           [&](OutputDesc *p) { return p->name == o.name && p->when == OutputDesc::Always; });
    if (o.name != "/DISCARD/" && by != script.overwrites.end()) {
      if (o.cls < (*by)->cls) // is that of expressions
        std::swap(o.cls, (*by)->cls);
      forEachOf<InputDesc>(o.commands, [](InputDesc &in) { in.isOverwritten = true; });
    }
    collect(o);
  });
}

// Those that match the name of a section. The name must outlive the link.
static const std::vector<u32> &patternsOf(Ctx &ctx, string_view name) {
  const auto &patterns = ctx.script->patterns;
  auto [it, isNew] = (*ctx.script->patternsOf).try_emplace(name);
  for (u32 i = 0; isNew && i < patterns.size(); ++i)
    if (matchesAny(patterns[i].second->names, name))
      it->second.push_back(i);
  return it->second;
}

constexpr u32 noPattern = ~0u;
static u32 firstMatch(Ctx &ctx, const ObjFile &f, string_view name, u64 flags, u32 from) {
  for (u32 i : patternsOf(ctx, name))
    if (auto [in, p] = ctx.script->patterns[i];
        i >= from && !in->isOverwritten && matchesFlags(*in, flags) && matchesFile(*in, *p, f))
      return i;
  return noPattern;
}

// lld: LinkerScript::shouldKeep, which ignores EXCLUDE_FILE
bool yauld::isKept(Ctx &ctx, const ObjFile &f, string_view name, u64 flags) {
  static const SectionPattern all;
  for (u32 i : patternsOf(ctx, name))
    if (const InputDesc &in = *ctx.script->patterns[i].first;
        in.keep && matchesFlags(in, flags) && matchesFile(in, all, f))
      return true;
  return false;
}

namespace {
struct Match {
  u64 pos; // among all input sections
  ObjFile *file;
  u32 sec;
  string_view name;
  u32 pattern;
  Sec &section() const { return file->secs[sec]; }
};
} // namespace

static void sortMatches(std::vector<Match>::iterator begin, std::vector<Match>::iterator end, SortBy by) {
  switch (by) {
  case SortBy::Default:
  case SortBy::None:
    return;
  case SortBy::Alignment:
    std::stable_sort(begin, end,
                     [](const Match &a, const Match &b) { return a.section().p2align > b.section().p2align; });
    return;
  case SortBy::Name:
    std::stable_sort(begin, end, [](const Match &a, const Match &b) { return a.name < b.name; });
    return;
  case SortBy::Priority:
    std::stable_sort(begin, end, [](const Match &a, const Match &b) { return priority(a.name) < priority(b.name); });
    return;
  case SortBy::Reverse:
    std::reverse(begin, end);
    return;
  }
}

// lld: sortInputSections. --sort-section is the inner order if SORT_* has none.
static void sortMatches(Ctx &ctx, std::vector<Match>::iterator begin, std::vector<Match>::iterator end, SortBy outer,
                        SortBy inner) {
  if (outer == SortBy::None)
    return;
  sortMatches(begin, end, inner == SortBy::Default ? ctx.arg.sortSection : inner);
  sortMatches(begin, end, outer);
}

// lld: computeInputSections. Between the patterns with SORT_*, those without have the order of the input.
static std::vector<Match> orderMatches(Ctx &ctx, const InputDesc &in,
                                       const std::vector<Match> *found /* by pattern */) {
  std::vector<Match> v;
  size_t begin = 0;
  auto sortRest = [&](SortBy outer, SortBy inner) {
    std::sort(v.begin() + begin, v.end(), [](const Match &a, const Match &b) { return a.pos < b.pos; });
    sortMatches(ctx, v.begin() + begin, v.end(), outer, inner);
    begin = v.size();
  };
  for (const SectionPattern &p : in.patterns) {
    const bool isSorted = p.outer != SortBy::Default;
    if (isSorted)
      sortRest(ctx.arg.sortSection, SortBy::None);
    v.insert(v.end(), found->begin(), found->end());
    ++found;
    if (isSorted)
      sortRest(p.outer, p.inner);
  }
  sortRest(ctx.arg.sortSection, SortBy::None);
  return v;
}

static string sectionPlace(Ctx &ctx, const ObjFile &f, const Sec &s) {
  if (&f == ctx.commonFile)
    return fileOf(ctx, ctx.commonSyms[f.indexOf(&s) - firstSec]) + ":(COMMON)";
  return f.place(&s);
}

static void discard(Ctx &ctx, ObjFile &f, u32 i) {
  if (!f.state[i].exchange(0, relaxed))
    return;
  if (&f == ctx.synFile) {
    if (i == firstSec + SynShstrtab)
      error(ctx, "discarding .shstrtab section is not allowed");
    f.state[i].store(Discarded, relaxed);
    f.secs[i].type = 0;
    if (i == firstSec + SynEhFrame)
      for (ObjFile *obj : ctx.liveObjs)
        for (const EhSec &eh : obj->ehs)
          discard(ctx, *obj, obj->indexOf(eh.sec));
  }
  for (const Dependent &d : dependentsOf(f, i))
    discard(ctx, f, d.sec);
}

// Whether it is there due to Config::copyRelocs.
static bool isRelocs(const ObjFile &f, const Sec &s) { return s.type == SHT_RELA && f.shdrs; }

// Calls fn(index, name) for the live sections that descriptions may match, and all .rela.eh_frame: a dropped one, too,
// tells where .eh_frame is.
template <class F> static void forEachSection(ObjFile &f, F fn) {
  auto visit = [&](u32 i, string_view name) {
    const Sec &s = f.secs[i];
    const u8 state = f.state[i].load(relaxed);
    const bool isUsed = state & Live || (!(state & Discarded) && isRelocs(f, s) && f.secs[s.relOff].flags & SEh);
    if (isUsed && !(s.flags & SEh) && s.osec != OStripped)
      fn(i, name);
  };
  if (!f.shdrs)
    for (u32 i = firstSec; i < f.numSecs; ++i)
      visit(i, f.names[i]);
  for (u32 h = 1; f.shdrs && h < f.numShdrs; ++h)
    if (u32 i = f.secIdx[h]; i >= firstSec)
      visit(i, f.shstrtab + f.shdrs[h].name);
}

static void addToLast(OutputDesc &o, const RunRef &r) {
  if (o.commands.empty() || !std::holds_alternative<InputDesc *>(o.commands.back()))
    o.commands.push_back(new InputDesc);
  std::get<InputDesc *>(o.commands.back())->sections.push_back(r);
}

// lld: processSectionCommands, addOrphanSections
void yauld::matchSections(Ctx &ctx) {
  LinkerScript &script = *ctx.script;
  ObjFile &syn = *ctx.synFile;
  u8 &ehAlign = synSec(ctx, SynEhFrame).p2align;
  for (ObjFile *f : ctx.liveObjs)
    for (const EhSec &eh : f->ehs)
      if (f->stateOf(eh.sec) & Live)
        ehAlign = std::max(ehAlign, eh.sec->p2align);
  // The needed ones become live again when their sizes are known.
  for (u32 i = firstSec; i < syn.numSecs; ++i)
    syn.state[i].store(syn.secs[i].type ? Live : 0, relaxed);

  std::vector<ObjFile *> files(ctx.liveObjs.begin(), ctx.liveObjs.end());
  files.push_back(&syn);
  std::vector<std::vector<Match>> found(files.size());
  parallelFor(ctx, files.size(), [&](size_t pos) {
    ObjFile &f = *files[pos];
    forEachSection(f, [&](u32 i, string_view name) {
      const Sec &s = f.secs[i];
      const ObjFile &of =
          &f == ctx.commonFile ? *ctx.objs[ctx.symDef[ctx.commonSyms[i - firstSec]].file] : f; // whose name counts
      found[pos].push_back({u64(pos) << 32 | i, &f, i, name,
                            isRelocs(f, s) ? noPattern : firstMatch(ctx, of, name, outFlags(ctx, f, s), 0)});
    });
  });
  std::vector<std::vector<Match>> of(script.patterns.size());
  auto assign = [&](const Match &m) {
    if (m.pattern != noPattern)
      of[m.pattern].push_back(m);
    else if (atomic<u8> &state = m.file->state[m.sec]; state.load(relaxed) & Live)
      state.fetch_or(Orphan, relaxed);
  };
  for (auto &v : found)
    for (const Match &m : v)
      assign(m);

  u32 next = 0;                               // pattern
  ctx.outOfClass.assign(numClasses(ctx), -1); // for expressions
  auto process = [&](OutputDesc &o) {
    const u32 first = next;
    forEachOf<InputDesc>(o.commands, [&](InputDesc &in) { next += in.patterns.size(); });
    auto forEachMatch = [&](auto fn) {
      for (u32 p = first; p < next; ++p)
        for (Match &m : of[p])
          fn(m);
    };
    if (o.name == "/DISCARD/") {
      forEachMatch([&](Match &m) {
        discard(ctx, *m.file, m.sec);
        ctx.rescan = true;
      });
      o.commands.clear();
      return;
    }
    if (o.when != OutputDesc::Always) {
      bool writable = false;
      forEachMatch([&](Match &m) { writable |= m.section().flags & SWrite; });
      if (writable != (o.when == OutputDesc::IfWritable)) { // as if the description did not exist
        forEachMatch([&](Match &m) {
          m.pattern = firstMatch(ctx, *m.file, m.name, outFlags(ctx, *m.file, m.section()), next);
          assign(m);
        });
        o.commands.clear();
        return;
      }
    }
    if (o.subalign) {
      const u8 p2align = std::countr_zero(valueOf(ctx, o.subalign()));
      forEachMatch([&](Match &m) { m.section().p2align = p2align; });
    }
    const std::vector<Match> *matches = of.data() + first;
    forEachOf<InputDesc>(o.commands, [&](InputDesc &in) {
      for (const Match &m : orderMatches(ctx, in, matches)) {
        m.section().osec = o.cls;
        in.sections.push_back({m.file, 0, m.sec, m.sec});
      }
      matches += in.patterns.size();
    });
    o.isOrphan = false;
  };
  std::vector<OutputDesc *> overwrites;
  for (OutputDesc *o : script.overwrites) {
    process(*o);
    if (o->isOrphan)
      continue;
    if (std::any_of(overwrites.begin(), overwrites.end(), [&](OutputDesc *p) { return p->name == o->name; }))
      warn(ctx, "OVERWRITE_SECTIONS specifies duplicate " + str(o->name));
    else
      overwrites.push_back(o);
    o->isOrphan = true;
  }
  for (Command &c : script.commands)
    if (auto *o = getAs<OutputDesc>(c)) {
      process(*o);
      for (OutputDesc *by : overwrites)
        if (by->name == o->name) {
          c = by;
          by->isOrphan = false;
        }
    }
  // The others go to the places of orphans.
  std::copy_if(script.overwrites.begin(), script.overwrites.end(), std::back_inserter(script.commands),
               [](OutputDesc *o) { return o->isOrphan; });

  // The others. Several output sections can have the name of a class.
  std::unordered_map<int, OutputDesc *> described; // null: only added ones have the class
  forEachOf<OutputDesc>(script.commands, [&](OutputDesc &o) { described.try_emplace(o.cls, &o); });
  constexpr int none = -1, any = -2;
  std::unordered_map<u64, OutputDesc *> addedFor; // by class and that of what it is linked to
  std::vector<Command> added;
  const bool relocatable = ctx.arg.relocatable;
  auto addOrphan = [&](ObjFile &f, u32 i) {
    if (!(f.state[i].load(relaxed) & Orphan))
      return;
    f.state[i].fetch_and(u8(~Orphan), relaxed);
    Sec &s = f.secs[i];
    int cls = s.osec, on = none; // without SECTIONS the class is that of the default layout
    if (isRelocs(f, s)) {
      const Sec &to = f.secs[s.relOff];
      on = to.flags & SEh ? synSec(ctx, SynEhFrame).osec : to.osec;
      cls = internClass(ctx, save(".rela" + str(className(ctx, on))));
    } else if (script.hasSections || relocatable) {
      const string_view name = f.shdrs ? f.shstrtab + f.shdrs[f.headerOf(&s)].name : f.names[i];
      cls = internClass(ctx, name == "COMMON" && !relocatable ? ".bss" : name);
    }
    if (relocatable && s.flags & SLinkOrder)
      if (u32 t = f.secIdx[f.shdrs[f.headerOf(&s)].link]; !(f.state[t].load(relaxed) & Orphan))
        on = f.secs[t].osec;
    const u64 flags = outFlags(ctx, f, s);
    const bool isAlone = ctx.arg.unique || s.type == SHT_GROUP || flags & SHF_GROUP;
    auto key = [&](int on) { return u64(cls) << 32 | u32(on); };
    auto [it, isNew] = described.try_emplace(cls);
    OutputDesc *o = nullptr;
    if (it->second && !ctx.arg.unique)
      o = it->second;
    else if (!isAlone)
      if (auto a = addedFor.find(key(on == none && !(flags & SHF_LINK_ORDER) ? any : on)); a != addedFor.end())
        o = a->second;
    if (!o) {
      const string_view name = className(ctx, cls);
      const int own = isNew ? cls : newClass(ctx, name);
      added.push_back(o = new OutputDesc{name, "<internal>", own, {}, {}, {}, {}, {}, {}, {}});
      if (!isAlone)
        addedFor.try_emplace(key(on), o);
      if (!isAlone && !isRelocs(f, s)) // .rela.plt of the linker has a place of its own
        addedFor.try_emplace(key(any), o);
    }
    s.osec = o->cls;
    addToLast(*o, {&f, 0, i, i});
    if (ctx.arg.orphanHandling != Config::PlaceOrphans && script.hasSections && !isRelocs(f, s))
      script.orphans.push_back({&s, sectionPlace(ctx, f, s) + " is being placed in '" + str(o->name) + "'"});
  };
  for (auto &v : found)
    for (const Match &m : v) {
      ObjFile &f = *m.file;
      const Sec &s = m.section();
      if (relocatable && s.flags & SLinkOrder) // follows the section that it is linked to
        continue;
      if (isRelocs(f, s))
        f.secs[s.relOff].flags &SEh ? addOrphan(syn, firstSec + SynEhFrame) : addOrphan(f, s.relOff);
      addOrphan(f, m.sec);
      if (relocatable)
        for (Dependent d : dependentsOf(f, m.sec))
          if (f.secs[d.sec].flags & SLinkOrder)
            addOrphan(f, d.sec);
    }
  for (auto &v : found)
    for (const Match &m : v)
      if (atomic<u8> &state = m.file->state[m.sec]; state.load(relaxed) & Orphan)
        state.store(0, relaxed); // is linked to nothing

  script.commands.insert(script.hasSections ? script.commands.end() : script.commands.begin(), added.begin(),
                         added.end());

  parallelFor(ctx, ctx.liveObjs.n, [&](size_t i) {
    for (EhSec &eh : ctx.liveObjs[i]->ehs)
      eh.sec->osec = synSec(ctx, SynEhFrame).osec;
    for (Merge &m : ctx.liveObjs[i]->merges) {
      m.p2align = m.sec->p2align;
      m.key = mergeKey(*m.sec) | (outFlags(ctx, *ctx.liveObjs[i], *m.sec) & SHF_GROUP ? 0x80 : 0); // above p2align
    }
  });
  ctx.outOfClass.assign(numClasses(ctx), -1);
  ctx.classRuns.resize(numClasses(ctx));
  forEachOf<OutputDesc>(script.commands, [&](OutputDesc &o) {
    ctx.outOfClass[o.cls] = ctx.outs.size();
    OutSec &out = ctx.outs.emplace_back();
    out.name = o.name;
    out.cls = o.cls;
    out.type = o.type.value_or(SHT_PROGBITS);
    out.desc = &o;
    out.relro = o.mayBeRelro;
  });
}

std::vector<Merge *> yauld::mergesInOrder(Ctx &ctx) {
  std::vector<Merge *> v;
  forEachOf<OutputDesc>(ctx.script->commands, [&](OutputDesc &o) {
    forEachOf<InputDesc>(o.commands, [&](InputDesc &in) {
      for (const RunRef &r : in.sections)
        if (const Sec &s = r.file->secs[r.first]; s.flags & SPieces && r.file->stateOf(&s) & Live)
          v.push_back(&r.file->merges[s.relOff]);
    });
  });
  return v;
}

// Attributes of output sections

static string typeName(u32 type) {
  static constexpr std::pair<u32, const char *> names[] = {{SHT_PROGBITS, "SHT_PROGBITS"},
                                                           {SHT_NOBITS, "SHT_NOBITS"},
                                                           {SHT_NOTE, "SHT_NOTE"},
                                                           {SHT_INIT_ARRAY, "SHT_INIT_ARRAY"},
                                                           {SHT_FINI_ARRAY, "SHT_FINI_ARRAY"},
                                                           {SHT_PREINIT_ARRAY, "SHT_PREINIT_ARRAY"},
                                                           {SHT_DYNAMIC, "SHT_DYNAMIC"},
                                                           {SHT_STRTAB, "SHT_STRTAB"},
                                                           {SHT_SYMTAB, "SHT_SYMTAB"},
                                                           {SHT_DYNSYM, "SHT_DYNSYM"},
                                                           {SHT_RELA, "SHT_RELA"},
                                                           {SHT_HASH, "SHT_HASH"},
                                                           {SHT_GROUP, "SHT_GROUP"},
                                                           {SHT_X86_64_UNWIND, "SHT_X86_64_UNWIND"},
                                                           {SHT_GNU_HASH, "SHT_GNU_HASH"},
                                                           {SHT_GNU_versym, "SHT_GNU_versym"},
                                                           {SHT_GNU_verdef, "SHT_GNU_verdef"},
                                                           {SHT_GNU_verneed, "SHT_GNU_verneed"},
                                                           {19, "SHT_RELR"}};
  for (auto [t, name] : names)
    if (t == type)
      return name;
  return "Unknown";
}

// lld: OutputSection::commitSection
static void commit(Ctx &ctx, OutSec &o, const ObjFile &f, const Sec &s) {
  OutputDesc &desc = *o.desc;
  const u32 type = secType(s.type);
  const u64 flags = outFlags(ctx, f, s);
  auto place = [&] { return s.flags & SPieces ? "<internal>:(" + f.secName(&s) + ")" : sectionPlace(ctx, f, s); };
  if (o.type != type) {
    if (!desc.hasInputs && !desc.type)
      o.type = type;
    else {
      if ((desc.type || !mergesToProgbits(ctx, o.type) || !mergesToProgbits(ctx, type)) && o.type != SHT_NOBITS)
        errorOrWarn(ctx, "section type mismatch for " + f.secName(&s) + "\n>>> " + place() + ": " + typeName(type) +
                             "\n>>> output section " + str(o.name) + ": " + typeName(o.type));
      if (!desc.type)
        o.type = SHT_PROGBITS;
    }
  }
  if (!desc.hasInputs) {
    desc.hasInputs = true;
    o.entsize = s.entsize;
    o.flags = flags;
  } else if ((o.flags ^ flags) & SHF_TLS)
    error(ctx, "incompatible section flags for " + str(o.name) + "\n>>> " + place() + ": " + hex(flags) +
                   "\n>>> output section " + str(o.name) + ": " + hex(o.flags));
  o.flags |= flags;
  if (desc.nonAlloc)
    o.flags &= ~u64(SHF_ALLOC);
  o.align = std::max(o.align, 1u << placedAlign(ctx, f, s));
  if (o.entsize != s.entsize)
    o.entsize = 0;
}

void yauld::commitSections(Ctx &ctx) {
  for (OutSec &o : ctx.outs)
    forEachOf<InputDesc>(o.desc->commands, [&](InputDesc &in) {
      for (const RunRef &r : in.sections)
        if (hasPlace(ctx, *r.file, r.first))
          commit(ctx, o, *r.file, r.file->secs[r.first]);
    });
  for (u32 i = firstSec; i < ctx.synFile->numSecs; ++i)
    ctx.synFile->state[i].fetch_and(u8(~Live), relaxed);
}

void yauld::addSection(Ctx &ctx, ObjFile &f, u32 i) {
  OutSec &o = ctx.outs[ctx.outOfClass[f.secs[i].osec]];
  addToLast(*o.desc, {&f, 0, i, i});
  commit(ctx, o, f, f.secs[i]);
}

// The order of the output sections

// lld: isDiscardable, for an output section without input sections
static bool isRemovable(Ctx &ctx, const OutputDesc &o) {
  if (o.name == "/DISCARD/")
    return true;
  if (o.usesSymbols || ctx.script->usedClasses.contains(o.cls))
    return false;
  return std::all_of(o.commands.begin(), o.commands.end(), [](auto &c) {
    if (auto *a = getAs<Assignment>(c))
      return a->name != "." && !a->id; // a PROVIDE without a use
    return std::holds_alternative<InputDesc *>(c);
  });
}

static bool isEmpty(OutputDesc &o) {
  bool empty = true;
  forEachOf<InputDesc>(o.commands, [&](InputDesc &in) { empty &= in.sections.empty(); });
  return empty;
}

namespace {
class Orderer {
  Ctx &ctx;
  LinkerScript &script = *ctx.script;
  std::vector<Command> &commands = script.commands;
  using Pos = std::vector<Command>::iterator;

public:
  Orderer(Ctx &ctx) : ctx(ctx) {}
  void run() {
    sortSections(ctx);
    if (!script.hasSections)
      sort();
    insert();
    adjust();
    if (script.hasSections)
      placeOrphans();
  }
  void adjust();

private:
  void sort();
  void insert();
  void placeOrphans();
  static OutputDesc *descOf(const Command &c) { return getAs<OutputDesc>(c); }
  OutSec &outOf(const Command &c) { return ctx.outs[ctx.outOfClass[descOf(c)->cls]]; }
  static bool hasInputs(const Command &c) { return descOf(c) && descOf(c)->hasInputs; }
  static bool isSkipped(const Command &c) { // Orphans follow the assignments after their predecessor.
    auto *a = getAs<Assignment>(c);
    return a && a->name != ".";
  }
  int proximity(const OutSec &o, const Command &c) {
    return hasInputs(c) && !descOf(c)->inOverlay ? std::countl_zero(o.rank ^ outOf(c).rank) : -1;
  }
  Pos findPlace(Pos begin, Pos end);
};
} // namespace

// lld: Writer::sortSections, without SECTIONS
void Orderer::sort() {
  auto end = std::stable_partition(commands.begin(), commands.end(), [](const Command &c) { return descOf(c); });
  std::stable_sort(commands.begin(), end,
                   [&](const Command &a, const Command &b) { return precedes(outOf(a), outOf(b)); });
  for (OutSec &o : ctx.outs) {
    const bool isCtors = o.name == ".ctors" || o.name == ".dtors";
    if (!isCtors && o.name != ".init_array" && o.name != ".fini_array")
      continue;
    auto key = [&](const RunRef &r) {
      const string name = r.file->secName(&r.file->secs[r.first]);
      return isCtors ? ctorsPriority(*r.file, name) : priority(name);
    };
    forEachOf<InputDesc>(o.desc->commands, [&](InputDesc &in) {
      std::stable_sort(in.sections.begin(), in.sections.end(),
                       [&](const RunRef &a, const RunRef &b) { return key(a) < key(b); });
    });
  }
}

// lld: processInsertCommands
void Orderer::insert() {
  auto find = [&](string_view name) {
    return std::find_if(commands.begin(), commands.end(),
                        [&](const Command &c) { return descOf(c) && descOf(c)->name == name; });
  };
  for (const Insertion &in : script.insertions) {
    std::vector<Command> moved;
    for (string_view name : in.names)
      if (auto from = find(name); from != commands.end()) {
        moved.push_back(*from);
        commands.erase(from);
      }
    auto to = find(in.where);
    if (to != commands.end())
      to += in.isAfter;
    else
      error(ctx, "unable to insert " + str(in.names[0]) + (in.isAfter ? " after " : " before ") + str(in.where));
    commands.insert(to, moved.begin(), moved.end());
  }
}

// lld: maybePropagatePhdrs
static void inheritPhdrs(const OutSec &o, std::vector<string_view> &phdrs) {
  if (!o.desc->phdrs.empty())
    phdrs = o.desc->phdrs;
  else if (o.flags & SHF_ALLOC)
    o.desc->phdrs = phdrs;
}

// lld: adjustOutputSections. Output sections without input sections get flags that have little effect on others, or are
// removed.
void Orderer::adjust() {
  u64 flags = SHF_ALLOC;
  std::vector<string_view> phdrs;
  bool seenRelro = false;
  std::erase_if(commands, [&](const Command &c) {
    if (!descOf(c))
      return false;
    OutputDesc &desc = *descOf(c);
    OutSec &o = outOf(c);
    if (desc.align)
      o.align = std::max<u64>(o.align, valueOf(ctx, desc.align()));
    const bool empty = isEmpty(desc);
    bool removable = empty && isRemovable(ctx, desc);
    if (desc.hasInputs && !removable)
      flags = o.flags;
    if (empty) {
      o.flags = flags & ((desc.nonAlloc ? 0 : SHF_ALLOC) | SHF_WRITE);
      o.rank = rankOf(ctx, o);
    }
    if (!desc.isOrphan) // The others inherit when they have their place.
      inheritPhdrs(o, phdrs);
    removable |= synSec(ctx, SynRelroPadding).type && synSec(ctx, SynRelroPadding).osec == desc.cls && !seenRelro;
    if (removable)
      ctx.outOfClass[desc.cls] = -1;
    else
      seenRelro |= o.relro && !(o.type == SHT_NOBITS && o.flags & SHF_TLS);
    return removable;
  });
}

// lld: findOrphanPos, for the one at `end`
Orderer::Pos Orderer::findPlace(Pos begin, Pos end) {
  const OutSec &o = outOf(*end);
  if (!(o.flags & SHF_ALLOC))
    return end;
  if (synSec(ctx, SynRelroPadding).type && o.cls == synSec(ctx, SynRelroPadding).osec) {
    auto it = std::find_if(begin, end, [](const Command &c) {
      auto *a = getAs<Assignment>(c);
      return a && a->isRelroEnd;
    });
    if (it != end)
      return it;
  }
  // The most similar one. Of several, the first or the last, depending on whether the orphan should precede them.
  int max = 0;
  Pos pos = end;
  for (Pos p = begin; p != end; ++p)
    if (int n = proximity(o, *p); n > max || (n == max && outOf(*p).rank <= o.rank)) {
      max = n;
      pos = p;
    }
  if (pos == end)
    return end;
  // The latter could change the flags of a segment of PHDRS. With MEMORY, the region is to be that of the most similar.
  if (outOf(*pos).rank <= o.rank || !script.phdrs.empty() || !script.regions.empty()) {
    for (Pos p = ++pos; p != end; ++p) {
      if (!hasInputs(*p))
        continue;
      if (proximity(o, *p) != max)
        break;
      pos = p + 1;
    }
  } else {
    while (pos != begin && !hasInputs(pos[-1]))
      --pos;
    while (pos != begin && pos != end && descOf(pos[-1]) && descOf(pos[-1])->inOverlay) // and the assignment after it
      ++pos;
  }
  if (std::none_of(pos, end, hasInputs))
    return end;
  while (pos != end && isSkipped(*pos))
    ++pos;
  return pos;
}

// lld: sortOrphanSections
void Orderer::placeOrphans() {
  const Pos end = commands.end();
  Pos orphan = std::find_if(commands.begin(), end, [](const Command &c) { return descOf(c) && descOf(c)->isOrphan; });
  std::stable_sort(orphan, end, [&](const Command &a, const Command &b) { return precedes(outOf(a), outOf(b)); });
  // A first `. = address` is that of all sections.
  Pos begin = std::find_if(commands.begin(), end, [](const Command &c) { return !isSkipped(c); });
  if (begin != end && !descOf(*begin))
    ++begin;
  while (orphan != end) {
    Pos pos = findPlace(begin, orphan);
    const u32 rank = outOf(*orphan).rank;
    Pos next = std::find_if(orphan + 1, end, [&](const Command &c) { return outOf(c).rank != rank; });
    std::rotate(pos, orphan, next);
    orphan = next;
  }
}

static void reportOrphans(Ctx &ctx) {
  for (auto &[s, message] : ctx.script->orphans)
    if (ctx.objs[s->file]->stateOf(s) & Live && s != &synSec(ctx, SynRelroPadding))
      ctx.arg.orphanHandling == Config::RejectOrphans ? error(ctx, message) : warn(ctx, message);
}

// lld: findMemoryRegion. `last`: of the previous output section, unless its flags determined it
static MemoryRegion *regionOf(Ctx &ctx, const OutSec &o, MemoryRegion *&last) {
  const OutputDesc &desc = *o.desc;
  MemoryRegion *previous = std::exchange(last, nullptr);
  if (!(o.flags & SHF_ALLOC)) {
    if (!desc.regionName.empty() && (desc.hasInputs || std::any_of(desc.commands.begin(), desc.commands.end(),
                                                                   [](auto &c) { return getAs<DataCommand>(c); })))
      warn(ctx, "ignoring memory region assignment for non-allocatable section '" + str(o.name) + "'");
    return nullptr;
  }
  if (!desc.regionName.empty()) {
    last = findRegion(ctx, desc.regionName);
    if (!last)
      error(ctx, "memory region '" + str(desc.regionName) + "' not declared");
    return last;
  }
  if (ctx.script->regions.empty())
    return nullptr;
  if (desc.isOrphan && previous)
    return last = previous;
  for (auto &[_, r] : ctx.script->regions)
    if (!r->forbidden.matchesAny(o.flags) && r->allowed.matchesAny(o.flags))
      return r;
  error(ctx, "no memory region specified for section '" + str(o.name) + "'");
  return nullptr;
}

// lld: adjustSectionsAfterSorting
static void assignRegionsAndPhdrs(Ctx &ctx) {
  const LinkerScript &script = *ctx.script;
  MemoryRegion *last = nullptr;
  std::vector<string_view> phdrs;
  for (const PhdrDesc &p : script.phdrs)
    if (p.type == PT_LOAD && phdrs.empty())
      phdrs.push_back(p.name);
  for (OutSec &o : ctx.outs) {
    OutputDesc &desc = *o.desc;
    if (!desc.lmaRegionName.empty() && !(desc.lmaRegion = findRegion(ctx, desc.lmaRegionName)))
      error(ctx, "memory region '" + str(desc.lmaRegionName) + "' not declared");
    desc.region = regionOf(ctx, o, last);
    inheritPhdrs(o, phdrs);
  }
}

void yauld::orderOutputs(Ctx &ctx) {
  for (OutSec &o : ctx.outs)
    forEachOf<InputDesc>(o.desc->commands, [&](InputDesc &in) {
      std::erase_if(in.sections, [&](const RunRef &r) { return !hasPlace(ctx, *r.file, r.first); });
    });
  reportOrphans(ctx);
  Orderer orderer(ctx);
  if (ctx.arg.relocatable) // The order remains.
    orderer.adjust();
  else
    orderer.run();

  std::vector<OutSec> outs;
  forEachOf<OutputDesc>(ctx.script->commands, [&](OutputDesc &o) {
    outs.push_back(std::move(ctx.outs[ctx.outOfClass[o.cls]]));
    Vec<RunRef> &runs = ctx.classRuns[o.cls];
    forEachOf<InputDesc>(o.commands, [&](InputDesc &in) {
      in.first = runs.n;
      in.num = in.sections.size();
      for (RunRef &r : in.sections) {
        if (const Sec &s = r.file->secs[r.first]; s.flags & SLinkOrder)
          r.linkedTo = r.file->secIdx[r.file->shdrs[r.file->headerOf(&s)].link];
        runs.push(r);
      }
    });
  });
  ctx.outs = std::move(outs);
  if (!ctx.arg.relocatable)
    assignRegionsAndPhdrs(ctx);
}

void yauld::describeOutputs(Ctx &ctx) {
  std::stable_sort(ctx.outs.begin(), ctx.outs.end(), precedes);
  std::vector<Command> descs;
  for (OutSec &o : ctx.outs) {
    auto *in = new InputDesc;
    in->num = ctx.classRuns[o.cls].n;
    o.desc = new OutputDesc{o.name, {}, o.cls, {}, {}, {}, {}, {}, {}, {}};
    o.desc->commands.push_back(in);
    descs.push_back(o.desc);
  }
  ctx.script->commands.insert(ctx.script->commands.begin(), descs.begin(), descs.end());
}

void yauld::createDescribedPhdrs(Ctx &ctx) {
  const std::vector<PhdrDesc> &descs = ctx.script->phdrs;
  for (const PhdrDesc &d : descs) {
    OutPhdr &p = ctx.phdrs.emplace_back(OutPhdr{d.type, d.flags.value_or(PF_R), 0, -3, -3});
    if (d.hasFileHeader)
      p.first = p.last = -1, p.align = 1;
    if (d.hasPhdrs)
      p.first = std::max(p.first, -2), p.last = -2, p.align = 8;
    if (d.type == PT_LOAD)
      p.align = ctx.maxPageSize;
    if (d.lma)
      p.lma = valueOf(ctx, d.lma());
  }
  for (int i = 0; i < int(ctx.outs.size()); ++i) {
    OutSec &o = ctx.outs[i];
    for (string_view name : o.desc->phdrs) {
      auto d = std::find_if(descs.begin(), descs.end(), [&](const PhdrDesc &d) { return d.name == name; });
      if (d == descs.end()) {
        if (name != "NONE")
          error(ctx, str(o.desc->loc) + ": program header '" + str(name) + "' is not listed in PHDRS");
        continue;
      }
      const int index = d - descs.begin();
      extend(ctx, ctx.phdrs[index], i);
      if (!d->flags)
        ctx.phdrs[index].flags |= phdrFlags(o);
      if (d->type == PT_LOAD)
        o.load = index;
    }
  }
}

// Addresses

namespace {
struct AddressState {
  u64 tbss = 0, lmaOffset = 0, overlaySize = 0;
  MemoryRegion *region = nullptr, *lmaRegion = nullptr;
  std::vector<bool> isStarted; // by index into phdrs
  void advance(u64 size) {
    if (region)
      region->pos += size;
    if (lmaRegion && lmaRegion != region)
      lmaRegion->pos += size;
  }
};
} // namespace

// lld: LinkerScript::assignOffsets. Returns whether the address changed.
static bool placeOutput(Ctx &ctx, AddressState &state, OutSec &o) {
  LinkerScript &script = *ctx.script;
  OutputDesc &desc = *o.desc;
  u64 &dot = script.dot;
  const u64 saved = dot;
  // Without SECTIONS, a segment starts where it does by default.
  const bool startsLoad = !script.hasSections && o.load >= 0 && ctx.phdrs[o.load].first == &o - ctx.outs.data();
  const bool isTbss = o.flags & SHF_TLS && o.type == SHT_NOBITS, hasAddress = o.startVA || desc.addr || startsLoad;
  const bool sameRegion = desc.region == state.region, hadLmaRegion = state.lmaRegion;
  MemoryRegion *region = state.region = desc.region;
  state.lmaRegion = desc.lmaRegion;
  if (!(o.flags & SHF_ALLOC))
    dot = 0;
  else if (isTbss && !hasAddress)
    dot = state.tbss ? state.tbss : dot;
  else {
    if (region && !(hasAddress && script.hasSections))
      dot = region->pos;
    if (o.startVA)
      dot = *o.startVA;
    else if (desc.addr)
      dot = valueOf(ctx, desc.addr());
    else if (startsLoad)
      dot = loadStart(ctx, ctx.phdrs[o.load], dot);
    if (region)
      region->pos = std::max(region->pos, dot);
  }
  script.dotBase = o.cls;
  if (!hasAddress || !script.hasSections) {
    const u64 start = dot;
    dot = alignTo(dot, o.align);
    state.advance(dot - start);
  }
  const bool changed = o.addr != dot;
  o.addr = dot;
  if (desc.lma)
    state.lmaOffset = valueOf(ctx, desc.lma()) - dot;
  else if (MemoryRegion *r = desc.lmaRegion) {
    r->pos = alignTo(r->pos, o.align);
    state.lmaOffset = r->pos - dot;
  } else if (!sameRegion || hadLmaRegion)
    state.lmaOffset = 0;
  if (o.load >= 0 && !state.isStarted[o.load]) {
    state.isStarted[o.load] = true;
    ctx.phdrs[o.load].lmaOffset = state.lmaOffset;
  }

  o.size = 0;
  if (desc.startsOverlay)
    state.overlaySize = 0;
  auto addSize = [&](u64 size) {
    o.size += size;
    if (desc.inOverlay) {
      size = o.size > state.overlaySize ? o.size - state.overlaySize : 0;
      state.overlaySize += size;
    }
    state.advance(size);
  };
  for (auto &c : desc.commands)
    if (auto *a = getAs<Assignment>(c)) {
      assign(ctx, *a, &o);
      addSize(a->size);
    } else if (auto *d = getAs<DataCommand>(c)) {
      d->offset = dot - o.addr;
      dot += d->size;
      addSize(d->size);
    } else if (!script.hasDescriptions) { // The offsets are known.
      const u64 size = ctx.classRuns[o.cls].back().end;
      dot += size;
      addSize(size);
    } else {
      const InputDesc &in = *std::get<InputDesc *>(c);
      for (RunRef *r = ctx.classRuns[o.cls].begin() + in.first, *end = r + in.num; r != end; ++r) {
        const Sec &s = r->file->secs[r->first];
        const u64 start = dot;
        dot = alignTo(dot, 1ull << placedAlign(ctx, *r->file, s));
        r->file->secOff[r->first] = dot - o.addr;
        dot += placedSize(ctx, *r->file, s);
        r->end = dot - o.addr;
        addSize(dot - start);
      }
    }
  if (synOut(ctx, SynRelroPadding) == &o)
    addSize(alignTo(dot, ctx.commonPageSize) - dot);
  if (isTbss)
    state.tbss = dot;
  if (!(o.flags & SHF_ALLOC) || isTbss)
    dot = saved;
  return changed;
}

std::pair<int, u32> yauld::assignAddresses(Ctx &ctx) {
  LinkerScript &script = *ctx.script;
  script.hasAddresses = true;
  script.recordedErrors.clear();
  script.dot = !script.hasSections ? ctx.imageBase + ctx.headerSize : ctx.arg.imageBase ? ctx.imageBase : 0;
  script.dotBase = betweenSections;
  const SymbolValues old = linkerSymValues(ctx);
  AddressState state;
  state.isStarted.resize(ctx.phdrs.size());
  for (auto &[_, r] : script.regions)
    r->pos = valueOf(ctx, r->origin());
  int changed = -1, i = 0;
  for (Command c : script.commands) {
    if (auto *a = getAs<Assignment>(c)) {
      assign(ctx, *a, nullptr);
      continue;
    }
    if (placeOutput(ctx, state, ctx.outs[i]) && changed < 0)
      changed = i;
    ++i;
  }
  placeSynthetics(ctx);
  return {changed, changedSymbol(ctx, old)};
}

// lld: LinkerScript::allocateHeaders. The headers are in the first segment if there is space for them before the
// sections.
void yauld::allocateHeaders(Ctx &ctx) {
  u64 min = ~0ull;
  for (const OutSec &o : ctx.outs)
    if (o.flags & SHF_ALLOC)
      min = std::min(min, o.addr);
  auto first = std::find_if(ctx.phdrs.begin(), ctx.phdrs.end(), [](const OutPhdr &p) { return p.type == PT_LOAD; });
  if (first == ctx.phdrs.end())
    return;
  const auto &descs = ctx.script->phdrs;
  const bool isExplicit =
      std::any_of(descs.begin(), descs.end(), [](const PhdrDesc &d) { return d.hasFileHeader || d.hasPhdrs; });
  if (isExplicit ? ctx.headerSize <= min
                 : !ctx.arg.omagic && !ctx.arg.nmagic && ctx.headerSize <= min % ctx.maxPageSize) {
    ctx.imageBase = (min - ctx.headerSize) & -ctx.maxPageSize;
    return;
  }
  if (isExplicit)
    error(ctx, "could not allocate headers");
  ctx.imageBase = 0;
  const int load = first - ctx.phdrs.begin();
  auto o = std::find_if(ctx.outs.begin(), ctx.outs.end(), [&](const OutSec &o) { return o.load == load; });
  first->first = o == ctx.outs.end() ? -3 : o - ctx.outs.begin();
  for (OutPhdr &p : ctx.phdrs)
    if (p.type == PT_PHDR)
      p.first = -4;
}

void yauld::checkRegions(Ctx &ctx) {
  for (const OutSec &o : ctx.outs) {
    auto check = [&](const MemoryRegion *r, u64 addr) {
      const u64 end = r ? valueOf(ctx, r->origin()) + valueOf(ctx, r->length()) : 0;
      if (r && addr + o.size > end)
        error(ctx, "section '" + str(o.name) + "' will not fit in region '" + str(r->name) + "': overflowed by " +
                       std::to_string(addr + o.size - end) + " bytes");
    };
    check(o.desc->region, o.addr);
    check(o.desc->lmaRegion, loadAddress(ctx, o));
  }
}

void yauld::printMemoryUsage(Ctx &ctx) {
  auto printSize = [](u64 size) {
    static constexpr const char *units[] = {"B", "KB", "MB", "GB"};
    int unit = 0;
    for (; unit < 3 && size % 1024 == 0; ++unit)
      size /= 1024;
    printf(unit ? "%10llu %s" : " %10llu %s", (unsigned long long)size, units[unit]);
  };
  printf("Memory region         Used Size  Region Size  %%age Used\n");
  for (auto &[_, r] : ctx.script->regions) {
    const u64 used = r->pos - valueOf(ctx, r->origin()), length = valueOf(ctx, r->length());
    printf("%16s: ", str(r->name).c_str());
    printSize(used);
    if (length) {
      printSize(length);
      printf("    %6.2f%%", used * 100.0 / length);
    }
    putchar('\n');
  }
}

// lld: checkNoCrossRefs
void yauld::checkCrossRefs(Ctx &ctx) {
  auto check = [&](const NoCrossRefs &no, const OutSec &o, const ObjFile &f, const Sec &s) {
    const std::span targets(no.names.data(), no.toFirst ? 1 : no.names.size());
    for (const Rela &r : std::span(f.rels(&s), s.numRel)) {
      const u32 id = r.sym < f.firstGlobal ? 0 : f.symId[r.sym - f.firstGlobal];
      const Sec *to = nullptr;
      int cls = -1;
      if (!id) {
        if (const u32 i = f.secOf(f.syms[r.sym]); i >= firstSec)
          to = &f.secs[i];
      } else if (kindOf(ctx, id) == KDefined && !ctx.symDef[id].file)
        cls = ctx.linkerSyms[ctx.symDef[id].sym].cls;
      else if (kindOf(ctx, id) == KDefined)
        to = ctx.symSec[id];
      const OutSec *target = to ? outOf(ctx, to->osec) : cls >= 0 ? outOf(ctx, cls) : nullptr;
      if (!target || target == &o || std::find(targets.begin(), targets.end(), target->name) == targets.end())
        continue;
      const string name = !id && f.syms[r.sym].type() == STT_SECTION ? str(f.secName(to)) : symbolName(ctx, f, r.sym);
      errorOrWarn(ctx, locationOf(ctx, f, &s, r.offset) + ": prohibited cross reference from '" + str(o.name) +
                           "' to '" + name + "' in '" + str(target->name) + "'");
    }
  };
  for (const OutSec &o : ctx.outs)
    for (const NoCrossRefs &no : ctx.script->noCrossRefs) {
      auto it = std::find(no.names.begin(), no.names.end(), o.name);
      if (it == no.names.end() || (no.toFirst && it == no.names.begin()))
        continue;
      for (const RunRef &r : ctx.classRuns[o.cls])
        for (u32 i = r.first; i <= r.last; ++i)
          if (const Sec &s = r.file->secs[i]; s.osec == o.cls && s.numRel && hasPlace(ctx, *r.file, i))
            check(no, o, *r.file, s);
    }
}
