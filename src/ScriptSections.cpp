//===- ScriptSections.cpp - The layout with a linker script ---------------===//

// The layout that linker scripts describe: matchSections() decides which input sections an output section has, and
// orderOutputs() the order of the output sections. assignAddresses() also does the default layout.

#include "Arch.h"
#include "Diagnostics.h"
#include "Layout.h"
#include "LinkerScript.h"
#include "MarkLive.h"
#include "Names.h"
#include "Options.h"
#include "OutputSections.h"
#include "SectionOrder.h"
#include "Segments.h"
#include "SymbolTables.h"
#include <algorithm>
#include <bit>
#include <span>
#include <utility>

using namespace yauld;

// Matching of input sections with patterns

static bool matchesAny(const std::vector<NamePattern> &patterns, string_view name) {
  return std::any_of(patterns.begin(), patterns.end(), [&](const NamePattern &pattern) { return pattern.match(name); });
}

// Whether the file is one of the description and EXCLUDE_FILE does not exclude it.
static bool matchesFile(const InputDesc &in, const SectionPattern &pattern, const ObjFile &file) {
  const bool isAnyFile = in.fileKind == InputDesc::AnyFile && in.file.text == "*" && !in.file.isExact;
  if (isAnyFile && pattern.excludedFiles.empty())
    return true;

  const bool isMember = !file.member.empty();
  const string name = isMember ? str(file.path) + ":" + str(file.member) : str(file.path);
  bool matches;
  switch (in.fileKind) {
  case InputDesc::Archive:
    matches = in.file.match(isMember ? file.path : "");
    break;
  case InputDesc::NoArchive:
    matches = !isMember && in.file.match(name);
    break;
  case InputDesc::AnyFile:
    matches = in.file.match(name);
    break;
  }
  return matches && !matchesAny(pattern.excludedFiles, name);
}

static bool matchesFlags(const InputDesc &in, u64 flags) {
  return (flags & in.withFlags) == in.withFlags && !(flags & in.withoutFlags);
}

void yauld::collectPatterns(Ctx &ctx) {
  LinkerScript &script = *ctx.script;
  // Without descriptions, Layout.cpp orders the input sections, and it does not know these options.
  script.hasDescriptions = script.hasSections || !script.phdrs.empty() || !script.regions.empty() || ctx.arg.unique ||
                           ctx.arg.copyRelocs || !ctx.symbolOrder.empty() || !ctx.arg.callGraphFile.empty() ||
                           !ctx.arg.shuffleSections.empty();
  auto collect = [&](OutputDesc &out) {
    script.hasDescriptions = true;
    forEachOf<InputDesc>(out.commands, [&](InputDesc &in) {
      if (in.keep && ctx.arg.gcSections)
        script.keeps = true;
      for (const SectionPattern &pattern : in.patterns)
        script.patterns.push_back({&in, &pattern});
    });
  };

  // The patterns of OVERWRITE_SECTIONS come first.
  for (OutputDesc *out : script.overwrites)
    collect(*out);
  forEachOf<OutputDesc>(script.commands, [&](OutputDesc &out) {
    auto overwrite = std::find_if(script.overwrites.begin(), script.overwrites.end(), [&](const OutputDesc *desc) {
      return desc->name == out.name && desc->when == OutputDesc::Always;
    });
    if (out.name != "/DISCARD/" && overwrite != script.overwrites.end()) {
      // Expressions refer to the lower class of the two.
      if (out.cls < (*overwrite)->cls)
        std::swap(out.cls, (*overwrite)->cls);
      forEachOf<InputDesc>(out.commands, [](InputDesc &in) { in.isOverwritten = true; });
    }
    collect(out);
  });
}

// Returns the indices of the patterns that match the name of a section. The name must outlive the link.
static const std::vector<u32> &patternsOf(Ctx &ctx, string_view name) {
  const auto [it, isNew] = (*ctx.script->patternsOf).try_emplace(name);
  std::vector<u32> &matching = it->second;
  if (!isNew)
    return matching;
  const auto &patterns = ctx.script->patterns;
  for (u32 i = 0; i < patterns.size(); ++i)
    if (matchesAny(patterns[i].second->names, name))
      matching.push_back(i);
  return matching;
}

constexpr u32 noPattern = ~0u;

// Returns the index of the first pattern that matches the section and is not before `from`, or noPattern.
static u32 firstMatch(Ctx &ctx, const ObjFile &file, string_view name, u64 flags, u32 from) {
  for (u32 i : patternsOf(ctx, name)) {
    const auto [in, pattern] = ctx.script->patterns[i];
    if (i >= from && !in->isOverwritten && matchesFlags(*in, flags) && matchesFile(*in, *pattern, file))
      return i;
  }
  return noPattern;
}

// lld: LinkerScript::shouldKeep, which ignores EXCLUDE_FILE
bool yauld::isKept(Ctx &ctx, const ObjFile &file, string_view name, u64 flags) {
  static const SectionPattern withoutExclusions;
  for (u32 i : patternsOf(ctx, name)) {
    const InputDesc &in = *ctx.script->patterns[i].first;
    if (in.keep && matchesFlags(in, flags) && matchesFile(in, withoutExclusions, file))
      return true;
  }
  return false;
}

// The order of the sections in an output section

namespace {
// An input section and the pattern that it matches
struct Match {
  u64 pos; // among all input sections
  ObjFile *file;
  u32 secIndex;
  string_view name;
  u32 pattern; // index in LinkerScript::patterns, or noPattern
  Sec &section() const { return file->secs[secIndex]; }
};
using MatchIter = std::vector<Match>::iterator;
} // namespace

// Sorts the sections that one pattern matches. (lld: sortSections)
static void sortMatches(MatchIter begin, MatchIter end, SortBy by) {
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
static void sortMatches(Ctx &ctx, MatchIter begin, MatchIter end, SortBy outer, SortBy inner) {
  if (outer == SortBy::None)
    return;
  sortMatches(begin, end, inner == SortBy::Default ? ctx.arg.sortSection : inner);
  sortMatches(begin, end, outer);
}

// Returns the sections of a description in their order. Between the patterns with SORT_*, those without have the order
// of the input. found: the matches of each pattern (lld: LinkerScript::computeInputSections)
static std::vector<Match> orderMatches(Ctx &ctx, const InputDesc &in, const std::vector<Match> *found) {
  std::vector<Match> ordered;
  size_t numSorted = 0;
  auto sortRest = [&](SortBy outer, SortBy inner) {
    const MatchIter begin = ordered.begin() + numSorted;
    std::sort(begin, ordered.end(), [](const Match &a, const Match &b) { return a.pos < b.pos; });
    sortMatches(ctx, begin, ordered.end(), outer, inner);
    numSorted = ordered.size();
  };
  for (const SectionPattern &pattern : in.patterns) {
    const bool isSorted = pattern.outer != SortBy::Default;
    if (isSorted)
      sortRest(ctx.arg.sortSection, SortBy::None);
    ordered.insert(ordered.end(), found->begin(), found->end());
    ++found;
    if (isSorted)
      sortRest(pattern.outer, pattern.inner);
  }
  sortRest(ctx.arg.sortSection, SortBy::None);
  return ordered;
}

// Matching of all sections

// Returns the place of a section for messages, for a common symbol that of its definition.
static string sectionPlace(Ctx &ctx, const ObjFile &file, const Sec &sec) {
  if (&sec == ctx.attributes)
    return "<internal>:(" + file.secName(&sec) + ")";
  if (&file != ctx.commonFile)
    return file.place(&sec);
  const u32 id = ctx.commonSyms[file.indexOf(&sec) - firstSec];
  return fileOf(ctx, id) + ":(COMMON)";
}

// The same for a section in the output. In lld, pieces belong to a section of the linker by then.
static string placeInOutput(Ctx &ctx, const ObjFile &file, const Sec &sec) {
  return sec.flags & SPieces ? "<internal>:(" + file.secName(&sec) + ")" : sectionPlace(ctx, file, sec);
}

// Drops a section that matches /DISCARD/, and those that depend on it. (lld: LinkerScript::discard)
static void discard(Ctx &ctx, ObjFile &file, u32 secIndex) {
  const u8 oldState = file.state[secIndex].exchange(0, relaxed);
  if (!oldState)
    return;
  if (&file == ctx.synFile) {
    if (secIndex == firstSec + SynShstrtab)
      error(ctx, "discarding .shstrtab section is not allowed");
    file.state[secIndex].store(Discarded, relaxed);
    file.secs[secIndex].type = 0;
    // The symbols in the sections of the files stay.
    if (secIndex == firstSec + SynEhFrame)
      for (ObjFile *obj : ctx.liveObjs)
        for (const EhSec &eh : obj->ehs)
          for (const Dependent &dependent : dependentsOf(*obj, obj->indexOf(eh.sec)))
            discard(ctx, *obj, dependent.sec);
  }
  for (const Dependent &dependent : dependentsOf(file, secIndex))
    discard(ctx, file, dependent.sec);
}

// Whether it is a relocation section that is there due to Config::copyRelocs.
static bool isRelocs(const ObjFile &file, const Sec &sec) { return sec.isRelocs() && file.shdrs; }

// Calls fn(index, name) for the live sections that descriptions may match, and all .rela.eh_frame: a dropped one, too,
// tells where .eh_frame is.
template <class F> static void forEachSection(ObjFile &file, F fn) {
  auto visit = [&](u32 secIndex, string_view name) {
    const Sec &sec = file.secs[secIndex];
    if (sec.flags & SEh || sec.osec == OStripped)
      return;
    const u8 state = file.state[secIndex].load(relaxed);
    const bool isEhRelocs = isRelocs(file, sec) && file.secs[sec.relOff].flags & SEh;
    if (state & Live || (isEhRelocs && !(state & Discarded)))
      fn(secIndex, name);
  };
  if (!file.shdrs) {
    // A file of the linker
    for (u32 i = firstSec; i < file.numSecs; ++i)
      visit(i, file.names[i]);
    return;
  }
  for (u32 header = 1; header < file.numShdrs; ++header) {
    const u32 secIndex = file.secIdx[header];
    if (secIndex >= firstSec)
      visit(secIndex, file.shstrtab + file.shdrs[header].name);
  }
}

// Appends a section to the last description of input sections, which is a new one if the last command is another one.
static void addToLast(OutputDesc &out, const RunRef &run) {
  if (out.commands.empty() || !getAs<InputDesc>(out.commands.back()))
    out.commands.push_back(new InputDesc);
  getAs<InputDesc>(out.commands.back())->sections.push_back(run);
}

namespace {
class Matcher {
public:
  explicit Matcher(Ctx &ctx) : ctx(ctx), script(*ctx.script), synFile(*ctx.synFile) {}
  void run();

private:
  void findMatches();
  void assign(const Match &match);
  void processOutput(OutputDesc &out);
  void processCommands();
  OutputDesc *addOutput(int cls, bool isFirstOfClass);
  void addOrphan(ObjFile &file, u32 secIndex);
  void addOrphans();
  void createOutputs();

  Ctx &ctx;
  LinkerScript &script;
  ObjFile &synFile;

  // The sections that descriptions may match, by file and by the pattern that they match
  std::vector<std::vector<Match>> matchesOfFile;
  std::vector<std::vector<Match>> matchesOfPattern;
  // The first pattern of the output section that processOutput() is to do next
  u32 nextPattern = 0;

  // The first output section with a class, or null if orphans have added it. Several can have the name of a class.
  std::unordered_map<int, OutputDesc *> describedOf;
  // What addOrphan() has added, by class and by that of the section that it is linked to
  std::unordered_map<u64, OutputDesc *> addedFor;
  std::vector<Command> added;
};
} // namespace

// Finds the first pattern that matches each section.
void Matcher::findMatches() {
  std::vector<ObjFile *> files(ctx.liveObjs.begin(), ctx.liveObjs.end());
  files.push_back(&synFile);
  matchesOfFile.resize(files.size());
  matchesOfPattern.resize(script.patterns.size());
  parallelFor(ctx, files.size(), [&](size_t pos) {
    ObjFile &file = *files[pos];
    forEachSection(file, [&](u32 secIndex, string_view name) {
      const Sec &sec = file.secs[secIndex];
      // A common symbol belongs to the file that defines it.
      const ObjFile *namedFile = &file;
      if (&file == ctx.commonFile)
        namedFile = ctx.objs[ctx.symDef[ctx.commonSyms[secIndex - firstSec]].file];
      else if (&sec == ctx.attributes)
        namedFile = &synFile;
      u32 pattern = noPattern;
      if (!isRelocs(file, sec))
        pattern = firstMatch(ctx, *namedFile, name, outFlags(ctx, file, sec), /*from=*/0);
      matchesOfFile[pos].push_back({u64(pos) << 32 | secIndex, &file, secIndex, name, pattern});
    });
  });
  for (const std::vector<Match> &matches : matchesOfFile)
    for (const Match &match : matches)
      assign(match);
}

// Adds a section to its pattern, or makes it an orphan.
void Matcher::assign(const Match &match) {
  if (match.pattern != noPattern) {
    matchesOfPattern[match.pattern].push_back(match);
    return;
  }
  atomic<u8> &state = match.file->state[match.secIndex];
  if (state.load(relaxed) & Live)
    state.fetch_or(Orphan, relaxed);
}

// Whether an earlier /DISCARD/ has dropped a section. Relocation sections tell where others are.
static bool isDropped(const Match &match) {
  return !match.file->state[match.secIndex].load(relaxed) && !isRelocs(*match.file, match.section());
}

// Gives the sections that match an output section to it. This clears isOrphan unless the description has no effect.
void Matcher::processOutput(OutputDesc &out) {
  const u32 firstPattern = nextPattern;
  forEachOf<InputDesc>(out.commands, [&](InputDesc &in) { nextPattern += in.patterns.size(); });
  auto forEachMatch = [&](auto fn) {
    for (u32 i = firstPattern; i < nextPattern; ++i)
      for (Match &match : matchesOfPattern[i])
        if (!isDropped(match))
          fn(match);
  };

  if (out.name == "/DISCARD/") {
    forEachMatch([&](Match &match) {
      discard(ctx, *match.file, match.secIndex);
      ctx.rescan = true;
    });
    out.commands.clear();
    return;
  }

  if (out.when != OutputDesc::Always) {
    bool isWritable = false;
    forEachMatch([&](Match &match) {
      if (match.section().flags & SWrite)
        isWritable = true;
    });
    if (isWritable != (out.when == OutputDesc::IfWritable)) {
      // Go on as if the description did not exist.
      forEachMatch([&](Match &match) {
        const u64 flags = outFlags(ctx, *match.file, match.section());
        match.pattern = firstMatch(ctx, *match.file, match.name, flags, nextPattern);
        assign(match);
      });
      out.commands.clear();
      return;
    }
  }

  if (out.subalign) {
    const u8 p2align = std::countr_zero(valueOf(ctx, out.subalign()));
    forEachMatch([&](Match &match) { match.section().p2align = p2align; });
  }
  const std::vector<Match> *matches = matchesOfPattern.data() + firstPattern;
  forEachOf<InputDesc>(out.commands, [&](InputDesc &in) {
    for (const Match &match : orderMatches(ctx, in, matches)) {
      if (isDropped(match))
        continue;
      match.section().osec = out.cls;
      in.sections.push_back({match.file, 0, match.secIndex, match.secIndex});
    }
    matches += in.patterns.size();
  });
  out.isOrphan = false;
}

// lld: LinkerScript::processSectionCommands
void Matcher::processCommands() {
  // For expressions
  ctx.outOfClass.assign(numClasses(ctx), -1);
  // As in lld, this fails for a location counter in ORIGIN, which has no value yet.
  for (const auto &[_, region] : script.regions)
    region->origin();

  std::vector<OutputDesc *> overwrites;
  for (OutputDesc *out : script.overwrites) {
    processOutput(*out);
    if (out->isOrphan)
      continue;
    const bool isDuplicate = std::any_of(overwrites.begin(), overwrites.end(),
                                         [&](const OutputDesc *other) { return other->name == out->name; });
    if (isDuplicate)
      warn(ctx, "OVERWRITE_SECTIONS specifies duplicate " + str(out->name));
    else
      overwrites.push_back(out);
    out->isOrphan = true;
  }

  for (Command &command : script.commands) {
    OutputDesc *out = getAs<OutputDesc>(command);
    if (!out)
      continue;
    processOutput(*out);
    for (OutputDesc *overwrite : overwrites) {
      if (overwrite->name != out->name)
        continue;
      log(ctx, str(overwrite->loc) + " overwrites " + str(out->name));
      command = overwrite;
      overwrite->isOrphan = false;
    }
  }
  // Those that replace nothing go to the places of orphans.
  for (OutputDesc *out : script.overwrites)
    if (out->isOrphan)
      script.commands.push_back(out);
}

// Creates an output section for orphans.
OutputDesc *Matcher::addOutput(int cls, bool isFirstOfClass) {
  const string_view name = className(ctx, cls);
  OutputDesc *out = new OutputDesc{};
  out->name = name;
  out->loc = "<internal>";
  out->cls = isFirstOfClass ? cls : newClass(ctx, name);
  added.push_back(out);
  return out;
}

// Finds or creates an output section for a section unless it has one. (lld: addInputSec)
void Matcher::addOrphan(ObjFile &file, u32 secIndex) {
  constexpr int none = -1;
  constexpr int any = -2;
  if (!(file.state[secIndex].load(relaxed) & Orphan))
    return;
  file.state[secIndex].fetch_and(u8(~Orphan), relaxed);

  // The class of the output section, and that of the section that this one is linked to
  Sec &sec = file.secs[secIndex];
  int cls = sec.osec;
  int linkedTo = none;
  const bool isCopiedRelocs = isRelocs(file, sec);
  if (isCopiedRelocs) {
    const Sec &target = file.secs[sec.relOff];
    linkedTo = target.flags & SEh ? synSec(ctx, SynEhFrame).osec : target.osec;
    const string prefix = sec.type == SHT_RELA ? ".rela" : ".crel";
    cls = internClass(ctx, save(prefix + str(className(ctx, linkedTo))));
  } else if (script.hasSections || ctx.arg.relocatable) {
    // The class so far is that of the default layout, which does not keep the names of sections.
    string_view name;
    if (file.shdrs)
      name = file.shstrtab + file.shdrs[file.headerOf(&sec)].name;
    else
      name = file.names[secIndex];
    if (name == "COMMON" && !ctx.arg.relocatable)
      name = ".bss";
    cls = internClass(ctx, name);
  }
  if (ctx.arg.relocatable && sec.flags & SLinkOrder) {
    const u32 target = file.secIdx[file.shdrs[file.headerOf(&sec)].link];
    if (!(file.state[target].load(relaxed) & Orphan))
      linkedTo = file.secs[target].osec;
  }

  const u64 flags = outFlags(ctx, file, sec);
  const bool isAlone = ctx.arg.unique || sec.type == SHT_GROUP || flags & SHF_GROUP;
  // Relocations of both kinds share an output section.
  const u32 keyClass = isCopiedRelocs ? none : cls;
  auto keyOf = [&](int linkedTo) { return u64(keyClass) << 32 | u32(linkedTo); };
  const auto [described, isFirstOfClass] = describedOf.try_emplace(cls);
  OutputDesc *out = nullptr;
  if (described->second && !ctx.arg.unique) {
    out = described->second;
  } else if (!isAlone) {
    const bool isLinked = linkedTo != none || flags & SHF_LINK_ORDER;
    const auto it = addedFor.find(keyOf(isLinked ? linkedTo : any));
    if (it != addedFor.end())
      out = it->second;
  }
  if (!out) {
    out = addOutput(cls, isFirstOfClass);
    if (!isAlone)
      addedFor.try_emplace(keyOf(linkedTo), out);
    // .rela.plt of the linker has a place of its own.
    if (!isAlone && !isCopiedRelocs)
      addedFor.try_emplace(keyOf(any), out);
  }
  sec.osec = out->cls;
  addToLast(*out, {&file, 0, secIndex, secIndex});
  if (ctx.arg.orphanHandling != Config::PlaceOrphans && script.hasSections && !isCopiedRelocs)
    script.orphans.push_back({&sec, sectionPlace(ctx, file, sec) + " is being placed in '" + str(out->name) + "'"});
}

// lld: LinkerScript::addOrphanSections
void Matcher::addOrphans() {
  forEachOf<OutputDesc>(script.commands, [&](OutputDesc &out) { describedOf.try_emplace(out.cls, &out); });
  for (const std::vector<Match> &matches : matchesOfFile) {
    for (const Match &match : matches) {
      ObjFile &file = *match.file;
      const Sec &sec = match.section();
      // With -r, it follows the section that it is linked to.
      if (ctx.arg.relocatable && sec.flags & SLinkOrder)
        continue;
      // Relocations follow their section.
      if (isRelocs(file, sec)) {
        if (file.secs[sec.relOff].flags & SEh)
          addOrphan(synFile, firstSec + SynEhFrame);
        else
          addOrphan(file, sec.relOff);
      }
      addOrphan(file, match.secIndex);
      if (!ctx.arg.relocatable)
        continue;
      for (const Dependent &dependent : dependentsOf(file, match.secIndex))
        if (file.secs[dependent.sec].flags & SLinkOrder)
          addOrphan(file, dependent.sec);
    }
  }
  // What is left is linked to nothing, or to a section that --gc-sections removes.
  for (const std::vector<Match> &matches : matchesOfFile) {
    for (const Match &match : matches) {
      ObjFile &file = *match.file;
      atomic<u8> &state = file.state[match.secIndex];
      if (!(state.load(relaxed) & Orphan))
        continue;
      const u32 linked = file.secIdx[file.shdrs[file.headerOf(&file.secs[match.secIndex])].link];
      if (linked >= firstSec && !(file.state[linked].load(relaxed) & (Live | Discarded)))
        addOrphan(file, match.secIndex); // resolveLinkOrder() reports it.
      else
        state.store(0, relaxed);
    }
  }
  script.commands.insert(script.hasSections ? script.commands.end() : script.commands.begin(), added.begin(),
                         added.end());
}

// Creates Ctx::outs.
void Matcher::createOutputs() {
  // .eh_frame of the inputs has not taken part. Merging depends on the final classes and alignments.
  parallelFor(ctx, ctx.liveObjs.size, [&](size_t pos) {
    ObjFile &file = *ctx.liveObjs[pos];
    for (EhSec &eh : file.ehs)
      eh.sec->osec = synSec(ctx, SynEhFrame).osec;
    for (Merge &merge : file.merges) {
      constexpr u32 inGroup = 0x80; // above p2align
      merge.p2align = merge.sec->p2align;
      merge.key = mergeKey(*merge.sec);
      if (outFlags(ctx, file, *merge.sec) & SHF_GROUP)
        merge.key |= inGroup;
    }
  });

  ctx.outOfClass.assign(numClasses(ctx), -1);
  ctx.classRuns.resize(numClasses(ctx));
  forEachOf<OutputDesc>(script.commands, [&](OutputDesc &desc) {
    ctx.outOfClass[desc.cls] = ctx.outs.size();
    OutSec &out = ctx.outs.emplace_back();
    out.name = desc.name;
    out.cls = desc.cls;
    out.type = desc.type.value_or(SHT_PROGBITS);
    out.desc = &desc;
    out.relro = desc.mayBeRelro;
  });
}

void Matcher::run() {
  u8 &ehAlign = synSec(ctx, SynEhFrame).p2align;
  for (const ObjFile *file : ctx.liveObjs)
    for (const EhSec &eh : file->ehs)
      if (file->stateOf(eh.sec) & Live)
        ehAlign = std::max(ehAlign, eh.sec->p2align);
  // The needed ones become live again when their sizes are known.
  for (u32 i = firstSec; i < synFile.numSecs; ++i)
    synFile.state[i].store(synFile.secs[i].type ? Live : 0, relaxed);

  findMatches();
  processCommands();
  addOrphans();
  createOutputs();
}

void yauld::matchSections(Ctx &ctx) { Matcher(ctx).run(); }

std::vector<Merge *> yauld::mergesInOrder(Ctx &ctx) {
  std::vector<Merge *> merges;
  forEachOf<OutputDesc>(ctx.script->commands, [&](OutputDesc &out) {
    forEachOf<InputDesc>(out.commands, [&](InputDesc &in) {
      for (const RunRef &run : in.sections) {
        const Sec &sec = run.file->secs[run.first];
        if (sec.flags & SPieces && run.file->stateOf(&sec) & Live)
          merges.push_back(&run.file->merges[sec.relOff]);
      }
    });
  });
  return merges;
}

// Attributes of output sections

// Returns the name of a section type for messages. (lld: getELFSectionTypeName)
static string typeName(Ctx &ctx, u32 type) {
  switch (type) {
#define CASE(name)                                                                                                     \
  case name:                                                                                                           \
    return #name;
    CASE(SHT_PROGBITS)
    CASE(SHT_NOBITS)
    CASE(SHT_NOTE)
    CASE(SHT_INIT_ARRAY)
    CASE(SHT_FINI_ARRAY)
    CASE(SHT_PREINIT_ARRAY)
    CASE(SHT_DYNAMIC)
    CASE(SHT_STRTAB)
    CASE(SHT_SYMTAB)
    CASE(SHT_DYNSYM)
    CASE(SHT_RELA)
    CASE(SHT_CREL)
    CASE(SHT_HASH)
    CASE(SHT_GROUP)
    CASE(SHT_X86_64_UNWIND)
    CASE(SHT_GNU_HASH)
    CASE(SHT_GNU_versym)
    CASE(SHT_GNU_verdef)
    CASE(SHT_GNU_verneed)
    CASE(SHT_RELR)
    CASE(SHT_SYMTAB_SHNDX)
    CASE(SHT_LLVM_ODRTAB)
    CASE(SHT_LLVM_LINKER_OPTIONS)
    CASE(SHT_LLVM_CALL_GRAPH_PROFILE)
    CASE(SHT_LLVM_ADDRSIG)
    CASE(SHT_LLVM_DEPENDENT_LIBRARIES)
    CASE(SHT_LLVM_SYMPART)
    CASE(SHT_LLVM_PART_EHDR)
    CASE(SHT_LLVM_PART_PHDR)
    CASE(SHT_LLVM_BB_ADDR_MAP)
    CASE(SHT_LLVM_OFFLOADING)
    CASE(SHT_LLVM_LTO)
    CASE(SHT_LLVM_JT_SIZES)
    CASE(SHT_LLVM_CFI_JUMP_TABLE)
    CASE(SHT_LLVM_CALL_GRAPH)
    CASE(SHT_GNU_SFRAME)
    CASE(SHT_GNU_ATTRIBUTES)
#undef CASE
  case SHT_RISCV_ATTRIBUTES:
    return ctx.arch->machine == EM_RISCV ? "SHT_RISCV_ATTRIBUTES" : "Unknown";
  default:
    return "Unknown";
  }
}

void yauld::commitSection(Ctx &ctx, OutSec &out, const ObjFile &file, const Sec &sec) {
  OutputDesc &desc = *out.desc;
  const u32 type = secType(ctx, sec.type);
  const u64 flags = outFlags(ctx, file, sec);
  auto place = [&] { return placeInOutput(ctx, file, sec); };

  if (out.type != type) {
    if (!desc.hasInputs && !desc.type) {
      out.type = type;
    } else if (isRelocType(out.type) && isRelocType(type)) {
      out.type = SHT_CREL;
      if (out.name.starts_with(".rela"))
        out.name = save(".crel" + str(out.name.substr(strlen(".rela"))));
    } else {
      const bool canMerge = !desc.type && mergesToProgbits(ctx, out.type) && mergesToProgbits(ctx, type);
      if (!canMerge && out.type != SHT_NOBITS)
        errorOrWarn(ctx, "section type mismatch for " + file.secName(&sec) + "\n>>> " + place() + ": " +
                             typeName(ctx, type) + "\n>>> output section " + str(out.name) + ": " +
                             typeName(ctx, out.type));
      if (!desc.type)
        out.type = SHT_PROGBITS;
    }
  }

  const u32 entsize = entsizeOf(ctx, sec.entsizeCode);
  if (!desc.hasInputs) {
    desc.hasInputs = true;
    out.entsize = entsize;
    out.flags = flags;
  } else if ((out.flags ^ flags) & SHF_TLS) {
    error(ctx, "incompatible section flags for " + str(out.name) + "\n>>> " + place() + ": " + hex(flags) +
                   "\n>>> output section " + str(out.name) + ": " + hex(out.flags));
  }
  out.flags = mergeOutFlags(ctx, out.flags, flags);
  if (desc.nonAlloc)
    out.flags &= ~u64(SHF_ALLOC);
  out.align = std::max(out.align, 1u << placedAlign(ctx, file, sec));
  if (out.entsize != entsize)
    out.entsize = 0;
}

void yauld::commitSections(Ctx &ctx) {
  for (OutSec &out : ctx.outs)
    forEachOf<InputDesc>(out.desc->commands, [&](InputDesc &in) {
      for (const RunRef &run : in.sections) {
        const ObjFile &file = *run.file;
        const Sec &sec = file.secs[run.first];
        if (hasPlace(ctx, file, run.first)) {
          commitSection(ctx, out, file, sec);
        } else if (sec.flags & SLinkOrder && !file.stateOf(&sec)) {
          // A later /DISCARD/ has dropped the other section, and this one with it.
          const u32 linked = file.secIdx[file.shdrs[file.headerOf(&sec)].link];
          error(ctx, file.place(&sec) + ": sh_link points to discarded section " + file.place(&file.secs[linked]));
        }
      }
    });
  // The needed sections of the linker become live again when their sizes are known.
  for (u32 i = firstSec; i < ctx.synFile->numSecs; ++i)
    ctx.synFile->state[i].fetch_and(u8(~Live), relaxed);
}

void yauld::addSection(Ctx &ctx, ObjFile &file, u32 secIndex) {
  const Sec &sec = file.secs[secIndex];
  OutSec &out = ctx.outs[ctx.outOfClass[sec.osec]];
  addToLast(*out.desc, {&file, 0, secIndex, secIndex});
  commitSection(ctx, out, file, sec);
}

// The order of the output sections

// Whether an output section without input sections can be dropped. (lld: isDiscardable)
static bool isRemovable(Ctx &ctx, const OutputDesc &desc) {
  if (desc.name == "/DISCARD/")
    return true;
  if (desc.usesSymbols || ctx.script->usedClasses.contains(desc.cls))
    return false;
  for (const auto &command : desc.commands) {
    if (getAs<InputDesc>(command))
      continue;
    // A PROVIDE without a use has no effect.
    const auto *assignment = getAs<Assignment>(command);
    const bool isUnused = assignment && assignment->name != "." && !assignment->id;
    if (!isUnused)
      return false;
  }
  return true;
}

static bool isEmpty(const OutputDesc &desc) {
  bool isEmpty = true;
  forEachOf<InputDesc>(desc.commands, [&](const InputDesc &in) {
    if (!in.sections.empty())
      isEmpty = false;
  });
  return isEmpty;
}

// An output section inherits PT_* from the one before it. (lld: maybePropagatePhdrs)
static void inheritPhdrs(const OutSec &out, std::vector<string_view> &phdrs) {
  if (!out.desc->phdrs.empty())
    phdrs = out.desc->phdrs;
  else if (out.flags & SHF_ALLOC)
    out.desc->phdrs = phdrs;
}

namespace {
// Orders the commands of the script outside of output sections.
class Orderer {
public:
  explicit Orderer(Ctx &ctx) : ctx(ctx), script(*ctx.script), commands(ctx.script->commands) {}
  void run();
  void adjust();

private:
  using Pos = std::vector<Command>::iterator;

  void sort();
  void insert();
  void placeOrphans();
  Pos findPlace(Pos begin, Pos end);

  static OutputDesc *descOf(const Command &command) { return getAs<OutputDesc>(command); }
  OutSec &outOf(const Command &command) const { return ctx.outs[ctx.outOfClass[descOf(command)->cls]]; }
  static bool hasInputs(const Command &command) { return descOf(command) && descOf(command)->hasInputs; }
  static bool isInOverlay(const Command &command) { return descOf(command) && descOf(command)->inOverlay; }
  // Orphans follow the assignments of symbols after their predecessor. (lld: shouldSkip)
  static bool isSkipped(const Command &command) {
    const auto *assignment = getAs<Assignment>(command);
    return assignment && assignment->name != ".";
  }
  // Returns how similar the ranks are, or -1 if the command is no output section to compare with.
  int proximity(const OutSec &out, const Command &command) const {
    if (!hasInputs(command) || isInOverlay(command))
      return -1;
    return std::countl_zero(out.rank ^ outOf(command).rank);
  }

  Ctx &ctx;
  LinkerScript &script;
  std::vector<Command> &commands;
};
} // namespace

void Orderer::run() {
  sortSections(ctx);
  if (!script.hasSections)
    sort();
  insert();
  adjust();
  if (script.hasSections)
    placeOrphans();
}

// Sorts the output sections by rank, and those with priorities inside. This is only for scripts without SECTIONS.
// (lld: Writer::sortSections)
void Orderer::sort() {
  const Pos end = std::stable_partition(commands.begin(), commands.end(),
                                        [](const Command &command) { return descOf(command) != nullptr; });
  std::stable_sort(commands.begin(), end,
                   [&](const Command &a, const Command &b) { return precedes(outOf(a), outOf(b)); });

  for (OutSec &out : ctx.outs) {
    const bool isCtors = out.name == ".ctors" || out.name == ".dtors";
    if (!isCtors && out.name != ".init_array" && out.name != ".fini_array")
      continue;
    auto priorityOf = [&](const RunRef &run) -> i64 {
      const string name = run.file->secName(&run.file->secs[run.first]);
      return isCtors ? ctorsPriority(*run.file, name) : priority(name);
    };
    forEachOf<InputDesc>(out.desc->commands, [&](InputDesc &in) {
      std::stable_sort(in.sections.begin(), in.sections.end(),
                       [&](const RunRef &a, const RunRef &b) { return priorityOf(a) < priorityOf(b); });
    });
  }
}

// Moves the output sections of INSERT. (lld: LinkerScript::processInsertCommands)
void Orderer::insert() {
  auto find = [&](string_view name) {
    return std::find_if(commands.begin(), commands.end(),
                        [&](const Command &command) { return descOf(command) && descOf(command)->name == name; });
  };
  for (const Insertion &insertion : script.insertions) {
    std::vector<Command> moved;
    for (string_view name : insertion.names) {
      const Pos from = find(name);
      if (from == commands.end())
        continue;
      moved.push_back(*from);
      commands.erase(from);
    }
    Pos to = find(insertion.where);
    if (to == commands.end())
      error(ctx, "unable to insert " + str(insertion.names[0]) + (insertion.isAfter ? " after " : " before ") +
                     str(insertion.where));
    else if (insertion.isAfter)
      ++to;
    commands.insert(to, moved.begin(), moved.end());
  }
}

// Gives output sections without input sections flags that have little effect on others, or removes them.
// (lld: LinkerScript::adjustOutputSections)
void Orderer::adjust() {
  // Of the last output section with input sections
  u64 flags = SHF_ALLOC;
  std::vector<string_view> phdrs;
  const Sec &relroPadding = synSec(ctx, SynRelroPadding);
  bool seenRelro = false;
  std::erase_if(commands, [&](const Command &command) {
    if (!descOf(command))
      return false;
    OutputDesc &desc = *descOf(command);
    OutSec &out = outOf(command);
    if (desc.align)
      out.align = std::max<u64>(out.align, valueOf(ctx, desc.align()));

    const bool isEmptyDesc = isEmpty(desc);
    bool canRemove = isEmptyDesc && isRemovable(ctx, desc);
    if (desc.hasInputs && !canRemove)
      flags = out.flags;
    if (isEmptyDesc) {
      out.flags = flags & (SHF_ALLOC | SHF_WRITE);
      if (desc.nonAlloc)
        out.flags &= ~u64(SHF_ALLOC);
      out.rank = rankOf(ctx, out);
    }
    // Orphans inherit when they have their place.
    if (!desc.isOrphan)
      inheritPhdrs(out, phdrs);

    // .relro_padding is only needed after a RELRO section.
    if (relroPadding.type && relroPadding.osec == desc.cls && !seenRelro)
      canRemove = true;
    const bool isTbss = out.type == SHT_NOBITS && out.flags & SHF_TLS;
    if (canRemove)
      ctx.outOfClass[desc.cls] = -1;
    else if (out.relro && !isTbss)
      seenRelro = true;
    return canRemove;
  });
}

// Returns where in [begin, end) the orphan at `end` belongs. (lld: LinkerScript::findOrphanPos)
Orderer::Pos Orderer::findPlace(Pos begin, Pos end) {
  const OutSec &out = outOf(*end);
  if (!(out.flags & SHF_ALLOC))
    return end;
  const Sec &relroPadding = synSec(ctx, SynRelroPadding);
  if (relroPadding.type && out.cls == relroPadding.osec) {
    const Pos relroEnd = std::find_if(begin, end, [](const Command &command) {
      const auto *assignment = getAs<Assignment>(command);
      return assignment && assignment->isRelroEnd;
    });
    if (relroEnd != end)
      return relroEnd;
  }

  // Find the most similar one. Of several, take the first or the last, depending on whether the orphan should precede
  // them.
  int maxProximity = 0;
  Pos pos = end;
  for (Pos other = begin; other != end; ++other) {
    const int otherProximity = proximity(out, *other);
    if (otherProximity > maxProximity || (otherProximity == maxProximity && outOf(*other).rank <= out.rank)) {
      maxProximity = otherProximity;
      pos = other;
    }
  }
  if (pos == end)
    return end;

  // If it came before them, it could change the flags of a segment of PHDRS. With MEMORY, its region is to be that of
  // the most similar one.
  if (outOf(*pos).rank <= out.rank || !script.phdrs.empty() || !script.regions.empty()) {
    ++pos;
    for (Pos other = pos; other != end; ++other) {
      if (!hasInputs(*other))
        continue;
      if (proximity(out, *other) != maxProximity)
        break;
      pos = other + 1;
    }
  } else {
    while (pos != begin && !hasInputs(pos[-1]))
      --pos;
    // Not into an overlay, or between it and the assignment after it
    while (pos != begin && pos != end && isInOverlay(pos[-1]))
      ++pos;
  }
  if (std::none_of(pos, end, hasInputs))
    return end;
  while (pos != end && isSkipped(*pos))
    ++pos;
  return pos;
}

// lld: Writer::sortOrphanSections
void Orderer::placeOrphans() {
  const Pos end = commands.end();
  Pos orphan = std::find_if(commands.begin(), end,
                            [](const Command &command) { return descOf(command) && descOf(command)->isOrphan; });
  std::stable_sort(orphan, end, [&](const Command &a, const Command &b) { return precedes(outOf(a), outOf(b)); });
  // A first `. = address` is that of all sections.
  Pos begin = std::find_if(commands.begin(), end, [](const Command &command) { return !isSkipped(command); });
  if (begin != end && !descOf(*begin))
    ++begin;

  while (orphan != end) {
    // Those of equal rank stay together.
    const u32 rank = outOf(*orphan).rank;
    const Pos next = std::find_if(orphan + 1, end, [&](const Command &command) { return outOf(command).rank != rank; });
    std::rotate(findPlace(begin, orphan), orphan, next);
    orphan = next;
  }
}

// --orphan-handling (lld: LinkerScript::diagnoseOrphanHandling)
static void reportOrphans(Ctx &ctx) {
  for (const auto &[sec, message] : ctx.script->orphans) {
    const bool isLive = ctx.objs[sec->file]->stateOf(sec) & Live;
    if (!isLive || sec == &synSec(ctx, SynRelroPadding))
      continue;
    if (ctx.arg.orphanHandling == Config::RejectOrphans)
      error(ctx, message);
    else
      warn(ctx, message);
  }
}

// Returns the region of MEMORY for an output section, or null. last: that of the previous output section, unless its
// flags determined it (lld: LinkerScript::findMemoryRegion)
static MemoryRegion *regionOf(Ctx &ctx, const OutSec &out, MemoryRegion *&last) {
  const OutputDesc &desc = *out.desc;
  MemoryRegion *previous = last;
  last = nullptr;
  if (!(out.flags & SHF_ALLOC)) {
    const bool hasData = std::any_of(desc.commands.begin(), desc.commands.end(),
                                     [](const auto &command) { return getAs<DataCommand>(command) != nullptr; });
    if (!desc.regionName.empty() && (desc.hasInputs || hasData))
      warn(ctx, "ignoring memory region assignment for non-allocatable section '" + str(out.name) + "'");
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
  if (desc.isOrphan && previous) {
    last = previous;
    return previous;
  }
  for (const auto &[name, region] : ctx.script->regions)
    if (!region->forbidden.matchesAny(out.flags) && region->allowed.matchesAny(out.flags))
      return region;
  error(ctx, "no memory region specified for section '" + str(out.name) + "'");
  return nullptr;
}

// lld: LinkerScript::adjustSectionsAfterSorting
static void assignRegionsAndPhdrs(Ctx &ctx) {
  // The first PT_LOAD is that of output sections without segments at the start.
  std::vector<string_view> phdrs;
  for (const PhdrDesc &phdr : ctx.script->phdrs)
    if (phdr.type == PT_LOAD && phdrs.empty())
      phdrs.push_back(phdr.name);

  MemoryRegion *last = nullptr;
  for (OutSec &out : ctx.outs) {
    OutputDesc &desc = *out.desc;
    if (!desc.lmaRegionName.empty()) {
      desc.lmaRegion = findRegion(ctx, desc.lmaRegionName);
      if (!desc.lmaRegion)
        error(ctx, "memory region '" + str(desc.lmaRegionName) + "' not declared");
    }
    desc.region = regionOf(ctx, out, last);
    inheritPhdrs(out, phdrs);
  }
}

// Puts Ctx::outs into the order of the commands, and the input sections into Ctx::classRuns.
static void rebuildOutputs(Ctx &ctx) {
  std::vector<OutSec> outs;
  forEachOf<OutputDesc>(ctx.script->commands, [&](OutputDesc &desc) {
    outs.push_back(std::move(ctx.outs[ctx.outOfClass[desc.cls]]));
    Vec<RunRef> &runs = ctx.classRuns[desc.cls];
    forEachOf<InputDesc>(desc.commands, [&](InputDesc &in) {
      in.first = runs.size;
      in.num = in.sections.size();
      for (RunRef &run : in.sections) {
        const ObjFile &file = *run.file;
        const Sec &sec = file.secs[run.first];
        if (sec.flags & SLinkOrder)
          run.linkedTo = file.secIdx[file.shdrs[file.headerOf(&sec)].link];
        runs.push(run);
      }
    });
  });
  ctx.outs = std::move(outs);
}

void yauld::orderOutputs(Ctx &ctx) {
  // Garbage collection, merging and ICF have dropped some sections since they were matched.
  for (OutSec &out : ctx.outs)
    forEachOf<InputDesc>(out.desc->commands, [&](InputDesc &in) {
      std::erase_if(in.sections, [&](const RunRef &run) { return !hasPlace(ctx, *run.file, run.first); });
    });
  reportOrphans(ctx);
  Orderer orderer(ctx);
  if (ctx.arg.relocatable) {
    // The order remains.
    orderer.adjust();
    rebuildOutputs(ctx);
    return;
  }
  orderer.run();
  rebuildOutputs(ctx);
  assignRegionsAndPhdrs(ctx);
}

void yauld::describeOutputs(Ctx &ctx) {
  std::stable_sort(ctx.outs.begin(), ctx.outs.end(), precedes);
  std::vector<Command> descs;
  for (OutSec &out : ctx.outs) {
    InputDesc *in = new InputDesc;
    in->num = ctx.classRuns[out.cls].size;
    out.desc = new OutputDesc{};
    out.desc->name = out.name;
    out.desc->cls = out.cls;
    out.desc->commands.push_back(in);
    descs.push_back(out.desc);
  }
  ctx.script->commands.insert(ctx.script->commands.begin(), descs.begin(), descs.end());
}

// lld: LinkerScript::createPhdrs
void yauld::createDescribedPhdrs(Ctx &ctx) {
  const std::vector<PhdrDesc> &descs = ctx.script->phdrs;
  for (const PhdrDesc &desc : descs) {
    OutPhdr &phdr =
        ctx.phdrs.emplace_back(OutPhdr{desc.type, desc.flags.value_or(PF_R), 0, OutPhdr::Empty, OutPhdr::Empty});
    if (desc.hasFileHeader) {
      phdr.first = OutPhdr::FileHeader;
      phdr.last = OutPhdr::FileHeader;
      phdr.align = 1;
    }
    if (desc.hasPhdrs) {
      if (!desc.hasFileHeader)
        phdr.first = OutPhdr::ProgramHeaders;
      phdr.last = OutPhdr::ProgramHeaders;
      phdr.align = 8;
    }
    if (desc.type == PT_LOAD)
      phdr.align = std::max<u64>(phdr.align, ctx.maxPageSize);
    if (desc.lma)
      phdr.lma = valueOf(ctx, desc.lma());
  }

  for (int i = 0; i < int(ctx.outs.size()); ++i) {
    OutSec &out = ctx.outs[i];
    for (string_view name : out.desc->phdrs) {
      const auto desc =
          std::find_if(descs.begin(), descs.end(), [&](const PhdrDesc &desc) { return desc.name == name; });
      if (desc == descs.end()) {
        if (name != "NONE")
          error(ctx, str(out.desc->loc) + ": program header '" + str(name) + "' is not listed in PHDRS");
        continue;
      }
      const int phdrIndex = desc - descs.begin();
      extend(ctx, ctx.phdrs[phdrIndex], i);
      if (!desc->flags)
        ctx.phdrs[phdrIndex].flags |= phdrFlags(out);
      if (desc->type == PT_LOAD)
        out.load = phdrIndex;
    }
  }
}

// Addresses

namespace {
// Assigns the addresses of the output sections and the offsets in them once. (lld: LinkerScript::assignOffsets)
class AddressAssigner {
public:
  explicit AddressAssigner(Ctx &ctx) : ctx(ctx), script(*ctx.script), dot(ctx.script->dot) {
    isStarted.resize(ctx.phdrs.size());
  }
  // Returns whether the address has changed.
  bool placeOutput(OutSec &out);

private:
  bool startsLoad(const OutSec &out) const;
  void moveToStart(OutSec &out);
  void updateLmaOffset(OutSec &out, bool isSameRegion);
  void placeContents(OutSec &out);
  void placeInputs(OutSec &out, const InputDesc &in);
  void addSize(OutSec &out, u64 size);
  void advanceRegions(u64 size);

  Ctx &ctx;
  LinkerScript &script;
  u64 &dot;
  // The end of .tbss, which the next one follows although `.` does not count it, or 0
  u64 tbss = 0;
  u64 lmaOffset = 0;
  // The size of the largest section of the OVERLAY so far
  u64 overlaySize = 0;
  // Of the current output section
  MemoryRegion *region = nullptr;
  MemoryRegion *lmaRegion = nullptr;
  // The segments that have a section already, by index
  std::vector<bool> isStarted;
};
} // namespace

// lld: LinkerScript::expandMemoryRegions
void AddressAssigner::advanceRegions(u64 size) {
  if (region)
    region->pos += size;
  if (lmaRegion && lmaRegion != region)
    lmaRegion->pos += size;
}

// lld: LinkerScript::expandOutputSection
void AddressAssigner::addSize(OutSec &out, u64 size) {
  out.size += size;
  if (out.desc->inOverlay) {
    // The sections of an OVERLAY share their place.
    size = out.size > overlaySize ? out.size - overlaySize : 0;
    overlaySize += size;
  }
  advanceRegions(size);
}

// Whether a segment starts with this section where it does by default. There may be other commands than SECTIONS.
bool AddressAssigner::startsLoad(const OutSec &out) const {
  return !script.hasSections && out.load >= 0 && ctx.phdrs[out.load].first == &out - ctx.outs.data();
}

// Moves `.` to the address of an output section, before alignment.
void AddressAssigner::moveToStart(OutSec &out) {
  const OutputDesc &desc = *out.desc;
  if (!(out.flags & SHF_ALLOC)) {
    dot = 0;
    return;
  }
  const bool hasAddress = out.startVA || desc.addr || startsLoad(out);
  const bool isTbss = out.flags & SHF_TLS && out.type == SHT_NOBITS;
  if (isTbss && !hasAddress) {
    if (tbss)
      dot = tbss;
    return;
  }
  if (region && !(hasAddress && script.hasSections))
    dot = region->pos;
  if (out.startVA)
    dot = *out.startVA;
  else if (desc.addr)
    dot = valueOf(ctx, desc.addr());
  else if (startsLoad(out))
    dot = loadStart(ctx, ctx.phdrs[out.load], dot);
  if (region)
    region->pos = std::max(region->pos, dot);
}

// Determines the distance of load addresses from addresses.
void AddressAssigner::updateLmaOffset(OutSec &out, bool isSameRegion) {
  if (out.desc->lma) {
    lmaOffset = valueOf(ctx, out.desc->lma()) - dot;
  } else if (lmaRegion) {
    lmaRegion->pos = alignTo(lmaRegion->pos, out.align);
    lmaOffset = lmaRegion->pos - dot;
  } else if (!isSameRegion) {
    lmaOffset = 0;
  }
  if (out.load >= 0 && !isStarted[out.load]) {
    isStarted[out.load] = true;
    ctx.phdrs[out.load].lmaOffset = lmaOffset;
  }
}

// Places the input sections of a description at the location counter.
void AddressAssigner::placeInputs(OutSec &out, const InputDesc &in) {
  // Without descriptions, Layout.cpp has computed the offsets.
  if (!script.hasDescriptions) {
    const Vec<RunRef> &runs = ctx.classRuns[out.cls];
    const u64 inputsEnd = runs.size ? runs.back().end : 0;
    if (out.isMoved && (!out.placedSize || out.addr != out.placedAddr)) {
      out.placedSize = placeMoved(ctx, out);
      out.placedAddr = out.addr;
    }
    const u64 size = out.isMoved ? *out.placedSize : inputsEnd;
    dot += size;
    addSize(out, size);
    return;
  }
  RunRef *begin = ctx.classRuns[out.cls].begin() + in.first;
  for (RunRef &run : std::span(begin, in.num)) {
    ObjFile &file = *run.file;
    const Sec &sec = file.secs[run.first];
    const u64 start = dot;
    dot = run.nopsBefore ? dot + run.nopsBefore : alignTo(dot, 1ull << placedAlign(ctx, file, sec));
    file.secOff[run.first] = dot - out.addr;
    dot += placedSize(ctx, file, sec);
    run.end = dot - out.addr;
    addSize(out, dot - start);
  }
}

void AddressAssigner::placeContents(OutSec &out) {
  out.size = 0;
  if (out.desc->startsOverlay)
    overlaySize = 0;
  for (auto &command : out.desc->commands) {
    if (auto *assignment = getAs<Assignment>(command)) {
      assign(ctx, *assignment, &out);
      addSize(out, assignment->size);
    } else if (auto *data = getAs<DataCommand>(command)) {
      data->offset = dot - out.addr;
      dot += data->size;
      addSize(out, data->size);
    } else {
      placeInputs(out, *getAs<InputDesc>(command));
    }
  }
  if (synOut(ctx, SynRelroPadding) == &out)
    addSize(out, alignTo(dot, ctx.commonPageSize) - dot);
}

bool AddressAssigner::placeOutput(OutSec &out) {
  const OutputDesc &desc = *out.desc;
  const u64 savedDot = dot;
  const bool isSameRegion = desc.region == region && !lmaRegion;
  region = desc.region;
  lmaRegion = desc.lmaRegion;

  moveToStart(out);
  script.dotBase = out.cls;
  // An address of SECTIONS or --section-start is not aligned.
  const bool hasAddress = out.startVA || desc.addr;
  if (!hasAddress || !script.hasSections) {
    const u64 start = dot;
    dot = alignTo(dot, out.align);
    advanceRegions(dot - start);
  }
  const bool hasChanged = out.addr != dot;
  out.addr = dot;
  updateLmaOffset(out, isSameRegion);
  placeContents(out);

  const bool isTbss = out.flags & SHF_TLS && out.type == SHT_NOBITS;
  if (isTbss)
    tbss = dot;
  if (!(out.flags & SHF_ALLOC) || isTbss)
    dot = savedDot;
  return hasChanged;
}

// lld: LinkerScript::assignAddresses
std::pair<int, u32> yauld::assignAddresses(Ctx &ctx) {
  LinkerScript &script = *ctx.script;
  script.hasAddresses = true;
  script.recordedErrors.clear();
  script.dotBase = betweenSections;
  if (!script.hasSections)
    script.dot = ctx.imageBase + ctx.headerSize;
  else
    script.dot = ctx.arg.imageBase ? ctx.imageBase : 0;
  const SymbolValues oldValues = linkerSymValues(ctx);
  for (const auto &[name, region] : script.regions)
    region->pos = valueOf(ctx, region->origin());

  AddressAssigner assigner(ctx);
  int firstChanged = -1;
  int outIndex = 0;
  for (Command command : script.commands) {
    if (auto *assignment = getAs<Assignment>(command)) {
      assign(ctx, *assignment, /*in=*/nullptr);
      continue;
    }
    if (assigner.placeOutput(ctx.outs[outIndex]) && firstChanged < 0)
      firstChanged = outIndex;
    ++outIndex;
  }
  placeSynthetics(ctx);
  return {firstChanged, changedSymbol(ctx, oldValues)};
}

// Decides whether the headers are in the first segment: if there is space for them before the sections.
// (lld: LinkerScript::allocateHeaders)
void yauld::allocateHeaders(Ctx &ctx) {
  u64 minAddr = ~0ull;
  for (const OutSec &out : ctx.outs)
    if (out.flags & SHF_ALLOC)
      minAddr = std::min(minAddr, out.addr);
  const auto firstLoad =
      std::find_if(ctx.phdrs.begin(), ctx.phdrs.end(), [](const OutPhdr &phdr) { return phdr.type == PT_LOAD; });
  if (firstLoad == ctx.phdrs.end()) {
    ctx.imageBase = 0;
    return;
  }

  // PHDRS may ask for them.
  const std::vector<PhdrDesc> &descs = ctx.script->phdrs;
  const bool isExplicit =
      std::any_of(descs.begin(), descs.end(), [](const PhdrDesc &desc) { return desc.hasFileHeader || desc.hasPhdrs; });
  bool hasSpace;
  if (isExplicit)
    hasSpace = ctx.headerSize <= minAddr;
  else
    hasSpace = !ctx.arg.omagic && !ctx.arg.nmagic && ctx.headerSize <= minAddr % ctx.maxPageSize;
  if (hasSpace) {
    ctx.imageBase = (minAddr - ctx.headerSize) & -ctx.maxPageSize;
    return;
  }

  if (isExplicit)
    error(ctx, "could not allocate headers");
  ctx.imageBase = 0;
  const int load = firstLoad - ctx.phdrs.begin();
  const auto firstOut =
      std::find_if(ctx.outs.begin(), ctx.outs.end(), [&](const OutSec &out) { return out.load == load; });
  firstLoad->first = firstOut == ctx.outs.end() ? OutPhdr::Empty : int(firstOut - ctx.outs.begin());
  for (OutPhdr &phdr : ctx.phdrs)
    if (phdr.type == PT_PHDR)
      phdr.first = OutPhdr::Removed;
}

// lld: checkMemoryRegions
void yauld::checkRegions(Ctx &ctx) {
  for (const OutSec &out : ctx.outs) {
    auto check = [&](const MemoryRegion *region, u64 addr) {
      if (!region)
        return;
      const u64 regionEnd = valueOf(ctx, region->origin()) + valueOf(ctx, region->length());
      const u64 end = addr + out.size;
      if (end > regionEnd)
        error(ctx, "section '" + str(out.name) + "' will not fit in region '" + str(region->name) +
                       "': overflowed by " + std::to_string(end - regionEnd) + " bytes");
    };
    check(out.desc->region, out.addr);
    check(out.desc->lmaRegion, loadAddress(ctx, out));
  }
}

// --print-memory-usage (lld: LinkerScript::printMemoryUsage)
void yauld::printMemoryUsage(Ctx &ctx) {
  auto printSize = [](u64 size) {
    static constexpr const char *units[] = {"B", "KB", "MB", "GB"};
    size_t unit = 0;
    while (unit + 1 < std::size(units) && size % 1024 == 0) {
      size /= 1024;
      ++unit;
    }
    printf(unit ? "%10llu %s" : " %10llu %s", (unsigned long long)size, units[unit]);
  };
  printf("Memory region         Used Size  Region Size  %%age Used\n");
  for (const auto &[name, region] : ctx.script->regions) {
    const u64 used = region->pos - valueOf(ctx, region->origin());
    const u64 length = valueOf(ctx, region->length());
    printf("%16s: ", str(region->name).c_str());
    printSize(used);
    if (length) {
      printSize(length);
      printf("    %6.2f%%", used * 100.0 / length);
    }
    putchar('\n');
  }
}

// NOCROSSREFS

// Returns the output section that a relocation refers to, or null.
static const OutSec *targetOutput(Ctx &ctx, const ObjFile &file, u32 symIndex) {
  if (isCanonical(ctx, file, symIndex))
    return synOut(ctx, SynIplt);
  if (symIndex < file.firstGlobal) {
    const u32 secIndex = file.secOf(file.syms[symIndex]);
    return secIndex < firstSec ? nullptr : outOf(ctx, file.secs[secIndex].osec);
  }
  const u32 id = file.symId[symIndex - file.firstGlobal];
  if (kindOf(ctx, id) != KDefined)
    return nullptr;
  if (ctx.symDef[id].file)
    return ctx.symSec[id] ? outOf(ctx, ctx.symSec[id]->osec) : nullptr;
  const int cls = ctx.linkerSyms[ctx.symDef[id].sym].cls;
  return cls < 0 ? nullptr : outOf(ctx, cls);
}

// Reports the references of a section to the given output sections, other than its own.
static void checkReferences(Ctx &ctx, const OutSec &out, const ObjFile &file, const Sec &sec,
                            std::span<const string_view> targets) {
  for (const Rela &rel : std::span(file.rels(&sec), sec.numRel)) {
    const OutSec *target = targetOutput(ctx, file, rel.sym);
    if (!target || target == &out || std::find(targets.begin(), targets.end(), target->name) == targets.end())
      continue;
    const ElfSym &sym = file.syms[rel.sym];
    const bool isSection = rel.sym < file.firstGlobal && sym.type() == STT_SECTION;
    const string name = isSection ? file.secName(&file.secs[file.secOf(sym)]) : symbolName(ctx, file, rel.sym);
    errorOrWarn(ctx, locationOf(ctx, file, &sec, rel.offset) + ": prohibited cross reference from '" + str(out.name) +
                         "' to '" + name + "' in '" + str(target->name) + "'");
  }
}

// lld: checkNoCrossRefs
void yauld::checkCrossRefs(Ctx &ctx) {
  for (const OutSec &out : ctx.outs) {
    for (const NoCrossRefs &noCrossRefs : ctx.script->noCrossRefs) {
      const std::vector<string_view> &names = noCrossRefs.names;
      const auto it = std::find(names.begin(), names.end(), out.name);
      if (it == names.end() || (noCrossRefs.toFirst && it == names.begin()))
        continue;
      const std::span<const string_view> targets(names.data(), noCrossRefs.toFirst ? 1 : names.size());
      for (const RunRef &run : ctx.classRuns[out.cls]) {
        for (u32 i = run.first; i <= run.last; ++i) {
          const Sec &sec = run.file->secs[i];
          if (sec.osec == out.cls && sec.numRel && hasPlace(ctx, *run.file, i))
            checkReferences(ctx, out, *run.file, sec, targets);
        }
      }
    }
  }
}

// Reports data in an output section with code, which --execute-only makes unreadable, and code that has to be readable.
// (lld: Writer::checkExecuteOnly, Writer::checkExecuteOnlyReport)
void yauld::checkExecuteOnly(Ctx &ctx) {
  auto forEachSection = [&](const OutSec &out, auto fn) {
    for (const RunRef &run : ctx.classRuns[out.cls])
      for (u32 i = run.first; i <= run.last; ++i)
        if (run.file->secs[i].osec == out.cls && hasPlace(ctx, *run.file, i))
          fn(*run.file, run.file->secs[i]);
  };

  if (ctx.arg.executeOnly)
    for (const OutSec &out : ctx.outs)
      if (out.flags & SHF_EXECINSTR)
        forEachSection(out, [&](const ObjFile &file, const Sec &sec) {
          if (!(sec.flags & SExec))
            error(ctx, "cannot place " + placeInOutput(ctx, file, sec) + " into " + str(out.name) +
                           ": --execute-only does not support intermingling data and code");
        });

  if (!ctx.arg.zExecuteOnlyReport)
    return;
  for (const OutSec &out : ctx.outs)
    if (phdrFlags(out) == (PF_R | PF_X))
      forEachSection(out, [&](const ObjFile &file, const Sec &sec) {
        // Those of the linker do not matter.
        if (file.data && !(sec.flags & (SPieces | SEh | SMachine)))
          reportMissing(ctx, ctx.arg.zExecuteOnlyReport,
                        "-z execute-only-report: " + file.place(&sec) + " does not have SHF_AARCH64_PURECODE flag set");
      });
}
