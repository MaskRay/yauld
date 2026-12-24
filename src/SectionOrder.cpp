//===- SectionOrder.cpp - the order of input sections ---------------------===//

// --symbol-ordering-file, call graph profiles and --shuffle-sections give input
// sections priorities, by which sortSections() sorts each input section
// description. (lld: buildSectionOrder in Writer.cpp, CallGraphSort.cpp)

#include "CodeLayout.h"
#include "Crel.h"
#include "InputFiles.h"
#include "Layout.h"
#include "LinkerScript.h"
#include <algorithm>
#include <numeric>
#include <random>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#define XXH_INLINE_ALL
#include <xxhash.h>

using namespace yauld;

namespace {
// Sections with a lower priority come first, and those without one last.
using Priorities = std::unordered_map<const Sec *, int>;

// A symbol that has one of the names of an ordering file.
struct NamedSymbol {
  u32 nameIndex;
  // The global symbol, or 0 for a local one.
  u32 id;
  // The index in the symbol table of `file`. Unused if findGlobals() has found the symbol.
  u32 symIndex;
  ObjFile *file;
};
using SymbolLists = std::vector<std::vector<NamedSymbol>>;
} // namespace

// Ordering files

// Returns the lines without surrounding space. Skips empty lines and comments.
static std::vector<string_view> splitIntoLines(string_view text) {
  constexpr const char *space = " \t\n\v\f\r";
  std::vector<string_view> lines;
  while (!text.empty()) {
    string_view line = text.substr(0, text.find('\n'));
    text.remove_prefix(std::min(line.size() + 1, text.size()));

    const size_t begin = line.find_first_not_of(space);
    if (begin == string_view::npos || line[begin] == '#')
      continue;
    const size_t end = line.find_last_not_of(space) + 1;
    lines.push_back(line.substr(begin, end - begin));
  }
  return lines;
}

std::vector<string_view> yauld::readLines(Ctx &ctx, const string &path) {
  Mapped file{path};
  if (!mapInput(ctx, file))
    return {};
  return splitIntoLines({(const char *)file.data, file.size});
}

void yauld::readSymbolOrder(Ctx &ctx) {
  const string &path = ctx.arg.symbolOrderingFile;
  if (path.empty())
    return;

  std::unordered_set<string_view> seen;
  for (string_view name : readLines(ctx, path)) {
    if (seen.insert(name).second)
      ctx.symbolOrder.push_back(name);
    else if (ctx.arg.warnSymbolOrdering)
      warn(ctx, path + ": duplicate ordered symbol: " + str(name));
  }
}

// Symbols and their sections

// Finds the local symbols with one of the names in `nameIndices`. Each element of the result belongs to a file.
static SymbolLists findLocals(Ctx &ctx, const std::unordered_map<string_view, u32> &nameIndices) {
  SymbolLists found(ctx.liveObjs.size);
  parallelFor(ctx, ctx.liveObjs.size, [&](size_t pos) {
    ObjFile &file = *ctx.liveObjs[pos];
    if (!file.isObject())
      return;
    for (u32 symIndex = 1; symIndex < file.firstGlobal; ++symIndex) {
      auto it = nameIndices.find(file.strtab + file.syms[symIndex].name);
      if (it != nameIndices.end())
        found[pos].push_back({it->second, 0, symIndex, &file});
    }
  });
  return found;
}

// Finds the global symbols with one of the names in `nameIndices`. Each element of the result belongs to a chunk of
// Ctx::symVector.
static SymbolLists findGlobals(Ctx &ctx, const std::unordered_map<string_view, u32> &nameIndices) {
  SymbolLists found(divCeil(ctx.symVector.size, symChunkSize));
  parallelFor(ctx, found.size(), [&](size_t chunk) {
    const u32 begin = chunk * symChunkSize;
    const u32 end = std::min(ctx.symVector.size, begin + symChunkSize);
    for (u32 i = begin; i < end; ++i) {
      const u32 id = ctx.symVector[i];
      auto it = nameIndices.find(symName(ctx, id));
      if (it != nameIndices.end())
        found[chunk].push_back({it->second, id, 0, nullptr});
    }
  });
  return found;
}

// Finds the references of each file to one of the global symbols in `nameIndices`.
static SymbolLists findReferences(Ctx &ctx, const std::unordered_map<u32, u32> &nameIndices) {
  SymbolLists found(ctx.liveObjs.size);
  parallelFor(ctx, ctx.liveObjs.size, [&](size_t pos) {
    ObjFile &file = *ctx.liveObjs[pos];
    if (!file.isObject())
      return;
    for (u32 symIndex = file.firstGlobal; symIndex < file.numSyms; ++symIndex) {
      const u32 id = file.symId[symIndex - file.firstGlobal];
      auto it = nameIndices.find(id);
      if (it != nameIndices.end())
        found[pos].push_back({it->second, id, symIndex, &file});
    }
  });
  return found;
}

// Returns the section that defines the symbol, or null. With --icf, this is the section that has been kept.
static Sec *getSection(Ctx &ctx, const ObjFile *file, u32 id, u32 symIndex) {
  Sec *sec = nullptr;
  if (id) {
    if (kindOf(ctx, id) == KDefined)
      sec = ctx.symSec[id];
  } else {
    const u32 secIndex = file->secOf(file->syms[symIndex]);
    const bool isDiscarded = file->state[secIndex].load(relaxed) & Discarded;
    if (secIndex >= firstSec && !isDiscarded)
      sec = &file->secs[secIndex];
  }
  return sec ? keptOf(ctx, sec) : nullptr;
}

static Sec *getSection(Ctx &ctx, const NamedSymbol &sym) { return getSection(ctx, sym.file, sym.id, sym.symIndex); }

// Returns the section of any symbol in the symbol table of a file.
static Sec *getSection(Ctx &ctx, const ObjFile &file, u32 symIndex) {
  const u32 id = symIndex < file.firstGlobal ? 0 : file.symId[symIndex - file.firstGlobal];
  return getSection(ctx, &file, id, symIndex);
}

static bool isLive(Ctx &ctx, const Sec *sec) { return ctx.objs[sec->file]->stateOf(sec) & Live; }

// Says why a symbol has no section that could be ordered. Returns null if there is nothing to warn about.
static const char *describeUnorderable(Ctx &ctx, const NamedSymbol &sym) {
  if (const Sec *sec = getSection(ctx, sym))
    return isLive(ctx, sec) ? nullptr : "discarded";

  if (!sym.id) {
    const u32 secIndex = sym.file->secOf(sym.file->syms[sym.symIndex]);
    const bool isDiscarded = sym.file->state[secIndex].load(relaxed) & Discarded;
    return isDiscarded ? "discarded" : "absolute";
  }

  const SymDef def = ctx.symDef[sym.id];
  switch (kindOf(ctx, sym.id)) {
  case KDefined:
    // Symbols without a file are those of the linker, or of assignments in a linker script.
    if (!def.file && ctx.linkerSyms[def.sym].script.empty())
      return "synthetic";
    return "absolute";
  case KShared:
    return "shared";
  default:
    break;
  }

  // An undefined symbol may have a definition in a member of a section group that has not been kept.
  if (def.file && !(def.file & dsoBit)) {
    const u16 shndx = ctx.objs[def.file]->syms[def.sym].shndx;
    if (shndx != SHN_UNDEF && shndx != SHN_COMMON)
      return "discarded";
  }
  // Otherwise there is an error or a warning about the undefined symbol, unless these are ignored.
  return ctx.arg.unresolved == Unresolved::Ignore ? nullptr : "undefined";
}

// lld: maybeWarnUnorderableSymbol
static void warnIfUnorderable(Ctx &ctx, const NamedSymbol &sym, string_view name) {
  if (!ctx.arg.warnSymbolOrdering)
    return;
  const char *kind = describeUnorderable(ctx, sym);
  if (!kind)
    return;
  const string file = sym.id ? fileOf(ctx, sym.id) : sym.file->name();
  warn(ctx, file + ": unable to order " + kind + " symbol: " + str(name));
}

// Reading call graph profiles

namespace {
// Collects the calls between sections in Ctx::calls, in the order in which they are first seen.
class CallGraph {
public:
  CallGraph(Ctx &ctx) : ctx(ctx) {}
  void addCall(const Sec *from, const Sec *to, u64 count);

private:
  u64 numberOf(const Sec *sec) { return numbers.try_emplace(sec, numbers.size()).first->second; }

  Ctx &ctx;
  std::unordered_map<const Sec *, u32> numbers;
  // From the numbers of two sections to an index into Ctx::calls.
  std::unordered_map<u64, u32> callIndices;
};
} // namespace

void CallGraph::addCall(const Sec *from, const Sec *to, u64 count) {
  const u64 fromNumber = numberOf(from);
  const u64 key = fromNumber << 32 | numberOf(to);
  auto [it, isNew] = callIndices.try_emplace(key, ctx.calls.size());
  if (isNew)
    ctx.calls.push_back({from, to, 0});
  ctx.calls[it->second].count += count;
}

// Reads --call-graph-ordering-file. Each line has the names of a caller and a callee, and a count. (lld: readCallGraph)
static void readCallGraphFile(Ctx &ctx, CallGraph &graph) {
  const string &path = ctx.arg.callGraphFile;
  const std::vector<string_view> lines = readLines(ctx, path);

  // Look up all names at once, because each look-up of a local symbol means a search through all files.
  std::unordered_map<string_view, u32> nameIndices;
  auto addName = [&](string_view name) { nameIndices.try_emplace(name, nameIndices.size()); };
  for (string_view line : lines) {
    const size_t firstSpace = line.find(' ');
    addName(line.substr(0, firstSpace));
    if (firstSpace == string_view::npos) {
      addName("");
      continue;
    }
    const string_view rest = line.substr(firstSpace + 1);
    addName(rest.substr(0, rest.find(' ')));
  }
  std::unordered_map<u32, u32> idToNameIndex;
  for (auto [name, index] : nameIndices)
    if (u32 id = findSymbol(ctx, name))
      idToNameIndex[id] = index;

  // As in lld, if several symbols have a name, the last one counts, in the order of the files. In each file, the global
  // symbols follow the local ones.
  std::vector<NamedSymbol> symbols(nameIndices.size());
  const SymbolLists locals = findLocals(ctx, nameIndices);
  const SymbolLists references = findReferences(ctx, idToNameIndex);
  for (u32 pos = 0; pos < ctx.liveObjs.size; ++pos) {
    for (const NamedSymbol &sym : locals[pos])
      symbols[sym.nameIndex] = sym;
    for (const NamedSymbol &sym : references[pos])
      symbols[sym.nameIndex] = sym;
  }

  auto findSection = [&](string_view name) -> const Sec * {
    const NamedSymbol &sym = symbols[nameIndices.find(name)->second];
    if (!sym.file) {
      if (ctx.arg.warnSymbolOrdering)
        warn(ctx, path + ": no such symbol: " + str(name));
      return nullptr;
    }
    warnIfUnorderable(ctx, sym, name);
    return getSection(ctx, sym);
  };

  for (string_view line : lines) {
    const size_t firstSpace = line.find(' ');
    const size_t secondSpace = firstSpace == string_view::npos ? firstSpace : line.find(' ', firstSpace + 1);
    u64 count;
    if (secondSpace == string_view::npos || !toInteger(str(line.substr(secondSpace + 1)), count)) {
      error(ctx, path + ": parse error");
      return;
    }

    const Sec *from = findSection(line.substr(0, firstSpace));
    if (!from)
      continue;
    const Sec *to = findSection(line.substr(firstSpace + 1, secondSpace - firstSpace - 1));
    if (to)
      graph.addCall(from, to, count);
  }
}

// Returns the symbols of the first relocation section of .llvm.call-graph-profile: a caller and a callee for each
// count.
static std::vector<u32> getProfileSymbols(Ctx &ctx, const ObjFile &file) {
  std::vector<u32> symIndices;
  for (u32 h = 1; h < file.numShdrs && symIndices.empty(); ++h) {
    const Shdr &shdr = file.shdrs[h];
    if (shdr.info != file.callGraph || (shdr.type != SHT_REL && !isRelocType(shdr.type)))
      continue;
    if (shdr.type != SHT_REL) {
      for (const Rela &rel : readRelocs(ctx, file, shdr))
        symIndices.push_back(rel.sym);
      continue;
    }
    if (shdr.offset > file.size || shdr.size > file.size - shdr.offset)
      failFile(ctx, file, "a section extends past the end of the file");
    constexpr u32 relSize = 16; // r_offset and r_info
    for (u64 off = 0; off + relSize <= shdr.size; off += relSize) {
      const u64 info = read<u64>(file.data + shdr.offset + off + 8);
      symIndices.push_back(info >> 32);
    }
  }
  return symIndices;
}

// Reads the .llvm.call-graph-profile sections, which have a count of 8 bytes for each pair of symbols. (lld:
// readCallGraphsFromObjectFiles)
static void readCallGraphSections(Ctx &ctx, CallGraph &graph) {
  for (const ObjFile *file : ctx.liveObjs) {
    if (!file->callGraph)
      continue;
    const Shdr &shdr = file->shdrs[file->callGraph];
    if (shdr.entsize != 8)
      fatal(ctx, "section [index " + std::to_string(file->callGraph) +
                     "] has invalid sh_entsize: expected 8, but got " + std::to_string(shdr.entsize));

    const std::vector<u32> symIndices = getProfileSymbols(ctx, *file);
    if (symIndices.empty()) {
      warn(ctx, "SHT_LLVM_CALL_GRAPH_PROFILE exists, but relocation section doesn't");
      continue;
    }
    const size_t numCounts = shdr.size / 8;
    if (symIndices.size() != numCounts * 2)
      fatal(ctx, "number of relocations doesn't match Weights");

    for (size_t i = 0; i < numCounts; ++i) {
      const Sec *from = getSection(ctx, *file, symIndices[i * 2]);
      const Sec *to = getSection(ctx, *file, symIndices[i * 2 + 1]);
      if (from && to)
        graph.addCall(from, to, read<u64>(file->data + shdr.offset + i * 8));
    }
  }
}

void yauld::readCallGraph(Ctx &ctx) {
  if (ctx.arg.callGraphSort == Config::NoCallGraphSort)
    return;
  CallGraph graph(ctx);
  if (ctx.arg.callGraphFile.empty())
    readCallGraphSections(ctx, graph);
  else
    readCallGraphFile(ctx, graph);
}

// Sorting by call graph profiles

// Clusters of sections could not stay together in several output sections, so calls between these do not count.
static bool haveSameOutput(Ctx &ctx, const Call &call) {
  constexpr int none = -1; // the output section of dead sections
  const int from = isLive(ctx, call.from) ? call.from->osec : none;
  const int to = isLive(ctx, call.to) ? call.to->osec : none;
  return from == to;
}

// --call-graph-profile-sort=cdsort
static void sortByLocality(Ctx &ctx, Priorities &priorities) {
  std::unordered_map<const Sec *, u32> numbers;
  std::vector<const Sec *> secs;
  std::vector<u64> sizes;
  auto numberOf = [&](const Sec *sec) {
    auto [it, isNew] = numbers.try_emplace(sec, secs.size());
    if (isNew) {
      secs.push_back(sec);
      sizes.push_back(sec->size);
    }
    return it->second;
  };

  std::vector<codelayout::Call> calls;
  for (const Call &call : ctx.calls) {
    if (!call.count || !haveSameOutput(ctx, call))
      continue;
    // Number both sections, also of a recursive call: each number is a place in the order.
    const u32 from = numberOf(call.from);
    const u32 to = numberOf(call.to);
    if (from != to)
      calls.push_back({from, to, call.count});
  }

  int priority = -int(secs.size());
  for (u32 number : codelayout::sort(sizes, calls))
    priorities[secs[number]] = priority++;
}

// --print-symbol-order
static void printSymbolOrder(Ctx &ctx, const std::vector<const Sec *> &order) {
  FILE *out = openReport(ctx, ctx.arg.symbolOrderOutput);
  if (!out)
    return;

  for (const Sec *sec : order) {
    if (!isLive(ctx, sec))
      continue;

    // A common symbol has a section of its own, but its name is in the file that defines it.
    const ObjFile *file = ctx.objs[sec->file];
    if (file == ctx.commonFile) {
      const u32 id = ctx.commonSyms[file->indexOf(sec) - firstSec];
      file = ctx.objs[ctx.symDef[id].file];
    }

    for (u32 symIndex = 1; symIndex < file->numSyms; ++symIndex) {
      if (file->syms[symIndex].type() == STT_SECTION || getSection(ctx, *file, symIndex) != sec)
        continue;
      fprintf(out, "%s\n", str(rawName(ctx, *file, symIndex)).c_str());
    }
  }
  closeReport(ctx, out, ctx.arg.symbolOrderOutput);
}

namespace {
// Call-chain clustering (hfsort): each section starts as a cluster of its own, and then joins the cluster of its most
// frequent caller, unless this thins out the hot code. (lld: CallGraphSort)
class ClusterSort {
public:
  ClusterSort(Ctx &ctx) : ctx(ctx) {}
  void run(Priorities &priorities);

private:
  struct Cluster {
    // The section that the cluster started with, whose index is that of the cluster.
    const Sec *sec;
    // The clusters that have been merged form a ring, which has their sections in order.
    int next;
    int prev;
    // 0 if the cluster has been merged into another one.
    u64 size;
    // How often the sections are called: now, and before any cluster was merged.
    u64 weight = 0;
    u64 initialWeight = 0;
    // The most frequent caller, or -1, and the number of its calls.
    int caller = -1;
    u64 callerWeight = 0;

    double density() const { return size ? double(weight) / double(size) : 0; }
  };

  int clusterOf(const Sec *sec);
  void addCalls();
  int findLeader(int cluster);
  bool shouldMerge(int into, int from) const;
  void merge(int into, int from);
  std::vector<int> sortByDensity(std::vector<int> v) const;

  Ctx &ctx;
  std::vector<Cluster> clusters;
  std::unordered_map<const Sec *, int> clusterIndices;
  // By cluster: one that it has been merged into, or itself.
  std::vector<int> leaders;
};
} // namespace

// Returns the index of the cluster that starts with the section, which it creates if necessary.
int ClusterSort::clusterOf(const Sec *sec) {
  const int index = clusters.size();
  auto [it, isNew] = clusterIndices.try_emplace(sec, index);
  if (isNew)
    clusters.push_back({sec, index, index, sec->size});
  return it->second;
}

// Computes the weights of the clusters and the most frequent caller of each.
void ClusterSort::addCalls() {
  for (const Call &call : ctx.calls) {
    if (!haveSameOutput(ctx, call))
      continue;
    const int from = clusterOf(call.from);
    const int to = clusterOf(call.to);

    Cluster &callee = clusters[to];
    callee.weight += call.count;
    if (from == to)
      continue;
    if (callee.caller < 0 || callee.callerWeight < call.count) {
      callee.caller = from;
      callee.callerWeight = call.count;
    }
  }
  for (Cluster &cluster : clusters)
    cluster.initialWeight = cluster.weight;
}

// Union-find with path halving
int ClusterSort::findLeader(int cluster) {
  while (leaders[cluster] != cluster) {
    leaders[cluster] = leaders[leaders[cluster]];
    cluster = leaders[cluster];
  }
  return cluster;
}

bool ClusterSort::shouldMerge(int intoIndex, int fromIndex) const {
  constexpr u64 maxClusterSize = 1024 * 1024;
  constexpr double maxDensityDegradation = 8;
  const Cluster &into = clusters[intoIndex];
  const Cluster &from = clusters[fromIndex];
  if (intoIndex == fromIndex || into.size + from.size > maxClusterSize)
    return false;
  const double newDensity = double(into.weight + from.weight) / double(into.size + from.size);
  return newDensity >= into.density() / maxDensityDegradation;
}

// Appends the sections of one cluster to those of another one.
void ClusterSort::merge(int intoIndex, int fromIndex) {
  Cluster &into = clusters[intoIndex];
  Cluster &from = clusters[fromIndex];
  leaders[fromIndex] = intoIndex;
  clusters[into.prev].next = fromIndex;
  clusters[from.prev].next = intoIndex;
  std::swap(into.prev, from.prev);

  into.size += from.size;
  into.weight += from.weight;
  from.size = 0;
  from.weight = 0;
}

std::vector<int> ClusterSort::sortByDensity(std::vector<int> v) const {
  std::stable_sort(v.begin(), v.end(), [&](int a, int b) { return clusters[a].density() > clusters[b].density(); });
  return v;
}

void ClusterSort::run(Priorities &priorities) {
  addCalls();
  std::vector<int> all(clusters.size());
  std::iota(all.begin(), all.end(), 0);
  leaders = all;

  // Visit the densest clusters first.
  for (int index : sortByDensity(all)) {
    const Cluster &cluster = clusters[index];
    // Without a caller that makes more than 10% of the calls, there is no good place.
    if (cluster.caller < 0 || cluster.callerWeight * 10 <= cluster.initialWeight)
      continue;
    const int into = findLeader(cluster.caller);
    if (shouldMerge(into, index))
      merge(into, index);
  }

  std::vector<int> remaining;
  for (int index : all)
    if (clusters[index].size)
      remaining.push_back(index);

  std::vector<const Sec *> order;
  for (int leader : sortByDensity(remaining)) {
    order.push_back(clusters[leader].sec);
    for (int index = clusters[leader].next; index != leader; index = clusters[index].next)
      order.push_back(clusters[index].sec);
  }

  // As in lld, empty sections have no priority but count here.
  int priority = -int(clusters.size());
  for (const Sec *sec : order)
    priorities[sec] = priority++;

  if (!ctx.arg.symbolOrderOutput.empty())
    printSymbolOrder(ctx, order);
}

// --symbol-ordering-file

// Warns about names that no symbol has, in lld's order: that of a DenseMap<CachedHashStringRef, SymbolOrderEntry>.
static void warnAboutMissingSymbols(Ctx &ctx, const std::vector<bool> &isFound) {
  if (!ctx.arg.warnSymbolOrdering)
    return;
  constexpr u64 stringHashSeed = 0xff51afd7ed558ccd;
  std::vector<u32> hashes;
  for (string_view name : ctx.symbolOrder)
    hashes.push_back(XXH3_64bits(name.data(), name.size()) ^ stringHashSeed);
  for (u32 i : denseMapOrder(hashes))
    if (!isFound[i])
      warn(ctx, "symbol ordering file: no such symbol: " + str(ctx.symbolOrder[i]));
}

// Gives sections the priorities of their symbols in --symbol-ordering-file.
static void sortBySymbols(Ctx &ctx, Priorities &priorities) {
  const std::vector<string_view> &names = ctx.symbolOrder;
  std::unordered_map<string_view, u32> nameIndices;
  for (string_view name : names)
    nameIndices.try_emplace(name, nameIndices.size());

  // These sections precede the ones that have a priority from the call graph.
  const int firstPriority = -int(priorities.size()) - int(names.size());
  std::vector<bool> isFound(names.size());
  auto addSymbols = [&](const SymbolLists &lists) {
    for (const std::vector<NamedSymbol> &list : lists)
      for (const NamedSymbol &sym : list) {
        isFound[sym.nameIndex] = true;
        warnIfUnorderable(ctx, sym, names[sym.nameIndex]);
        const Sec *sec = getSection(ctx, sym);
        if (!sec)
          continue;
        int &priority = priorities[sec];
        priority = std::min(priority, firstPriority + int(sym.nameIndex));
      }
  };
  addSymbols(findGlobals(ctx, nameIndices));
  addSymbols(findLocals(ctx, nameIndices));
  warnAboutMissingSymbols(ctx, isFound);
}

// --shuffle-sections

namespace {
// The sections in the order of lld's ctx.inputSections, which decides the result for a seed.
class Shuffler {
public:
  Shuffler(Ctx &ctx) : ctx(ctx) {}
  void run(Priorities &priorities);

private:
  struct Candidate {
    // Null for lld's second .got.plt section.
    const Sec *sec;
    string_view name;
  };

  void addSection(const ObjFile &file, u32 secIndex, string_view name);
  void addInputSections();
  void addSyntheticSections();
  void shuffle(const GlobPattern &pattern, u32 seed);
  size_t positionOf(const Sec *sec) const;

  Ctx &ctx;
  std::vector<Candidate> candidates;
  // lld has a .got.plt for ifuncs that follows the other one. Here they are one section.
  bool hasIfuncGotPlt = false;
};
} // namespace

// lld shuffles neither .eh_frame nor mergeable sections, but dead sections count, unless --gdb-index removes them.
void Shuffler::addSection(const ObjFile &file, u32 secIndex, string_view name) {
  if (secIndex < firstSec)
    return;
  const u8 state = file.state[secIndex].load(relaxed);
  if (state & Discarded || (ctx.arg.gdbIndex && !(state & Live)))
    return;
  const Sec &sec = file.secs[secIndex];
  if (sec.flags & (SEh | SPieces) || sec.osec == OStripped)
    return;
  candidates.push_back({&sec, name});
}

void Shuffler::addInputSections() {
  for (const ObjFile *file : ctx.liveObjs) {
    // Only the files of the linker have no section headers.
    if (!file->shdrs) {
      for (u32 i = firstSec; i < file->numSecs; ++i)
        addSection(*file, i, file->names[i]);
      continue;
    }
    for (u32 h = 1; h < file->numShdrs; ++h)
      addSection(*file, file->secIdx[h], file->shstrtab + file->shdrs[h].name);
  }
}

void Shuffler::addSyntheticSections() {
  const ObjFile &file = *ctx.synFile;
  hasIfuncGotPlt = ctx.numGotPlt && ctx.ifuncs.size;
  for (u32 i = firstSec; i < file.numSecs; ++i) {
    if (!(file.state[i].load(relaxed) & Live))
      continue;
    addSection(file, i, file.names[i]);
    if (hasIfuncGotPlt && i == firstSec + SynGotPlt)
      candidates.push_back({nullptr, file.names[i]});
  }
}

// Changes the order of the sections that match, among their positions.
void Shuffler::shuffle(const GlobPattern &pattern, u32 seed) {
  std::vector<Candidate> matched;
  for (const Candidate &candidate : candidates)
    if (pattern.match(candidate.name))
      matched.push_back(candidate);

  if (seed == UINT32_MAX) {
    // -1 reverses the order, which finds bugs in static initialization reliably.
    std::reverse(matched.begin(), matched.end());
  } else {
    // This is llvm::shuffle, as the result of std::shuffle depends on the library. The seed 0 means a random one.
    std::mt19937 random(seed ? seed : std::random_device()());
    for (size_t i = 0; i + 1 < matched.size(); ++i) {
      const size_t remaining = matched.size() - i;
      std::swap(matched[i], matched[i + random() % remaining]);
    }
  }

  size_t next = 0;
  for (Candidate &candidate : candidates)
    if (pattern.match(candidate.name))
      candidate = matched[next++];
}

size_t Shuffler::positionOf(const Sec *sec) const {
  auto it = std::find_if(candidates.begin(), candidates.end(), [&](const Candidate &c) { return c.sec == sec; });
  return it - candidates.begin();
}

// lld: maybeShuffle
void Shuffler::run(Priorities &priorities) {
  addInputSections();
  addSyntheticSections();
  for (const auto &[pattern, seed] : ctx.arg.shuffleSections)
    shuffle(pattern, seed);
  if (hasIfuncGotPlt && positionOf(nullptr) < positionOf(&synSec(ctx, SynGotPlt)))
    unsupported(ctx, "a --shuffle-sections seed that puts the .got.plt entries of ifuncs first");

  // The priorities so far are negative, so these sections follow.
  int priority = 0;
  for (const Candidate &candidate : candidates)
    if (priorities.try_emplace(candidate.sec, priority).second)
      ++priority;
}

// Sorting the input section descriptions

// Sorts the sections of a description by priority. Those without one follow. If the code is so long that branches need
// thunks, half of them come before, so that more of them reach the ordered ones. (lld: sortISDBySectionOrder)
static void sortDescription(Ctx &ctx, InputDesc &desc, const Priorities &priorities, bool isCode) {
  std::vector<std::pair<RunRef, int>> ordered;
  std::vector<RunRef> unordered;
  u64 size = 0;
  u64 unorderedSize = 0;
  for (const RunRef &run : desc.sections) {
    const Sec &sec = run.file->secs[run.first];
    size += sec.size;
    auto it = priorities.find(&sec);
    if (it == priorities.end() || sec.flags & SPieces) {
      unordered.push_back(run);
      unorderedSize += sec.size;
    } else {
      ordered.push_back({run, it->second});
    }
  }

  // As in lld, this is not stable. Several sections can have a priority if files have local symbols of one name.
  std::sort(ordered.begin(), ordered.end(), [](const auto &a, const auto &b) { return a.second < b.second; });

  auto middle = unordered.begin();
  if (isCode && !ordered.empty() && ctx.arch->thunkSpacing && size >= ctx.arch->thunkSpacing)
    for (u64 end = 0; middle != unordered.end(); ++middle) {
      end += middle->file->secs[middle->first].size;
      if (end > unorderedSize / 2)
        break;
    }

  desc.sections.assign(unordered.begin(), middle);
  for (const auto &[run, priority] : ordered)
    desc.sections.push_back(run);
  desc.sections.insert(desc.sections.end(), middle, unordered.end());
}

void yauld::sortSections(Ctx &ctx) {
  Priorities priorities;
  if (!ctx.calls.empty()) {
    if (ctx.arg.callGraphSort == Config::Hfsort)
      ClusterSort(ctx).run(priorities);
    else
      sortByLocality(ctx, priorities);
  }
  if (!ctx.symbolOrder.empty())
    sortBySymbols(ctx, priorities);
  if (!ctx.arg.shuffleSections.empty())
    Shuffler(ctx).run(priorities);
  if (priorities.empty())
    return;

  parallelFor(ctx, ctx.outs.size(), [&](size_t i) {
    OutSec &out = ctx.outs[i];
    // The order of the parts of these functions matters.
    if (out.name == ".init" || out.name == ".fini")
      return;
    const bool isCode = out.flags & SHF_EXECINSTR;
    forEachOf<InputDesc>(out.desc->commands, [&](InputDesc &desc) { sortDescription(ctx, desc, priorities, isCode); });
  });
}
