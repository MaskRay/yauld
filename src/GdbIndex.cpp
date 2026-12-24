//===- GdbIndex.cpp - --gdb-index -----------------------------------------===//

// .gdb_index tells gdb which units have a name or an address. The names come from .debug_gnu_pubnames and
// .debug_gnu_pubtypes, which are then not in the output. (lld: GdbIndexSection; gdb's manual: "Index Section Format")
//
// The names of each file are sorted by shard once, so that a task reads only those of its shard.

#include "DWARF.h"
#include "Layout.h"
#include "MarkLive.h"
#include <algorithm>
#include <bit>

using namespace yauld;
using namespace yauld::dwarf;

// As in lld, because the order of the symbols depends on it. The high bits of the hash select the shard.
constexpr u32 numShards = 32;

// Sizes in the output
constexpr u32 headerSize = 24;
constexpr u32 unitSize = 16;  // offset, length
constexpr u32 rangeSize = 20; // begin, end, index of the unit
constexpr u32 bucketSize = 8; // offsets of the name and of the list of units in the constant pool

namespace {
// An entry of .debug_gnu_pubnames or .debug_gnu_pubtypes
struct PubName {
  const char *name;
  u32 hash;
  // The kind of symbol is in the upper byte.
  u32 unitIndex;
  // The index in IndexShard::symbols
  u32 symbol;
};

// All entries with one name
struct Symbol {
  const char *name;
  u32 hash;
  u32 nameSize;
  u32 numUnits;
  // Offsets in the parts of the constant pool that belong to the shard
  u32 unitsOff;
  u32 nameOff;
};

// A file with .debug_info
struct IndexedFile {
  ObjFile *file;
  const Sec *info = nullptr;
  std::vector<CuEntry> units = {};
  std::vector<AddressEntry> ranges = {};
  // Sorted by shard. The names of shard i are [shardStart[i], shardStart[i + 1]).
  std::vector<PubName> names = {};
  u32 shardStart[numShards + 1] = {};
  // The messages of the DWARF reader, and then those of the linker
  Diags diags = {};
  std::vector<string> warnings = {};
  // The number of units and ranges in the files before this one
  u32 firstUnit = 0;
  u32 firstRange = 0;
};

struct IndexShard {
  std::vector<Symbol> symbols;
  // The constant pool has the lists of units of all shards, and then their names.
  u64 unitsOff = 0;
  u64 unitsSize = 0;
  u64 nameOff = 0;
  u64 nameSize = 0;
};
} // namespace

struct yauld::GdbIndex {
  std::vector<IndexedFile> files;
  IndexShard shards[numShards];
  u32 numUnits = 0;
  u32 numRanges = 0;
  u64 numSymbols = 0;
  u64 poolSize = 0;

  // At most 75% of the hash table is in use.
  u64 numBuckets() const { return std::max<u64>(std::bit_floor(numSymbols * 4 / 3) * 2, 1024); }
  u64 rangesOff() const { return headerSize + u64(numUnits) * unitSize; }
  u64 tableOff() const { return rangesOff() + u64(numRanges) * rangeSize; }
  u64 poolOff() const { return tableOff() + numBuckets() * bucketSize; }

  u32 numRangeTasks() const { return std::min<size_t>(files.size(), 16); }

  void createSymbols(u32 shardIndex);
  void writeTables(Ctx &ctx, u8 *buf) const;
  void writePool(Ctx &ctx, u8 *buf, u32 shardIndex) const;
  void writeRanges(Ctx &ctx, u8 *buf, u32 rangeTask) const;
};

// lld: computeGdbHash
static u32 computeHash(string_view name) {
  u32 hash = 0;
  // As in lld, bytes above 0x7f are negative.
  for (signed char c : name) {
    if (c >= 'A' && c <= 'Z')
      c += 'a' - 'A';
    hash = hash * 67 + c - 113;
  }
  return hash;
}

static u32 shardOf(u32 hash) { return hash >> (32 - std::countr_zero(numShards)); }

// Reads the units, ranges and names of a file. Needs nothing from other files.
static void readFile(Ctx &ctx, IndexedFile &indexed) {
  const ObjFile &file = *indexed.file;
  DWARFObject object(ctx, file);
  DWARFContext dwarf(object, indexed.diags);
  indexed.info = object.infoSection.sec;
  indexed.units = readCuList(dwarf);

  auto warnAt = [&](const Sec *sec, const string &msg) { indexed.warnings.push_back(file.place(sec) + ": " + msg); };
  if (Error e = readAddressAreas(dwarf, indexed.ranges))
    warnAt(indexed.info, e.msg);
  std::erase_if(indexed.ranges, [&](const AddressEntry &range) {
    const u32 secIndex = range.sectionIndex < file.numShdrs ? file.secIdx[range.sectionIndex] : noSec;
    return secIndex < firstSec || !(file.state[secIndex].load(relaxed) & Live);
  });

  std::vector<PubTableEntry> entries;
  for (const DWARFSection *section : {&object.gnuPubnamesSection, &object.gnuPubtypesSection}) {
    Diags problems;
    parsePubTable({object, *section, 8}, entries, problems);
    for (const Diag &problem : problems)
      warnAt(section->sec, problem.msg);
  }

  // Sort them by shard. Within a shard, they stay in the order of the input.
  for (PubTableEntry &entry : entries) {
    entry.Hash = computeHash(entry.Name);
    ++indexed.shardStart[shardOf(entry.Hash) + 1];
  }
  for (u32 i = 0; i < numShards; ++i)
    indexed.shardStart[i + 1] += indexed.shardStart[i];
  u32 next[numShards];
  std::copy_n(indexed.shardStart, numShards, next);
  indexed.names.resize(entries.size());
  for (const PubTableEntry &entry : entries) {
    const auto unit = std::partition_point(indexed.units.begin(), indexed.units.end(),
                                           [&](const CuEntry &unit) { return unit.cuOffset < entry.CuOffset; });
    const u32 unitIndex = u32(entry.Descriptor) << 24 | u32(unit - indexed.units.begin());
    indexed.names[next[shardOf(entry.Hash)]++] = {entry.Name.data(), entry.Hash, unitIndex, 0};
  }
}

// Makes one symbol of equal names. (lld: createSymbols)
void GdbIndex::createSymbols(u32 shardIndex) {
  IndexShard &shard = shards[shardIndex];
  u64 numNames = 0;
  for (const IndexedFile &file : files)
    numNames += file.shardStart[shardIndex + 1] - file.shardStart[shardIndex];

  // A hash table with linear probing: 1 + the index of a symbol, or 0
  std::vector<u32> table(std::bit_ceil(numNames * 2 + 1));
  const u32 mask = table.size() - 1;
  for (IndexedFile &file : files)
    for (u32 i = file.shardStart[shardIndex]; i < file.shardStart[shardIndex + 1]; ++i) {
      PubName &name = file.names[i];
      name.unitIndex += file.firstUnit;

      auto isSame = [&](const Symbol &symbol) { return symbol.hash == name.hash && !strcmp(symbol.name, name.name); };
      u32 slot = name.hash & mask;
      while (table[slot] && !isSame(shard.symbols[table[slot] - 1]))
        slot = (slot + 1) & mask;
      if (!table[slot]) {
        shard.symbols.push_back({name.name, name.hash, u32(strlen(name.name)), 0, 0, 0});
        table[slot] = shard.symbols.size();
      }
      name.symbol = table[slot] - 1;
      ++shard.symbols[name.symbol].numUnits;
    }

  for (Symbol &symbol : shard.symbols) {
    symbol.unitsOff = shard.unitsSize;
    symbol.nameOff = shard.nameSize;
    // The list of units starts with their number.
    shard.unitsSize += (u64(symbol.numUnits) + 1) * 4;
    shard.nameSize += symbol.nameSize + 1;
  }
}

// lld: GdbIndexSection::create
void yauld::createGdbIndex(Ctx &ctx) {
  ctx.gdbIndex = new GdbIndex;
  GdbIndex &index = *ctx.gdbIndex;
  for (const FoundSection &found : findSections(ctx, {".debug_info", ".debug_gnu_pubnames", ".debug_gnu_pubtypes"})) {
    const bool isInfo = found.nameIndex == 0;
    if (!isInfo) {
      // The section is only of use for this index.
      dropSection(found);
      continue;
    }
    if (index.files.empty() || index.files.back().file != found.file)
      index.files.push_back({.file = found.file});
  }

  parallelFor(ctx, index.files.size(), [&](size_t i) { readFile(ctx, index.files[i]); });
  for (const IndexedFile &file : index.files) {
    // lld leaves these to the default handlers of DWARFContext, which print them.
    for (const Diag &problem : file.diags) {
      const char *severity = problem.kind == Diag::RecoverableError ? "error" : "warning";
      for (string_view line : splitLines(problem.msg))
        fprintf(stderr, "%s: %s\n", severity, str(line).c_str());
    }
    for (const string &warning : file.warnings)
      warn(ctx, warning);
  }

  for (IndexedFile &file : index.files) {
    file.firstUnit = index.numUnits;
    file.firstRange = index.numRanges;
    index.numUnits += file.units.size();
    index.numRanges += file.ranges.size();
  }
  parallelFor(ctx, numShards, [&](size_t i) { index.createSymbols(i); });

  for (IndexShard &shard : index.shards) {
    index.numSymbols += shard.symbols.size();
    shard.unitsOff = index.poolSize;
    index.poolSize += shard.unitsSize;
  }
  for (IndexShard &shard : index.shards) {
    shard.nameOff = index.poolSize;
    index.poolSize += shard.nameSize;
  }
  if (index.poolSize > UINT32_MAX)
    error(ctx, "--gdb-index: constant pool size (" + std::to_string(index.poolSize) + ") exceeds UINT32_MAX");
}

u64 yauld::sizeOfGdbIndex(Ctx &ctx) {
  const GdbIndex *index = ctx.gdbIndex;
  return index && !index->files.empty() ? index->poolOff() + index->poolSize : 0;
}

// Prepares part of the output file, which may have old contents, and fills it with zeros.
static void clear(Ctx &ctx, u8 *at, u64 size) {
  ctx.out.prepare(at - ctx.out.buf, size);
  memset(at, 0, size);
}

// Writes the header, the units and the hash table.
void GdbIndex::writeTables(Ctx &ctx, u8 *buf) const {
  constexpr u32 version = 7;
  ctx.out.prepare(buf - ctx.out.buf, rangesOff());
  // The list of type units is empty: it starts where the ranges do.
  const u32 header[] = {version, headerSize, u32(rangesOff()), u32(rangesOff()), u32(tableOff()), u32(poolOff())};
  static_assert(sizeof header == headerSize);
  memcpy(buf, header, sizeof header);

  u8 *at = buf + headerSize;
  for (const IndexedFile &file : files)
    for (const CuEntry &unit : file.units) {
      write<u64>(at, offsetOf(ctx, *file.info) + unit.cuOffset);
      write<u64>(at + 8, unit.cuLength);
      at += unitSize;
    }

  u8 *table = buf + tableOff();
  clear(ctx, table, numBuckets() * bucketSize);
  const u32 mask = numBuckets() - 1;
  for (const IndexShard &shard : shards)
    for (const Symbol &symbol : shard.symbols) {
      const u32 step = ((symbol.hash * 17) & mask) | 1;
      u32 i = symbol.hash & mask;
      // No name has the offset 0: the lists of units come first.
      while (read<u32>(table + u64(i) * bucketSize))
        i = (i + step) & mask;
      u8 *bucket = table + u64(i) * bucketSize;
      write<u32>(bucket, shard.nameOff + symbol.nameOff);
      write<u32>(bucket + 4, shard.unitsOff + symbol.unitsOff);
    }
}

// Writes what is in the constant pool of a shard.
void GdbIndex::writePool(Ctx &ctx, u8 *buf, u32 shardIndex) const {
  const IndexShard &shard = shards[shardIndex];
  u8 *names = buf + poolOff() + shard.nameOff;
  ctx.out.prepare(names - ctx.out.buf, shard.nameSize);
  for (const Symbol &symbol : shard.symbols)
    memcpy(names + symbol.nameOff, symbol.name, symbol.nameSize + 1);

  u8 *units = buf + poolOff() + shard.unitsOff;
  clear(ctx, units, shard.unitsSize);
  for (const IndexedFile &file : files)
    for (u32 i = file.shardStart[shardIndex]; i < file.shardStart[shardIndex + 1]; ++i) {
      const PubName &name = file.names[i];
      u8 *list = units + shard.symbols[name.symbol].unitsOff;
      const u32 numUnits = read<u32>(list) + 1;
      write<u32>(list, numUnits);
      write<u32>(list + 4 * u64(numUnits), name.unitIndex);
    }
}

// Writes the ranges of some of the files.
void GdbIndex::writeRanges(Ctx &ctx, u8 *buf, u32 rangeTask) const {
  const u32 begin = files.size() * rangeTask / numRangeTasks();
  const u32 end = files.size() * (rangeTask + 1) / numRangeTasks();
  for (u32 i = begin; i < end; ++i) {
    const IndexedFile &indexed = files[i];
    const ObjFile &file = *indexed.file;
    u8 *at = buf + rangesOff() + u64(indexed.firstRange) * rangeSize;
    ctx.out.prepare(at - ctx.out.buf, indexed.ranges.size() * rangeSize);
    for (const AddressEntry &range : indexed.ranges) {
      const u32 secIndex = file.secIdx[range.sectionIndex];
      const Sec &sec = file.secs[secIndex];
      // SECTIONS may have discarded the section since.
      const bool isLive = file.state[secIndex].load(relaxed) & Live;
      const u64 va = isLive ? ctx.outs[ctx.outOfClass[sec.osec]].addr + offsetOf(ctx, sec) : 0;
      write<u64>(at, va + range.lowAddress);
      write<u64>(at + 8, va + range.highAddress);
      write<u32>(at + 16, range.cuIndex + indexed.firstUnit);
      at += rangeSize;
    }
  }
}

// Task 0 writes the tables. Then there is one for each shard, and those for the ranges.
u32 yauld::numGdbIndexTasks(Ctx &ctx) { return 1 + numShards + ctx.gdbIndex->numRangeTasks(); }

void yauld::writeGdbIndex(Ctx &ctx, u8 *buf, u32 task) {
  const GdbIndex &index = *ctx.gdbIndex;
  if (task == 0)
    index.writeTables(ctx, buf);
  else if (task <= numShards)
    index.writePool(ctx, buf, task - 1);
  else
    index.writeRanges(ctx, buf, task - 1 - numShards);
}
