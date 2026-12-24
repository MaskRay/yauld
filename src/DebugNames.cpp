//===- DebugNames.cpp - --debug-names -------------------------------------===//

// Merges the .debug_names sections of the input, the name indexes of DWARF v5, into one. (lld: DebugNamesSection)
//
// mergeDebugNames() reads all indexes and makes one name of equal ones. The names and units are in other sections, so
// relocateDebugNames() finds their offsets when the addresses are known. Then writeDebugNames() writes the section.
//
// The names of each input index are sorted by shard once, so that a task reads only those of its shard.

#include "DJB.h"
#include "DWARF.h"
#include "Layout.h"
#include "MarkLive.h"
#include <algorithm>
#include <bit>
#include <unordered_map>

using namespace yauld;
using namespace yauld::dwarf;

using NameIndex = DWARFDebugNames::NameIndex;
using Header = DWARFDebugNames::Header;
using Abbrev = DWARFDebugNames::Abbrev;
using AttributeEncoding = DWARFDebugNames::AttributeEncoding;

// As in lld, because the order of the entries depends on it. The high bits of the hash select the shard.
constexpr u32 numShards = 32;

// The tasks that write the hash table and the tables of names
constexpr u32 numTableTasks = 16;

// The size of the header without the augmentation string
constexpr u32 fixedHeaderSize = 36;

namespace {
// The value of an attribute
struct Value {
  u32 value;
  u8 size;
};

struct Name;

// An entry of a name. The values follow it in memory; the unit is the last one, as in the output.
struct Entry {
  const Abbrev *abbrev;
  // In the input section. From mergeNames() on, relative to the first entry of `owner`.
  u32 offset;
  u32 numValues;
  // The offset of the entry of the enclosing DIE in the input section, or 0
  u64 parentOffset;
  Entry *parent;
  // The next entry of the same name
  Entry *next;
  Name *owner;

  Value *values() { return reinterpret_cast<Value *>(this + 1); }
  Value &unit() { return values()[numValues - 1]; }
};

struct Name {
  const char *name;
  u32 hash;
  // In the .debug_str of the output
  u32 stringOffset;
  // Relative to the entries of the shard
  u32 entryOffset;
  // A linked list
  Entry *first;
  Entry *last;

  void append(Entry *begin, Entry *end) {
    if (first)
      last->next = begin;
    else
      first = begin;
    last = end;
  }
};

// One of the name indexes in an input section, which usually has only one
struct InputIndex {
  Header header;
  // Offsets of the tables in the input section
  u64 unitsBase = 0;
  u64 stringOffsetsBase = 0;
  // The position in InputFile::unitOffsets
  u32 firstUnit = 0;
  u32 numUnits = 0;
  // After an error, the names from this one on are empty.
  u32 numNamesRead = 0;
  std::vector<Name> names;
  // Indices of the names, sorted by shard. Those of shard i are [shardStart[i], shardStart[i + 1]).
  std::vector<u32> byShard;
  u32 shardStart[numShards + 1] = {};
};

struct InputFile {
  ObjFile *file;
  // .debug_names
  const Sec *sec = nullptr;
  // The number of units in the files before this one
  u32 firstUnit = 0;
  std::vector<NameIndex> parsed = {};
  std::vector<InputIndex> indexes = {};
  // In the .debug_info of the output
  std::vector<u32> unitOffsets = {};
};
} // namespace

struct yauld::DebugNames {
  std::vector<InputFile> files;
  // As in lld, files[i] takes the relocations of sections[i], also if a file has more than one section.
  std::vector<std::pair<ObjFile *, const Sec *>> sections;

  Header header = {};
  // The attributes of the abbreviations of the output. abbrevs[i] has the code i + 1.
  std::vector<std::vector<AttributeEncoding>> abbrevs;
  string abbrevTable;
  // The names of the output
  std::vector<Name *> names[numShards];
  // The offset of the entries of each shard in the entry pool
  u32 poolOff[numShards];
  // The bucket of each name, in the order of `names`
  std::vector<u32> bucketOf;
  // For each bucket, the number of names in the buckets before it
  std::vector<u32> bucketStart;
  u64 size = 0;

  DWARFDebugNames::DWARFDebugNamesOffsets offsets() const {
    return findDebugNamesOffsets(fixedHeaderSize + header.AugmentationStringSize, header);
  }
  // The offset of the first entry of the name in the entry pool
  u32 entryOffsetOf(const Name &name) const;

  void readFile(Ctx &ctx, u32 fileIndex);
  void readNames(Ctx &ctx, u32 fileIndex, const DWARFDataExtractor &data, string_view strings);
  void mergeHeaders(Ctx &ctx);
  void mergeAbbrevs();
  u32 mergeNames(u32 shard);
  void assignBuckets(Ctx &ctx);

  void writeHeader(Ctx &ctx, u8 *buf) const;
  void writeEntries(Ctx &ctx, u8 *buf, u32 shard) const;
  void writeNameTables(Ctx &ctx, u8 *buf, u32 tableTask) const;
};

static u32 shardOf(u32 hash) { return hash >> (32 - std::countr_zero(numShards)); }

u32 DebugNames::entryOffsetOf(const Name &name) const { return poolOff[shardOf(name.hash)] + name.entryOffset; }

static void appendULEB(string &s, u32 value) {
  for (; value >= 0x80; value >>= 7)
    s += char(value | 0x80);
  s += char(value);
}

static u32 sizeOfULEB(u32 value) { return (std::bit_width(value | 1) + 6) / 7; }

// Returns the size of a unit index in the output. The forms of the input, often DW_FORM_data1, may be too small.
// (lld: getMergedCuSize)
static u8 unitIndexSize(u32 numUnits) {
  if (numUnits > UINT16_MAX)
    return 4;
  return numUnits > UINT8_MAX ? 2 : 1;
}

// llvm::dwarf::getDebugNamesBucketCount
static u32 numBucketsFor(u32 numNames) {
  if (numNames > 1024)
    return numNames / 4;
  if (numNames > 16)
    return numNames / 2;
  return std::max<u32>(numNames, 1);
}

// Returns the size of a value in one of the forms that lld knows, otherwise 0.
static u8 sizeOfForm(Form form) {
  switch (form) {
  case DW_FORM_data1:
  case DW_FORM_ref1:
    return 1;
  case DW_FORM_data2:
  case DW_FORM_ref2:
    return 2;
  case DW_FORM_data4:
  case DW_FORM_ref4:
    return 4;
  default:
    return 0;
  }
}

// Reading

// Returns null and sets `error` if the entry is malformed. (lld: readEntry)
static Entry *readEntry(u64 &offset, const NameIndex &index, const DWARFDataExtractor &data, string &error) {
  const u32 start = offset;
  DataError err;
  const u64 code = data.getULEB128(&offset, &err);
  if (err) {
    error = "invalid abbrev code: " + err.message();
    return nullptr;
  }
  if (code > UINT32_MAX) {
    error = "abbrev code too large for DWARF32: " + std::to_string(code);
    return nullptr;
  }
  const auto it = index.AbbrevOfCode.find(code);
  if (it == index.AbbrevOfCode.end()) {
    error = "abbrev code not found in abbrev table: " + std::to_string(code);
    return nullptr;
  }

  const Abbrev &abbrev = index.Abbrevs[it->second];
  // The abbreviation may have no unit, but the output has one.
  const size_t maxValues = abbrev.Attributes.size() + 1;
  auto *entry = static_cast<Entry *>(arenaAlloc(sizeof(Entry) + maxValues * sizeof(Value)));
  entry->abbrev = &abbrev;
  entry->offset = start;

  // As in lld, an attribute without a value of its own repeats the previous one.
  Value value = {};
  Value unit = {};
  for (AttributeEncoding attribute : abbrev.Attributes) {
    const u8 size = sizeOfForm(attribute.Form);
    const bool isParent = attribute.Index == DW_IDX_parent;
    if (isParent && attribute.Form != DW_FORM_ref4 && attribute.Form != DW_FORM_flag_present) {
      error = "invalid form for DW_IDX_parent";
      return nullptr;
    }
    if (!isParent && !size) {
      error = "unrecognized form encoding " + std::to_string(attribute.Form) + " in abbrev table";
      return nullptr;
    }

    if (size)
      value = {u32(data.getUnsigned(&offset, size, &err)), size};
    if (isParent && size)
      entry->parentOffset = index.Offsets.EntriesBase + value.value;
    if (err) {
      error = "error while reading attributes: " + err.message();
      return nullptr;
    }
    if (attribute.Index == DW_IDX_compile_unit)
      unit = value;
    else if (attribute.Form != DW_FORM_flag_present)
      entry->values()[entry->numValues++] = value;
  }
  entry->values()[entry->numValues++] = unit;
  return entry;
}

// lld: readOffsets and readEntries
void DebugNames::readNames(Ctx &ctx, u32 fileIndex, const DWARFDataExtractor &data, string_view strings) {
  InputFile &input = files[fileIndex];
  // readFile() has reported at most one error before.
  u32 numErrors = 1;
  auto fail = [&](const string &msg) {
    diag(ctx, {fileIndex, numErrors++}, input.file->place(input.sec) + ": " + msg);
  };
  const string_view section = data.getData();
  for (const NameIndex &parsed : input.parsed) {
    InputIndex &index = input.indexes.emplace_back();
    index.header = parsed.Hdr;
    if (parsed.Hdr.Format != DWARF32)
      return fail("found DWARF64, which is currently unsupported");
    if (parsed.Hdr.Version != 5)
      return fail("unsupported version: " + std::to_string(parsed.Hdr.Version));
    if (parsed.Offsets.EntriesBase > section.size())
      return fail("entry pool start is beyond end of section");
    index.unitsBase = parsed.Offsets.CUsBase;
    index.stringOffsetsBase = parsed.Offsets.StringOffsetsBase;
    index.firstUnit = input.unitOffsets.size();
    index.numUnits = parsed.Hdr.CompUnitCount;
    input.unitOffsets.resize(index.firstUnit + index.numUnits);
    index.names.resize(parsed.Hdr.NameCount);

    std::unordered_map<u32, Entry *> entryAt; // by offset
    for (u32 i = 0; i < index.names.size(); ++i) {
      Name &name = index.names[i];
      index.numNamesRead = i + 1;
      u64 at = index.stringOffsetsBase + u64(i) * 4;
      const u64 begin = data.getRelocatedValue(4, &at);
      const size_t end = strings.find('\0', begin);
      const string_view text = end == strings.npos ? string_view() : strings.substr(begin, end - begin);
      name.name = text.data();
      name.hash = caseFoldingDjbHash(text);

      // An abbreviation code of 0 ends the entries of the name.
      const u64 entryOffset = read<u32>(section.data() + parsed.Offsets.EntryOffsetsBase + u64(i) * 4);
      u64 offset = parsed.Offsets.EntriesBase + entryOffset;
      while (offset < section.size() && section[offset]) {
        string error;
        Entry *entry = readEntry(offset, parsed, data, error);
        if (!entry)
          return fail(error);
        name.append(entry, entry);
        entryAt[entry->offset] = entry;
      }
      if (offset >= section.size())
        fail("index entry is out of bounds");
    }

    for (Name &name : index.names)
      for (Entry *entry = name.first; entry; entry = entry->next) {
        const auto it = entryAt.find(entry->parentOffset);
        if (entry->parentOffset && it != entryAt.end())
          entry->parent = it->second;
      }
  }
}

void DebugNames::readFile(Ctx &ctx, u32 fileIndex) {
  InputFile &input = files[fileIndex];
  DWARFObject object(ctx, *input.file);
  input.sec = object.namesSection.sec;
  const DWARFDataExtractor data(object, object.namesSection, 8);
  if (Error e = DWARFDebugNames::extract(data, input.parsed))
    diag(ctx, {fileIndex}, input.file->place(input.sec) + ": " + e.msg);
  readNames(ctx, fileIndex, data, object.strSection);

  for (InputIndex &index : input.indexes) {
    // Sort the names by shard. Within a shard, they stay in the order of the input.
    for (Name &name : index.names) {
      if (!name.name)
        name.name = "";
      ++index.shardStart[shardOf(name.hash) + 1];
    }
    for (u32 i = 0; i < numShards; ++i)
      index.shardStart[i + 1] += index.shardStart[i];
    u32 next[numShards];
    std::copy_n(index.shardStart, numShards, next);
    index.byShard.resize(index.names.size());
    for (u32 i = 0; i < index.names.size(); ++i)
      index.byShard[next[shardOf(index.names[i].hash)]++] = i;
  }
}

// Merging

// lld: computeHdrAndAbbrevTable
void DebugNames::mergeHeaders(Ctx &ctx) {
  header.Format = DWARF32;
  header.Version = 5;
  u32 numUnits = 0;
  for (InputFile &input : files) {
    input.firstUnit = numUnits;
    numUnits += input.unitOffsets.size();
    for (const InputIndex &index : input.indexes) {
      header.CompUnitCount += index.header.CompUnitCount;
      if (index.header.LocalTypeUnitCount || index.header.ForeignTypeUnitCount)
        warn(ctx, input.file->place(input.sec) + ": type units are not implemented");
      // If the augmentation strings differ, there is none.
      const bool isSame = header.AugmentationString == index.header.AugmentationString;
      if (&input == &files[0] || isSame) {
        header.AugmentationStringSize = index.header.AugmentationStringSize;
        header.AugmentationString = index.header.AugmentationString;
      } else {
        header.AugmentationStringSize = 0;
        header.AugmentationString = {};
      }
    }
  }
}

// Makes one abbreviation of those with the same tag and attributes, in which the unit becomes the last attribute.
void DebugNames::mergeAbbrevs() {
  Form unitForm = DW_FORM_data1;
  if (unitIndexSize(header.CompUnitCount) == 2)
    unitForm = DW_FORM_data2;
  else if (unitIndexSize(header.CompUnitCount) == 4)
    unitForm = DW_FORM_data4;

  // From the encoding without the code to the code in the output
  std::unordered_map<string, u32> codes;
  for (InputFile &input : files)
    for (NameIndex &parsed : input.parsed) {
      // lld iterates over a DenseMap from the codes, which decides about the codes in the output.
      std::vector<u32> hashes;
      for (const Abbrev &abbrev : parsed.Abbrevs)
        hashes.push_back(abbrev.Code * 37);
      for (u32 i : denseMapOrder(hashes)) {
        Abbrev &abbrev = parsed.Abbrevs[i];
        std::vector<AttributeEncoding> attributes;
        for (AttributeEncoding attribute : abbrev.Attributes)
          if (attribute.Index != DW_IDX_compile_unit)
            attributes.push_back(attribute);
        attributes.push_back({DW_IDX_compile_unit, unitForm});

        string encoding;
        appendULEB(encoding, abbrev.Tag);
        for (AttributeEncoding attribute : attributes) {
          appendULEB(encoding, attribute.Index);
          appendULEB(encoding, attribute.Form);
        }
        encoding.append(2, '\0');

        const u32 nextCode = abbrevs.size() + 1;
        const auto [it, isNew] = codes.try_emplace(encoding, nextCode);
        abbrev.MergedCode = it->second;
        if (isNew) {
          appendULEB(abbrevTable, nextCode);
          abbrevTable += encoding;
          abbrevs.push_back(std::move(attributes));
        }
      }
    }
  abbrevTable += '\0';
  header.AbbrevTableSize = abbrevTable.size();
}

// Makes one name of equal ones and returns the size of the entries. (lld: computeEntryPool)
u32 DebugNames::mergeNames(u32 shard) {
  u64 numNames = 0;
  for (const InputFile &input : files)
    for (const InputIndex &index : input.indexes)
      numNames += index.shardStart[shard + 1] - index.shardStart[shard];

  const u8 unitSize = unitIndexSize(header.CompUnitCount);
  // A hash table with linear probing
  std::vector<Name *> table(std::bit_ceil(numNames * 2 + 1));
  const u32 mask = table.size() - 1;
  for (InputFile &input : files)
    for (u32 i = 0; i < input.indexes.size(); ++i) {
      InputIndex &index = input.indexes[i];
      for (u32 k = index.shardStart[shard]; k < index.shardStart[shard + 1]; ++k) {
        Name &name = index.names[index.byShard[k]];
        auto isSame = [&](const Name &other) { return other.hash == name.hash && !strcmp(other.name, name.name); };
        u32 slot = name.hash & mask;
        while (table[slot] && !isSame(*table[slot]))
          slot = (slot + 1) & mask;
        const bool isNew = !table[slot];
        if (isNew) {
          table[slot] = &name;
          names[shard].push_back(&name);
        }

        Name &owner = *table[slot];
        for (Entry *entry = name.first; entry; entry = entry->next) {
          // As in lld, which adds the number of the index and not that of the units in the ones before it.
          entry->unit() = {entry->unit().value + input.firstUnit + i, unitSize};
          entry->owner = &owner;
          // Until the end of this function, entryOffset is the size of the entries so far.
          entry->offset = owner.entryOffset;
          owner.entryOffset += sizeOfULEB(entry->abbrev->MergedCode);
          for (u32 v = 0; v < entry->numValues; ++v)
            owner.entryOffset += entry->values()[v].size;
        }
        if (!isNew && name.first)
          owner.append(name.first, name.last);
      }
    }

  u32 poolSize = 0;
  for (Name *name : names[shard]) {
    // An abbreviation code of 0 ends the entries.
    const u32 entriesSize = name->entryOffset + 1;
    name->entryOffset = poolSize;
    poolSize += entriesSize;
  }
  return poolSize;
}

void DebugNames::assignBuckets(Ctx &ctx) {
  header.BucketCount = numBucketsFor(header.NameCount);
  bucketOf.resize(header.NameCount);
  bucketStart.resize(header.BucketCount + 1);
  u32 firstName[numShards];
  u32 numNames = 0;
  for (u32 i = 0; i < numShards; ++i) {
    firstName[i] = numNames;
    numNames += names[i].size();
  }

  // Count the names of each bucket, and then add up the numbers.
  parallelFor(ctx, numShards, [&](size_t shard) {
    u32 nameIndex = firstName[shard];
    for (const Name *name : names[shard]) {
      const u32 bucket = name->hash % header.BucketCount;
      bucketOf[nameIndex++] = bucket;
      std::atomic_ref(bucketStart[bucket + 1]).fetch_add(1, relaxed);
    }
  });
  for (u32 i = 0; i < header.BucketCount; ++i)
    bucketStart[i + 1] += bucketStart[i];
}

void yauld::mergeDebugNames(Ctx &ctx) {
  ctx.debugNames = new DebugNames;
  DebugNames &out = *ctx.debugNames;
  for (const FoundSection &found : findSections(ctx, {".debug_names"})) {
    const Sec *sec = &found.file->secs[found.secIndex];
    if (sec->flags & SAlloc)
      continue;
    dropSection(found);
    if (out.files.empty() || out.files.back().file != found.file)
      out.files.push_back({.file = found.file});
    out.sections.push_back({found.file, sec});
    // ld.lld crashes.
    if (ctx.arg.copyRelocs && sec->numRel)
      unsupported(ctx, "--debug-names with --emit-relocs");
  }
  if (out.files.empty())
    return;

  parallelFor(ctx, out.files.size(), [&](size_t i) { out.readFile(ctx, i); });
  reportDiags(ctx);
  out.mergeHeaders(ctx);
  out.mergeAbbrevs();

  u32 poolSizes[numShards];
  parallelFor(ctx, numShards, [&](size_t shard) { poolSizes[shard] = out.mergeNames(shard); });
  u32 poolSize = 0;
  for (u32 i = 0; i < numShards; ++i) {
    out.poolOff[i] = poolSize;
    poolSize += poolSizes[i];
    out.header.NameCount += out.names[i].size();
  }
  out.assignBuckets(ctx);
  out.size = out.offsets().EntriesBase + poolSize;
  out.header.UnitLength = out.size - sizeof(u32);
}

u64 yauld::sizeOfDebugNames(Ctx &ctx) { return ctx.debugNames ? ctx.debugNames->size : 0; }

// Finds the offsets of the units and names in the output. (lld: getNameRelocs)
void yauld::relocateDebugNames(Ctx &ctx) {
  DebugNames &out = *ctx.debugNames;
  parallelFor(ctx, out.files.size(), [&](size_t i) {
    InputFile &input = out.files[i];
    const auto [file, sec] = out.sections[i];
    for (const Rela &rel : std::span(file->rels(sec), sec->numRel)) {
      if (unlikely(rel.sym >= file->numSyms))
        failFile(ctx, *file, "invalid symbol index");
      const Target target = targetOf(ctx, *file, rel.sym);
      const bool isLocal = rel.sym < file->firstGlobal;
      const u64 symVA = isLocal ? file->localVA[rel.sym] : ctx.symVA[file->symId[rel.sym - file->firstGlobal]];
      const bool isDefined = !target.undef && (!target.id || kindOf(ctx, target.id) == KDefined);
      const u32 value = isDefined ? targetVA(ctx, *file, rel, symVA) : rel.addend;

      for (InputIndex &index : input.indexes) {
        const u64 unitOff = rel.offset - index.unitsBase;
        const u64 nameOff = rel.offset - index.stringOffsetsBase;
        if (unitOff < u64(index.numUnits) * 4 && unitOff % 4 == 0)
          input.unitOffsets[index.firstUnit + unitOff / 4] = value;
        else if (nameOff < u64(index.numNamesRead) * 4 && nameOff % 4 == 0)
          index.names[nameOff / 4].stringOffset = value;
      }
    }
  });
}

// Writing

// Writes the header, the offsets of the units and the abbreviations.
void DebugNames::writeHeader(Ctx &ctx, u8 *buf) const {
  const auto offs = offsets();
  const u32 fields[] = {
      u32(header.UnitLength),       header.Version,     header.CompUnitCount, header.LocalTypeUnitCount,
      header.ForeignTypeUnitCount,  header.BucketCount, header.NameCount,     header.AbbrevTableSize,
      header.AugmentationStringSize};
  static_assert(sizeof fields == fixedHeaderSize);
  ctx.out.prepare(buf - ctx.out.buf, offs.BucketsBase);
  memcpy(buf, fields, sizeof fields);
  header.AugmentationString.copy(reinterpret_cast<char *>(buf) + sizeof fields, string_view::npos);

  u8 *at = buf + offs.CUsBase;
  for (const InputFile &input : files)
    for (u32 unitOffset : input.unitOffsets) {
      write<u32>(at, unitOffset);
      at += 4;
    }

  at = buf + offs.EntriesBase - header.AbbrevTableSize;
  ctx.out.prepare(at - ctx.out.buf, header.AbbrevTableSize);
  memcpy(at, abbrevTable.data(), header.AbbrevTableSize);
}

// Writes the entries of the names of a shard.
void DebugNames::writeEntries(Ctx &ctx, u8 *buf, u32 shard) const {
  const u64 entriesBase = offsets().EntriesBase;
  const u64 poolEnd = shard + 1 < numShards ? poolOff[shard + 1] : size - entriesBase;
  u8 *at = buf + entriesBase + poolOff[shard];
  ctx.out.prepare(at - ctx.out.buf, poolEnd - poolOff[shard]);
  for (const Name *name : names[shard]) {
    for (Entry *entry = name->first; entry; entry = entry->next) {
      u32 code = entry->abbrev->MergedCode;
      const std::vector<AttributeEncoding> &attributes = abbrevs[code - 1];
      for (; code >= 0x80; code >>= 7)
        *at++ = code | 0x80;
      *at++ = code;

      for (u32 i = 0; i < entry->numValues; ++i) {
        Value value = entry->values()[i];
        const bool isParent = attributes[i].Index == DW_IDX_parent && attributes[i].Form == DW_FORM_ref4;
        if (isParent && entry->parent)
          value.value = entryOffsetOf(*entry->parent->owner) + entry->parent->offset;
        memcpy(at, &value.value, value.size);
        at += value.size;
      }
    }
    *at++ = 0;
  }
}

// Writes some of the buckets, and the hashes, string offsets and entry offsets of their names.
void DebugNames::writeNameTables(Ctx &ctx, u8 *buf, u32 tableTask) const {
  const auto offs = offsets();
  const u32 begin = u64(header.BucketCount) * tableTask / numTableTasks;
  const u32 end = u64(header.BucketCount) * (tableTask + 1) / numTableTasks;
  auto prepare = [&](u64 table, u64 first, u64 last) {
    ctx.out.prepare(buf + table + first * 4 - ctx.out.buf, (last - first) * 4);
  };
  prepare(offs.BucketsBase, begin, end);
  for (u64 table : {offs.HashesBase, offs.StringOffsetsBase, offs.EntryOffsetsBase})
    prepare(table, bucketStart[begin], bucketStart[end]);

  for (u32 i = begin; i < end; ++i) {
    // The indices of names start at 1.
    const bool isEmpty = bucketStart[i] == bucketStart[i + 1];
    write<u32>(buf + offs.BucketsBase + u64(i) * 4, isEmpty ? 0 : bucketStart[i] + 1);
  }

  std::vector<u32> next(bucketStart.begin() + begin, bucketStart.begin() + end);
  const u32 *bucket = bucketOf.data();
  for (const std::vector<Name *> &list : names)
    for (const Name *name : list) {
      const u32 i = *bucket++;
      if (i < begin || i >= end)
        continue;
      const u64 at = u64(next[i - begin]++) * 4;
      write<u32>(buf + offs.HashesBase + at, name->hash);
      write<u32>(buf + offs.StringOffsetsBase + at, name->stringOffset);
      write<u32>(buf + offs.EntryOffsetsBase + at, entryOffsetOf(*name));
    }
}

// Task 0 writes the header. Then there is one for the entries of each shard, and those for the tables of names.
u32 yauld::numDebugNamesTasks() { return 1 + numShards + numTableTasks; }

void yauld::writeDebugNames(Ctx &ctx, u8 *buf, u32 task) {
  const DebugNames &names = *ctx.debugNames;
  if (task == 0)
    names.writeHeader(ctx, buf);
  else if (task <= numShards)
    names.writeEntries(ctx, buf, task - 1);
  else
    names.writeNameTables(ctx, buf, task - 1 - numShards);
}
