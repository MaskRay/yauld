//===- DynamicSections.cpp - What the dynamic linker reads ----------------===//

// The order of .dynsym, symbol versions, hash tables, and .dynamic

#include "DynamicSections.h"
#include "Arch.h"
#include "DynRelocs.h"
#include "Layout.h"
#include "LinkerScript.h"
#include "Memtag.h"
#include "Names.h"
#include "OutputSections.h"
#include <algorithm>
#include <array>
#include <span>
#include <utility>

using namespace yauld;

// .dynsym and versions

namespace {
// A version that the output needs of a shared library
struct NeededVersion {
  u32 id = 0;         // in the output, or 0: it does not
  bool isWeak = true; // all references are
};
// By DsoFile::id and version index
using NeededVersions = std::vector<std::vector<NeededVersion>>;

// An entry of .gnu.version_r
struct Vernaux {
  u32 hash;
  u16 flags;
  u16 id;
  u32 name;
};
struct Verneed {
  u32 file; // offset in .dynstr
  std::vector<Vernaux> versions;
};
} // namespace

static u32 hashSysV(string_view s) {
  u32 hash = 0;
  for (char c : s) {
    hash = (hash << 4) + u8(c);
    hash ^= hash >> 24 & 0xf0;
  }
  return hash & 0x0fffffff;
}

namespace {
// A symbol in .gnu.hash
struct HashedSym {
  u32 hash;
  DynSym sym;
};
} // namespace

// Fills dynSyms and dynNames. The symbols in .gnu.hash follow the others. Returns them for buildGnuHash() to sort.
static Vec<HashedSym> addDynamicSymbols(Ctx &ctx, const FoundSymbols &found) {
  struct Place {
    u32 other;
    u32 hashed;
  };
  const u32 numChunks = found.dynamic.size();
  std::vector<Place> places(numChunks);
  Place end{};
  u64 nameEnd = ctx.dynstr.size();
  ctx.dynNames.reserve(numChunks);
  for (u32 i = 0; i < numChunks; ++i) {
    places[i] = end;
    ctx.dynNames.push({found.dynamic[i], u32(nameEnd), u32(found.dynamicNames[i])});
    end.hashed += found.numHashed[i];
    end.other += found.dynamic[i].size - found.numHashed[i];
    nameEnd += found.dynamicNames[i];
  }
  ctx.dynstr.gapPos = ctx.dynstr.data.size();
  ctx.dynstr.gapSize = nameEnd - ctx.dynstr.data.size();

  ctx.dynSyms.reserve(end.other + end.hashed);
  ctx.dynSyms.size = end.other + end.hashed;
  Vec<HashedSym> hashedSyms;
  hashedSyms.reserve(end.hashed);
  hashedSyms.size = end.hashed;
  parallelFor(ctx, numChunks, [&](size_t i) {
    auto [other, hashed] = places[i];
    u32 nameOff = ctx.dynNames[i].off;
    for (u32 id : found.dynamic[i]) {
      const string_view name = symName(ctx, id);
      const DynSym sym{id, nameOff};
      nameOff += name.size() + 1;
      if (!isInGnuHash(ctx, id)) {
        ctx.dynSyms[other++] = sym;
        continue;
      }
      u32 hash = 5381;
      for (char c : name)
        hash = hash * 33 + u8(c);
      ctx.dynSyms[end.other + hashed] = sym;
      hashedSyms[hashed++] = {hash, sym};
    }
  });
  return hashedSyms;
}

// Finds the versions of the symbols of shared libraries. lastVersion: the last identifier of a version so far
static NeededVersions findNeededVersions(Ctx &ctx, const FoundSymbols &found, u32 &lastVersion) {
  NeededVersions needed(ctx.dsos.size());
  for (const Vec<u32> &ids : found.shared)
    for (u32 id : ids) {
      const DsoFile &dso = dsoOf(ctx, id);
      const u32 versionIndex = dso.versionOf(ctx.symDef[id].sym) & versionMask;
      if (versionIndex == VER_NDX_GLOBAL)
        continue;
      needed[dso.id].resize(dso.verdefs.size);
      NeededVersion &version = needed[dso.id][versionIndex];
      if (!version.id)
        version.id = ++lastVersion;
      if (!(ctx.symState[id] & Weak))
        version.isWeak = false;
    }
  return needed;
}

// .gnu.version_d has the output itself and the versions with a name. (lld: VersionDefinitionSection)
static void createVerdef(Ctx &ctx) {
  const u32 numVersions = ctx.arg.versions.size() - 1;
  if (numVersions < 2 || !ctx.hasDynsym)
    return;
  ctx.verdef.reserve(verdefSize * numVersions);
  ctx.verdef.size = verdefSize * numVersions;
  for (u32 id = 1; id <= numVersions; ++id) {
    const bool isOutput = id == 1;
    string_view name = ctx.arg.versions[id].name;
    if (isOutput)
      name = ctx.arg.soname.empty() ? ctx.arg.output : ctx.arg.soname;
    Elf64_Verdef verdef{};
    verdef.vd_version = VER_DEF_CURRENT;
    verdef.vd_flags = isOutput ? VER_FLG_BASE : 0;
    verdef.vd_ndx = id;
    verdef.vd_cnt = 1;
    verdef.vd_hash = hashSysV(name);
    verdef.vd_aux = sizeof(Elf64_Verdef);
    verdef.vd_next = id < numVersions ? verdefSize : 0;
    u8 *entry = ctx.verdef.data + verdefSize * (id - 1);
    write<Elf64_Verdef>(ctx, entry, verdef);
    write<Elf64_Verdaux>(ctx, entry + sizeof(Elf64_Verdef), {ctx.dynstr.add(str(name)), 0});
  }
}

// Collects the versions of each shared library, and adds their names to .dynstr.
static std::vector<Verneed> collectVerneeds(Ctx &ctx, const NeededVersions &needed, u32 &lastVersion) {
  constexpr const char *relrVersion = "GLIBC_ABI_DT_RELR";
  std::vector<Verneed> verneeds;
  for (DsoFile *dso : ctx.liveDsos) {
    const std::vector<NeededVersion> &versions = needed[dso->id];
    if (versions.empty())
      continue;
    Verneed &verneed = verneeds.emplace_back();
    verneed.file = ctx.dynstr.add(str(dso->soname));
    const bool isLibc = dso->soname.starts_with("libc.so.");
    bool isGlibc2 = false;
    dso->vernaux = alloc<u32>(versions.size());
    for (u32 i = 0; i < versions.size(); ++i) {
      const auto [id, isWeak] = versions[i];
      if (!id)
        continue;
      const string_view name = dso->verdefs[i];
      dso->vernaux[i] = id;
      isGlibc2 |= isLibc && name.starts_with("GLIBC_2.");
      verneed.versions.push_back({hashSysV(name), u16(isWeak ? VER_FLG_WEAK : 0), u16(id), ctx.dynstr.add(name)});
    }
    // An older glibc, which does not know DT_RELR, is to reject the output.
    if (isGlibc2 && ctx.arg.relrGlibc) {
      const u16 id = ++lastVersion;
      verneed.versions.push_back({hashSysV(relrVersion), 0, id, ctx.dynstr.add(relrVersion)});
    }
  }
  return verneeds;
}

// .gnu.version_r has an Elf64_Verneed for each shared library, and then an Elf64_Vernaux for each version.
static void createVerneed(Ctx &ctx, const NeededVersions &needed, u32 &lastVersion) {
  const std::vector<Verneed> verneeds = collectVerneeds(ctx, needed, lastVersion);
  u32 size = 0;
  for (const Verneed &verneed : verneeds)
    size += sizeof(Elf64_Verneed) + sizeof(Elf64_Vernaux) * verneed.versions.size();
  ctx.verneed.reserve(size);
  ctx.verneed.size = size;
  ctx.numVerneed = verneeds.size();

  u8 *entry = ctx.verneed.data;
  u8 *auxEntry = entry + sizeof(Elf64_Verneed) * verneeds.size();
  for (const Verneed &verneed : verneeds) {
    Elf64_Verneed header{};
    header.vn_version = VER_NEED_CURRENT;
    header.vn_cnt = verneed.versions.size();
    header.vn_file = verneed.file;
    header.vn_aux = auxEntry - entry;
    header.vn_next = &verneed == &verneeds.back() ? 0 : sizeof(Elf64_Verneed);
    write<Elf64_Verneed>(ctx, entry, header);
    entry += sizeof(Elf64_Verneed);
    for (const Vernaux &version : verneed.versions) {
      const u32 next = &version == &verneed.versions.back() ? 0 : sizeof(Elf64_Vernaux);
      write<Elf64_Vernaux>(ctx, auxEntry, {version.hash, version.flags, version.id, version.name, next});
      auxEntry += sizeof(Elf64_Vernaux);
    }
  }
}

// Hash tables

// Whether a linker script discards .dynsym. The other dynamic sections stay.
static bool hasNoDynsym(Ctx &ctx) { return ctx.synFile->stateOf(&synSec(ctx, SynDynsym)) & Discarded; }

// lld: GnuHashTableSection. The symbols are sorted by bucket and follow the others in .dynsym. The table has a header,
// a Bloom filter, the index of the first symbol of each bucket, and the hashes, where the lowest bit marks the last one
// of a bucket.
template <class BloomWord> static void buildGnuHash(Ctx &ctx, const Vec<HashedSym> &syms) {
  constexpr u32 bloomBits = 8 * sizeof(BloomWord);
  constexpr u32 bloomUnits = sizeof(BloomWord) / sizeof(u32);
  constexpr u32 headerWords = 4;
  constexpr u32 bloomShift = 26;
  // As in lld, the table is empty if a script discards .dynsym.
  const bool isDiscarded = hasNoDynsym(ctx);
  const u32 numHashed = isDiscarded ? 0 : syms.size;
  const u32 numBuckets = isDiscarded ? 0 : std::max(numHashed / 4, 1u);

  // The size of the filter, in words of the target, is the next power of 2 from which each symbol has 12 bits.
  const u32 bloomSize = std::bit_ceil(numHashed * 12 / bloomBits + 1);
  const u32 firstHashed = ctx.dynSyms.size + 1 - numHashed;
  const u32 numWords = headerWords + bloomUnits * bloomSize + numBuckets + numHashed;
  ctx.gnuHash.reserve(numWords);
  ctx.gnuHash.size = numWords;
  u32 *header = ctx.gnuHash.data;
  auto *bloom = (atomic<BloomWord> *)(header + headerWords);
  u32 *buckets = header + headerWords + bloomUnits * bloomSize;
  u32 *hashes = buckets + numBuckets;
  header[0] = numBuckets;
  header[1] = firstHashed;
  header[2] = bloomSize;
  header[3] = bloomShift;

  // Sort by range of buckets. Within one, the symbols stay in their order.
  constexpr u32 numRanges = 64;
  const u32 bucketsPerRange = divCeil(numBuckets, numRanges);
  const u32 numChunks = divCeil(numHashed, symChunkSize);
  std::vector<std::array<u32, numRanges>> positions(numChunks);
  auto forEach = [&](size_t chunk, auto fn) {
    const u32 end = std::min(numHashed, u32(chunk + 1) * symChunkSize);
    for (u32 i = chunk * symChunkSize; i < end; ++i)
      fn(syms[i], positions[chunk][syms[i].hash % numBuckets / bucketsPerRange]);
  };
  parallelFor(ctx, numChunks, [&](size_t chunk) {
    forEach(chunk, [&](const HashedSym &sym, u32 &num) {
      ++num;
      const BloomWord bits = 1ull << sym.hash % bloomBits | 1ull << (sym.hash >> bloomShift) % bloomBits;
      bloom[sym.hash / bloomBits & (bloomSize - 1)].fetch_or(bits, relaxed);
    });
  });
  u32 rangeBegin[numRanges + 1];
  u32 pos = 0;
  for (u32 range = 0; range < numRanges; ++range) {
    rangeBegin[range] = pos;
    for (std::array<u32, numRanges> &position : positions)
      pos += std::exchange(position[range], pos);
  }
  rangeBegin[numRanges] = pos;
  HashedSym *byRange = alloc<HashedSym>(numHashed);
  parallelFor(ctx, numChunks,
              [&](size_t chunk) { forEach(chunk, [&](const HashedSym &sym, u32 &pos) { byRange[pos++] = sym; }); });

  // Sort by bucket.
  DynSym *sorted = ctx.dynSyms.end() - numHashed;
  parallelFor(ctx, numRanges, [&](size_t range) {
    const std::span inRange(byRange + rangeBegin[range], byRange + rangeBegin[range + 1]);
    // First the number of symbols, then the position of the next one
    std::vector<u32> next(bucketsPerRange);
    const u32 firstBucket = range * bucketsPerRange;
    for (const HashedSym &sym : inRange)
      ++next[sym.hash % numBuckets - firstBucket];
    u32 pos = rangeBegin[range];
    for (u32 i = 0; i < bucketsPerRange; ++i) {
      if (next[i])
        buckets[firstBucket + i] = firstHashed + pos;
      pos += std::exchange(next[i], pos);
    }
    for (const HashedSym &sym : inRange) {
      const u32 bucket = sym.hash % numBuckets - firstBucket;
      const u32 place = next[bucket]++;
      sorted[place] = sym.sym;
      hashes[place] = sym.hash & ~1u;
    }
    for (u32 i = 0; i < bucketsPerRange; ++i)
      if (firstBucket + i < numBuckets && buckets[firstBucket + i])
        hashes[next[i] - 1] |= 1;
  });
}

void yauld::writeGnuHash(Ctx &ctx, u8 *at) {
  const std::span<const u32> words(ctx.gnuHash.data, ctx.gnuHash.size);
  writeArray(ctx, at, words.data(), words.size());
  // The words of the Bloom filter have the size of an address.
  if (ctx.arch->elf.isBigEndian && ctx.arch->elf.word == 8)
    writeArray(ctx, at + 16, (const u64 *)&words[4], words[2]);
}

// .hash has the numbers of buckets and symbols, the first symbol of each bucket, and the next one for each symbol.
static void buildSysvHash(Ctx &ctx) {
  const u32 numSyms = ctx.dynSyms.size + 1;
  ctx.sysvHash.reserve(2 + 2 * numSyms);
  ctx.sysvHash.size = 2 + 2 * numSyms;
  ctx.sysvHash[0] = numSyms;
  ctx.sysvHash[1] = numSyms;
  u32 *buckets = ctx.sysvHash.data + 2;
  u32 *chains = buckets + numSyms;
  if (hasNoDynsym(ctx))
    return;
  for (u32 i = 1; i < numSyms; ++i) {
    u32 &bucket = buckets[hashSysV(symName(ctx, ctx.dynSyms[i - 1].id)) % numSyms];
    chains[i] = bucket;
    bucket = i;
  }
}

// Sets Slots::dynsym. The order of dynSyms is final now.
static void indexDynamicSymbols(Ctx &ctx) {
  // Without .dynsym, relocations have no symbols.
  if (hasNoDynsym(ctx))
    return;
  const u32 numSyms = ctx.dynSyms.size;
  const u32 firstNew = ctx.slots.size;
  ctx.slots.reserve(firstNew + numSyms);
  ctx.slots.size = firstNew + numSyms;
  parallelFor(
      ctx, numSyms,
      [&](size_t i) {
        u32 &index = ctx.slotsOfSym[ctx.dynSyms[i].id];
        ctx.slots[firstNew + i] = {};
        if (!index)
          index = firstNew + i;
        ctx.slots[index].dynsym = i + 1;
      },
      symChunkSize);
}

void yauld::layoutDynamicSymbols(Ctx &ctx, const FoundSymbols &found) {
  u32 lastVersion = ctx.arg.versions.size() - 1;
  const Vec<HashedSym> hashed = addDynamicSymbols(ctx, found);
  const NeededVersions needed = findNeededVersions(ctx, found, lastVersion);
  createVerdef(ctx);
  createVerneed(ctx, needed, lastVersion);
  if (ctx.hasDynsym && ctx.arg.gnuHash)
    ctx.arch->elf.word == 8 ? buildGnuHash<u64>(ctx, hashed) : buildGnuHash<u32>(ctx, hashed);
  if (ctx.hasDynsym && ctx.arg.sysvHash)
    buildSysvHash(ctx);
  indexDynamicSymbols(ctx);
}

// .dynamic

// lld: DynamicSection::computeContents
void yauld::computeDynamic(Ctx &ctx) {
  const Config &config = ctx.arg;
  ctx.dynamicEntries.size = 0;
  auto add = [&](i64 tag, u64 value) { ctx.dynamicEntries.push({tag, value}); };
  auto addString = [&](i64 tag, string_view s) { add(tag, ctx.dynstr.add(s)); };
  for (const string &name : config.filters)
    addString(DT_FILTER, name);
  for (const string &name : config.auxiliaries)
    addString(DT_AUXILIARY, name);
  if (!config.rpath.empty())
    addString(config.newDtags ? DT_RUNPATH : DT_RPATH, config.rpath);
  for (const DsoFile *dso : ctx.liveDsos)
    if (dso->needed.load(relaxed))
      addString(DT_NEEDED, dso->soname);
  if (!config.soname.empty())
    addString(DT_SONAME, config.soname);

  u32 flags = config.dtFlags;
  u32 flags1 = config.dtFlags1;
  if (config.symbolic == Config::All)
    flags |= DF_SYMBOLIC;
  if (config.zNow) {
    flags |= DF_BIND_NOW;
    flags1 |= DF_1_NOW;
  }
  if (!config.zText)
    flags |= DF_TEXTREL;
  if (config.pie)
    flags1 |= DF_1_PIE;
  if (flags)
    add(DT_FLAGS, flags);
  if (flags1)
    add(DT_FLAGS_1, flags1);
  // The dynamic linker writes DT_DEBUG.
  if (!config.shared && !config.zRodynamic)
    add(DT_DEBUG, 0);

  const bool isAArch64 = ctx.arch->machine == EM_AARCH64;
  const bool isRISCV = ctx.arch->machine == EM_RISCV;
  // Relocations. Returns false if there is no such section. One that SECTIONS discards counts.
  auto addRange = [&](Synthetic syn, i64 tag, i64 sizeTag, u64 extraSize) {
    const bool exists = synOut(ctx, syn) || ctx.syn[syn].discarded;
    // The size of packed relocations is not known at first, and is not 0 without any.
    const bool isPacked = syn == SynRelaDyn && config.androidPack;
    const bool isEmpty = isPacked ? !countDynRelocs(ctx) : !synSec(ctx, syn).size;
    if (!exists || isEmpty)
      return false;
    add(tag, synAddr(ctx, syn));
    add(sizeTag, synSec(ctx, syn).size + extraSize);
    return true;
  };
  const OutSec *relaDyn = synOut(ctx, SynRelaDyn);
  const bool sharesOutput = relaDyn && relaDyn == synOut(ctx, SynRelaPlt);
  const bool isRela = config.isRela;
  const i64 packedTag = isRela ? DT_ANDROID_RELA : DT_ANDROID_REL;
  const i64 packedSizeTag = isRela ? DT_ANDROID_RELASZ : DT_ANDROID_RELSZ;
  const i64 tag = isRela ? DT_RELA : DT_REL;
  const i64 sizeTag = isRela ? DT_RELASZ : DT_RELSZ;
  if (addRange(SynRelaDyn, config.androidPack ? packedTag : tag, config.androidPack ? packedSizeTag : sizeTag,
               sharesOutput ? synSec(ctx, SynRelaPlt).size : 0)) {
    add(isRela ? DT_RELAENT : DT_RELENT, dynRelSize(ctx));
    if (config.zCombreloc && ctx.relaCount && relaDyn && !config.androidPack)
      add(isRela ? DT_RELACOUNT : DT_RELCOUNT, ctx.relaCount);
  }
  if (ctx.hasRelr && synOut(ctx, SynRelrDyn)) {
    add(config.androidRelrTags ? DT_ANDROID_RELR : DT_RELR, synAddr(ctx, SynRelrDyn));
    add(config.androidRelrTags ? DT_ANDROID_RELRSZ : DT_RELRSZ, synSec(ctx, SynRelrDyn).size);
    add(config.androidRelrTags ? DT_ANDROID_RELRENT : DT_RELRENT, ctx.arch->elf.word);
  }
  if (addRange(SynRelaPlt, DT_JMPREL, DT_PLTRELSZ, 0)) {
    static_assert(int(STO_RISCV_VARIANT_CC) == int(STO_AARCH64_VARIANT_PCS));
    auto isVariantPcs = [&](u32 id) { return otherBits(ctx, id) & STO_AARCH64_VARIANT_PCS; };
    if ((isAArch64 || isRISCV) && std::any_of(ctx.pltSyms.begin(), ctx.pltSyms.end(), isVariantPcs))
      add(isRISCV ? DT_RISCV_VARIANT_CC : DT_AARCH64_VARIANT_PCS, 0);
    add(DT_PLTGOT, synAddr(ctx, SynGotPlt));
    add(DT_PLTREL, tag);
  }
  if (config.zMarkPlt && addRange(ctx.arch->pltSec ? SynPltSec : SynPlt, DT_X86_64_PLT, DT_X86_64_PLTSZ, 0))
    add(DT_X86_64_PLTENT, ctx.arch->pltEntrySize);
  if (isAArch64 && ctx.features & GNU_PROPERTY_AARCH64_FEATURE_1_BTI)
    add(DT_AARCH64_BTI_PLT, 0);
  if (config.zPacPlt)
    add(DT_AARCH64_PAC_PLT, 0);
  if (hasMemtag(ctx)) {
    add(DT_AARCH64_MEMTAG_MODE, config.memtagMode == NT_MEMTAG_LEVEL_ASYNC);
    add(DT_AARCH64_MEMTAG_HEAP, config.memtagHeap);
    add(DT_AARCH64_MEMTAG_STACK, config.memtagStack);
    addRange(SynMemtagGlobals, DT_AARCH64_MEMTAG_GLOBALS, DT_AARCH64_MEMTAG_GLOBALSSZ, 0);
  }

  add(DT_SYMTAB, synAddr(ctx, SynDynsym));
  add(DT_SYMENT, ctx.arch->elf.sym);
  add(DT_STRTAB, synAddr(ctx, SynDynstr));
  add(DT_STRSZ, synSec(ctx, SynDynstr).size);
  if (!config.zText)
    add(DT_TEXTREL, 0);
  if (synOut(ctx, SynGnuHash))
    add(DT_GNU_HASH, synAddr(ctx, SynGnuHash));
  if (synOut(ctx, SynHash))
    add(DT_HASH, synAddr(ctx, SynHash));

  auto addArray = [&](u32 cls, i64 tag, i64 sizeTag) {
    const OutSec *out = outOf(ctx, cls);
    // As in lld, an output section that SECTIONS describes counts even if it is removed.
    if (!out && !ctx.script->describedClasses.contains(cls))
      return;
    add(tag, out ? out->addr : 0);
    add(sizeTag, out ? out->size : 0);
  };
  addArray(OPreinitArray, DT_PREINIT_ARRAY, DT_PREINIT_ARRAYSZ);
  addArray(OInitArray, DT_INIT_ARRAY, DT_INIT_ARRAYSZ);
  addArray(OFiniArray, DT_FINI_ARRAY, DT_FINI_ARRAYSZ);
  auto addFunction = [&](const string &name, i64 tag) {
    const u32 id = findSymbol(ctx, name);
    if (id && kindOf(ctx, id) == KDefined)
      add(tag, addressOf(ctx.symVA[id]));
  };
  addFunction(config.init, DT_INIT);
  addFunction(config.fini, DT_FINI);

  if (synOut(ctx, SynVersym))
    add(DT_VERSYM, synAddr(ctx, SynVersym));
  if (const OutSec *verdef = synOut(ctx, SynVerdef)) {
    add(DT_VERDEF, synAddr(ctx, SynVerdef));
    add(DT_VERDEFNUM, verdef->info);
  }
  if (const OutSec *verneed = synOut(ctx, SynVerneed)) {
    add(DT_VERNEED, synAddr(ctx, SynVerneed));
    add(DT_VERNEEDNUM, verneed->info);
  }
  add(DT_NULL, 0);
}

void yauld::layoutDynamic(Ctx &ctx) {
  computeDynamic(ctx);
  resizeSynthetic(ctx, SynDynamic, 2 * ctx.arch->elf.word * u64(ctx.dynamicEntries.size));
}
