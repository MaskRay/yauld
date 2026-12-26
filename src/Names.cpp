//===- Names.cpp - Names of symbols and output sections -------------------===//

// Symbols are numbered by a hash table that all threads insert into without locks. A bucket is a linked list of ids,
// and new ones are inserted at its head. Names of output sections, which are few, are numbered under a lock.

#define XXH_INLINE_ALL
#include "Names.h"
#include <llvm/Demangle/Demangle.h>
#include <span>
#include <xxhash.h>

using namespace yauld;

// Names of output sections

u32 yauld::numClasses(Ctx &ctx) { return ctx.classNames.size(); }
string_view yauld::className(Ctx &ctx, u32 cls) { return ctx.classNames[cls]; }

void yauld::addKnownClasses(Ctx &ctx) {
  // In the order of OutClass
  static constexpr string_view names[] = {
      ".text",       ".rodata",        ".data.rel.ro",
      ".data",       ".bss",           ".bss.rel.ro",
      ".tbss",       ".tdata",         ".init_array",
      ".fini_array", ".preinit_array", ".gcc_except_table",
      ".eh_frame",   ".comment",       {}, // OStripped
      ".init",       ".fini",          ".ctors",
      ".dtors",
  };
  static_assert(std::size(names) == numKnownClasses);
  for (string_view name : names) {
    if (!name.empty())
      ctx.classOf[name] = ctx.classNames.size();
    ctx.classNames.push_back(name);
  }
}

u32 yauld::internClass(Ctx &ctx, string_view name) {
  const auto [cached, isNew] = (*ctx.classCache).try_emplace(name);
  if (isNew) {
    ctx.classMutex.lock();
    const auto [it, isNewClass] = ctx.classOf.try_emplace(name, ctx.classNames.size());
    if (isNewClass)
      newClass(ctx, name);
    cached->second = it->second;
    ctx.classMutex.unlock();
  }
  return cached->second;
}

u32 yauld::newClass(Ctx &ctx, string_view name) {
  constexpr u32 maxClasses = 1 << 24; // see Sec::osec
  ctx.classNames.push_back(name);
  if (ctx.classNames.size() > maxClasses)
    unsupported(ctx, "an output file with more than 16777216 sections");
  return ctx.classNames.size() - 1;
}

// Names of symbols

static const char *nameOf(const SymKey &key) { return (const char *)(key.name << 16 >> 16); }
static u32 tagOf(const SymKey &key) { return key.name >> 48; }
static u32 tagOf(u64 hash) { return hash >> 48; }
static atomic<u32> &bucketOf(Ctx &ctx, u64 hash) { return ctx.symBuckets[hash & ctx.symBucketMask]; }

static u32 newId(Ctx &ctx) {
  Ctx::IdRange &ids = *ctx.freeSymIds;
  if (ids.next == ids.end) {
    ids.next = ctx.nextSymId.fetch_add(symIdBatch, relaxed);
    ids.end = ids.next + symIdBatch;
    if (ids.end > ctx.symBound)
      fatal(ctx, "too many symbols");
  }
  return ids.next++;
}

// Searches a list from the id `first` up to the id `end`. Returns 0 if it does not have the name.
static u32 lookUp(Ctx &ctx, string_view name, u32 tag, u32 first, u32 end) {
  for (u32 id = first; id != end; id = ctx.symKeys[id].next.load(relaxed)) {
    const SymKey &key = ctx.symKeys[id];
    if (tagOf(key) == tag && key.len == name.size() && !memcmp(nameOf(key), name.data(), name.size()))
      return id;
  }
  return 0;
}

// Returns the id of a name, for which hash is that of intern().
static u32 internHashed(Ctx &ctx, string_view name, u64 hash) {
  atomic<u32> &bucket = bucketOf(ctx, hash);
  const u32 tag = tagOf(hash);
  u32 newSym = 0;
  u32 searched = 0; // the list from here on does not have the name
  u32 head = bucket.load(acquire);
  for (;;) {
    if (const u32 id = lookUp(ctx, name, tag, head, searched)) {
      // Another thread has inserted the name first. Give the id back.
      if (newSym)
        --(*ctx.freeSymIds).next;
      return id;
    }
    if (!newSym) {
      newSym = newId(ctx);
      ctx.symKeys[newSym].name = u64(tag) << 48 | u64(name.data());
      ctx.symKeys[newSym].len = name.size();
    }
    ctx.symKeys[newSym].next.store(head, relaxed);
    searched = head;
    if (bucket.compare_exchange_strong(head, newSym, release, acquire))
      return newSym;
  }
}

u32 yauld::intern(Ctx &ctx, string_view name) { return internHashed(ctx, name, XXH3_64bits(name.data(), name.size())); }

u32 yauld::findUnwrapped(Ctx &ctx, string_view name) {
  const u64 hash = XXH3_64bits(name.data(), name.size());
  return lookUp(ctx, name, tagOf(hash), bucketOf(ctx, hash).load(acquire), 0);
}

u32 yauld::findSymbol(Ctx &ctx, string_view name) {
  const u32 id = findUnwrapped(ctx, name);
  const auto it = ctx.redirected.find(id);
  return it == ctx.redirected.end() ? id : it->second;
}

void NameBatch::flush() {
  const std::span<Item> batch(items, numItems);
  for (Item &item : batch) {
    item.hash = XXH3_64bits(item.name, item.len);
    prefetch(&bucketOf(ctx, item.hash));
  }
  for (const Item &item : batch)
    prefetch(&ctx.symKeys[bucketOf(ctx, item.hash).load(acquire)]);
  for (const Item &item : batch) {
    const u32 id = bucketOf(ctx, item.hash).load(acquire);
    if (id && tagOf(ctx.symKeys[id]) == tagOf(item.hash))
      prefetch(nameOf(ctx.symKeys[id]));
  }
  for (const Item &item : batch)
    *item.out = internHashed(ctx, {item.name, item.len}, item.hash);
  numItems = 0;
}

string yauld::demangle(string_view name) { return llvm::demangle(name); }
string yauld::demangle(Ctx &ctx, string_view name) { return ctx.arg.demangle ? llvm::demangle(name) : str(name); }
