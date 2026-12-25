//===- DenseMap.h - Hash tables ---------------------------------*- C++ -*-===//

// DenseMap and DenseSet search with linear probing and have at least 64 buckets, of which at most 3/4 are in use. The
// order of the entries is that of llvm::DenseMap, on which some output of lld depends. With pointers as keys, it
// differs between runs.
//
// Unlike with std::unordered_map, inserting and erasing move other entries: all references and iterators become
// invalid.

#pragma once

#include "Base.h"
#include <bit>
#include <new>
#include <utility>

namespace yauld {
// llvm::densemap::detail::mix, truncated
inline u32 mixBits(u64 x) {
  x *= 0xbf58476d1ce4e5b9;
  return x ^ x >> 31;
}

// The low bits choose the bucket. A struct as the key has a function hash().
template <class K> struct DenseHash {
  u32 operator()(const K &key) const {
    if constexpr (requires { key.hash(); })
      return key.hash();
    else if constexpr (std::is_pointer_v<K> || (std::is_unsigned_v<K> && sizeof(K) > sizeof(u32)))
      return mixBits(u64(key));
    else
      return u32(key) * 37;
  }
};
template <> struct DenseHash<string_view> {
  u32 operator()(string_view key) const;
};

template <class K, class V> class DenseMap {
public:
  struct Entry {
    K first;
    [[no_unique_address]] V second;
  };
  // Look-ups in a table of strings take a string_view.
  using Key = std::conditional_t<std::is_same_v<K, string>, string_view, K>;

private:
  template <class E> class Iterator {
  public:
    Iterator(const DenseMap &map, u32 bucket) : map(&map), entry(map.entries + bucket) {}
    E &operator*() const { return *entry; }
    E *operator->() const { return entry; }
    bool operator==(const Iterator &other) const { return entry == other.entry; }
    Iterator &operator++() {
      entry = map->entries + map->firstUsed(entry - map->entries + 1);
      return *this;
    }

  private:
    const DenseMap *map;
    E *entry;
  };

public:
  using iterator = Iterator<Entry>;
  using const_iterator = Iterator<const Entry>;

  DenseMap() = default;
  DenseMap(DenseMap &&other) noexcept { swap(other); }
  DenseMap &operator=(DenseMap other) noexcept {
    swap(other);
    return *this;
  }
  ~DenseMap() {
    if constexpr (!std::is_trivially_destructible_v<Entry>)
      for (Entry &entry : *this)
        entry.~Entry();
    ::operator delete(entries);
  }

  u32 size() const { return numEntries; }
  bool empty() const { return !numEntries; }
  iterator begin() { return {*this, firstUsed(0)}; }
  iterator end() { return {*this, numBuckets}; }
  const_iterator begin() const { return {*this, firstUsed(0)}; }
  const_iterator end() const { return {*this, numBuckets}; }

  iterator find(const Key &key) { return {*this, usedBucketOf(key)}; }
  const_iterator find(const Key &key) const { return {*this, usedBucketOf(key)}; }
  bool contains(const Key &key) const { return usedBucketOf(key) != numBuckets; }

  // Constructs the value from the arguments if the key is new, and returns whether it is.
  template <class... Args> std::pair<iterator, bool> try_emplace(const Key &key, Args &&...args) {
    u32 bucket = numBuckets ? bucketOf(key) : 0;
    if (numBuckets && isUsed(bucket))
      return {{*this, bucket}, false};
    if (unlikely(numEntries + 1 >= numBuckets / 4 * 3)) {
      grow();
      bucket = bucketOf(key);
    } else {
      invalidateReferences();
    }
    new (&entries[bucket]) Entry{K(key), V(std::forward<Args>(args)...)};
    setUsed(bucket);
    ++numEntries;
    return {{*this, bucket}, true};
  }
  V &operator[](const Key &key) { return try_emplace(key).first->second; }

  // Knuth, TAOCP volume 3, 6.4, algorithm R: moves later entries into the hole, so that searches do not end there.
  void erase(const Key &key) {
    u32 hole = usedBucketOf(key);
    if (hole == numBuckets)
      return;
    invalidateReferences();
    const u32 mask = numBuckets - 1;
    for (u32 bucket = (hole + 1) & mask; isUsed(bucket); bucket = (bucket + 1) & mask) {
      const u32 first = hashOf(entries[bucket].first); // where the search for the entry starts
      if (((hole - first) & mask) < ((bucket - first) & mask)) {
        entries[hole] = std::move(entries[bucket]);
        hole = bucket;
      }
    }
    entries[hole].~Entry();
    used[hole / 32] &= ~(1u << hole % 32);
    --numEntries;
  }

private:
  explicit DenseMap(u32 numBuckets) : numBuckets(numBuckets) {
    static_assert(alignof(Entry) <= __STDCPP_DEFAULT_NEW_ALIGNMENT__ && alignof(Entry) >= alignof(u32));
    const size_t usedSize = numBuckets / 8;
    entries = (Entry *)::operator new(sizeof(Entry) * numBuckets + usedSize);
    used = (u32 *)(entries + numBuckets);
    memset(used, 0, usedSize);
  }

  void swap(DenseMap &other) noexcept {
    std::swap(entries, other.entries);
    std::swap(used, other.used);
    std::swap(numEntries, other.numEntries);
    std::swap(numBuckets, other.numBuckets);
  }

  static u32 hashOf(const Key &key) { return DenseHash<Key>()(key); }
  bool isUsed(u32 bucket) const { return used[bucket / 32] >> bucket % 32 & 1; }
  void setUsed(u32 bucket) { used[bucket / 32] |= 1u << bucket % 32; }
  // Returns the first bucket in use that is not before this one, or numBuckets.
  u32 firstUsed(u32 bucket) const {
    for (; bucket < numBuckets; bucket = (bucket / 32 + 1) * 32)
      if (const u32 bits = used[bucket / 32] >> bucket % 32)
        return bucket + std::countr_zero(bits);
    return numBuckets;
  }

  // Returns the bucket with the key, or the free one at which the search for it ends.
  u32 bucketOf(const Key &key) const {
    const u32 mask = numBuckets - 1;
    u32 bucket = hashOf(key) & mask;
    while (isUsed(bucket) && !(entries[bucket].first == key))
      bucket = (bucket + 1) & mask;
    return bucket;
  }
  // Returns the bucket with the key, or numBuckets.
  u32 usedBucketOf(const Key &key) const {
    if (!numEntries)
      return numBuckets;
    const u32 bucket = bucketOf(key);
    return isUsed(bucket) ? bucket : numBuckets;
  }

  void place(u32 bucket, Entry &&entry) {
    new (&entries[bucket]) Entry(std::move(entry));
    setUsed(bucket);
  }

  [[gnu::noinline]] void grow() {
    DenseMap larger(std::max(numBuckets * 2, 64u));
    const u32 mask = larger.numBuckets - 1;
    for (Entry &entry : *this) {
      u32 bucket = hashOf(entry.first) & mask;
      while (larger.isUsed(bucket))
        bucket = (bucket + 1) & mask;
      larger.place(bucket, std::move(entry));
    }
    larger.numEntries = numEntries;
    swap(larger);
  }

  // Moves all but large tables, which would take long, so that AddressSanitizer finds uses of old references.
  void invalidateReferences() {
#ifdef YAULD_ASAN
    if (numBuckets > 4096)
      return;
    DenseMap copy(numBuckets);
    for (Entry &entry : *this)
      copy.place(&entry - entries, std::move(entry));
    copy.numEntries = numEntries;
    swap(copy);
#endif
  }

  Entry *entries = nullptr;
  u32 *used = nullptr; // a bit for each bucket
  u32 numEntries = 0;
  u32 numBuckets = 0; // 0 or a power of two
};

template <class K> class DenseSet {
  struct Empty {};
  DenseMap<K, Empty> map;

public:
  using Key = typename DenseMap<K, Empty>::Key;
  bool empty() const { return map.empty(); }
  bool contains(const Key &key) const { return map.contains(key); }
  // Returns whether the key is new.
  bool insert(const Key &key) { return map.try_emplace(key).second; }
};
} // namespace yauld
