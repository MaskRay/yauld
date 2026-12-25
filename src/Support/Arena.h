//===- Arena.h - Memory that is never freed ---------------------*- C++ -*-===//

#pragma once
#include "Base.h"
#include <new>

#ifdef YAULD_ASAN
#include <sanitizer/asan_interface.h>
#endif

namespace yauld {
// It starts out as zeros. Like malloc() this is state of the process, not of a link.

// The part of the arena that a thread allocates from
struct ArenaChunk {
  char *pos;
  char *end;
};
extern thread_local ArenaChunk arenaChunk;

void arenaInit();
// Allocates memory that does not fit into the chunk of this thread.
void *arenaSlow(size_t size);
u64 freeHugeBlocks();

inline void *arenaAlloc(size_t size) {
  size = alignTo(size, 8);
#ifdef YAULD_ASAN
  // Poisoned bytes between allocations
  constexpr size_t gap = 16;
#else
  constexpr size_t gap = 0;
#endif
  ArenaChunk &chunk = arenaChunk;
  if (unlikely(size + gap > size_t(chunk.end - chunk.pos)))
    return arenaSlow(size);
  void *p = chunk.pos;
  chunk.pos += size + gap;
#ifdef YAULD_ASAN
  __asan_unpoison_memory_region(p, size);
#endif
  return p;
}

template <class T> T *alloc(size_t n = 1) {
  static_assert(alignof(T) <= 8 && std::is_trivially_destructible_v<T>);
  return (T *)arenaAlloc(n * sizeof(T));
}

// An array of untouched zero pages, sized by a bound rather than by its use.
template <class T> T *allocBound(size_t n) { return (T *)arenaSlow(alignTo(n * sizeof(T), 4096)); }

// Copies a string to memory that is never freed. A null byte follows it.
inline string_view save(string_view s) {
  char *p = alloc<char>(s.size() + 1);
  memcpy(p, s.data(), s.size());
  return {p, s.size()};
}

// A vector of trivially copyable elements in the arena
template <class T> struct Vec {
  T *data = nullptr;
  u32 size = 0;
  u32 capacity = 0;

  void reserve(u32 newCapacity) {
    if (newCapacity <= capacity)
      return;
    T *newData = alloc<T>(newCapacity);
    if (size)
      memcpy((void *)newData, data, size * sizeof(T));
    data = newData;
    capacity = newCapacity;
  }
  void push(const T &value) {
    if (unlikely(size == capacity))
      reserve(capacity ? capacity * 2 : 16);
    data[size++] = value;
  }
  T pop() { return data[--size]; }

  T *begin() const { return data; }
  T *end() const { return data + size; }
  T &operator[](size_t i) const { return data[i]; }
  T &back() const { return data[size - 1]; }
};
} // namespace yauld
