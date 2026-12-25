//===- Base.h ---------------------------------------------------*- C++ -*-===//

// Types, memory, the thread pool and diagnostics: what does not depend on the data model of Link.h.

#pragma once

#include "llvm/BinaryFormat/ELF.h"
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <emmintrin.h>
#include <new>
#include <sched.h>
#include <string>
#include <string_view>
#include <type_traits>
#include <vector>

#if defined(__has_feature)
#if __has_feature(address_sanitizer)
#define YAULD_ASAN 1
#include <sanitizer/asan_interface.h>
#endif
#if __has_feature(thread_sanitizer)
#define YAULD_TSAN 1
#endif
#endif

namespace yauld {
using namespace llvm::ELF;
using u8 = uint8_t;
using u16 = uint16_t;
using u32 = uint32_t;
using u64 = uint64_t;
using i32 = int32_t;
using i8 = int8_t;
using i64 = int64_t;
using std::atomic;
using std::string;
using std::string_view;

struct Arch;
struct Ctx;

constexpr auto relaxed = std::memory_order_relaxed;
constexpr auto acquire = std::memory_order_acquire;
constexpr auto release = std::memory_order_release;

#define likely(x) __builtin_expect(!!(x), 1)
#define unlikely(x) __builtin_expect(!!(x), 0)

// Unaligned accesses
template <class T> T read(const void *p) {
  T value;
  memcpy(&value, p, sizeof value);
  return value;
}
template <class T> void write(void *p, std::type_identity_t<T> value) { memcpy(p, &value, sizeof value); }

// align: a power of two
inline u64 alignTo(u64 value, u64 align) { return (value + align - 1) & -align; }
inline u64 divCeil(u64 value, u64 divisor) { return (value + divisor - 1) / divisor; }
inline void prefetch(const void *p) { _mm_prefetch((const char *)p, _MM_HINT_T0); }

// ELF structures as they are in a file: unaligned.
struct [[gnu::packed]] Ehdr {
  u8 ident[16];
  u16 type, machine;
  u32 version;
  u64 entry, phoff, shoff;
  u32 flags;
  u16 ehsize, phentsize, phnum, shentsize, shnum, shstrndx;
};
struct [[gnu::packed]] Shdr {
  u32 name, type;
  u64 flags, addr, offset, size;
  u32 link, info;
  u64 addralign, entsize;
};
struct [[gnu::packed]] Phdr {
  u32 type, flags;
  u64 offset, vaddr, paddr, filesz, memsz, align;
};
struct [[gnu::packed]] ElfSym {
  u32 name;
  u8 info, other;
  u16 shndx;
  u64 value, size;
  u8 type() const { return info & 15; }
  u8 binding() const { return info >> 4; }
};
struct [[gnu::packed]] Rela {
  u64 offset;
  u32 type, sym;
  i64 addend;
};
// llvm/BinaryFormat/ELF.h has all other Elf64_* structures.
struct Elf64_Verdef {
  u16 vd_version, vd_flags, vd_ndx, vd_cnt;
  u32 vd_hash, vd_aux, vd_next;
};
struct Elf64_Verdaux {
  u32 vda_name, vda_next;
};
struct Elf64_Verneed {
  u16 vn_version, vn_cnt;
  u32 vn_file, vn_aux, vn_next;
};
struct Elf64_Vernaux {
  u32 vna_hash;
  u16 vna_flags, vna_other;
  u32 vna_name, vna_next;
};
static_assert(sizeof(Ehdr) == 64 && sizeof(Shdr) == 64 && sizeof(Phdr) == 56 && sizeof(ElfSym) == 24 &&
              sizeof(Rela) == 24);

// Memory. It is never freed and starts out as zeros. Like malloc() this is state of the process, not of a link.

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

// Threads

constexpr int maxThreads = 256;
extern thread_local int threadId; // 0: the main thread

struct alignas(64) ThreadPool {
  int numThreads = 1;
  // Starts threads - 1 workers.
  void start(Ctx &ctx, int threads);
  // Runs newFn(arg) on the main thread and on every worker that shows up before the main thread is done with it.
  void run(void (*newFn)(void *), void *arg);

private:
  static void *work(void *arg);
  void createWorkers(Ctx &ctx);

  // The current job
  void (*fn)(void *) = nullptr;
  void *fnArg = nullptr;
  // The high half is the epoch, the number of the job. The low half has the flag `joinable`, which says whether threads
  // may join the job, and the number of those that have.
  atomic<u64> state{0};
  // Workers that wait on a futex, for the epoch to change
  atomic<u32> numSleeping{0};
  static constexpr u64 joinable = 1u << 31;
  u32 *epochWord() { return (u32 *)&state + 1; }
};

// A value for each thread
template <class T> struct alignas(64) PerThread {
  struct alignas(64) Slot {
    T value{};
  } slots[maxThreads];
  T &operator*() { return slots[threadId].value; }
  template <class F> void each(F &&fn) {
    for (Slot &slot : slots)
      fn(slot.value);
  }
};

// Appends the lists of all threads to `to`.
template <class T> void gather(PerThread<Vec<T>> &from, Vec<T> &to) {
  from.each([&](Vec<T> &list) {
    to.reserve(to.size + list.size);
    for (T &element : list)
      to.push(element);
  });
}

// Waits for another thread, which may not be running if there are more threads than CPUs.
template <class F> void spinUntil(F &&isDone) {
  constexpr u32 maxSpins = 2000;
  for (u32 i = 0; !isDone(); ++i) {
    if (i < maxSpins)
      _mm_pause();
    else
      sched_yield();
  }
}

struct Mutex {
  atomic<u32> isLocked{0};
  void lock() {
    while (isLocked.exchange(1, acquire))
      spinUntil([&] { return !isLocked.load(relaxed); });
  }
  void unlock() { isLocked.store(0, release); }
};

// Diagnostics

// The order of messages from parallel code.
struct DiagKey {
  u64 major, minor = 0;
  auto operator<=>(const DiagKey &) const = default;
};
struct ErrorHandler {
  // Options
  bool color = false;
  bool fatalWarnings = false;
  bool suppressWarnings = false;
  bool vsDiagnostics = false; // print the location of an error in the source as Visual Studio wants it
  bool noinhibitExec = false; // errorOrWarn() and diag() warn
  bool verbose = false;       // log() prints
  u64 limit = 20;             // the number of errors to print, or 0: all
  string program = "yauld";   // the name in messages

  u64 count = 0;         // of errors
  bool separate = false; // the last message had several lines: a blank line follows it
  string tempFile;       // removed if the link fails
  Mutex mutex;
  struct Diag {
    DiagKey key;
    string msg;
    bool isWarning;
    auto operator<=>(const Diag &) const = default;
  };
  // What diag() has collected. If they are errors, a heap of the first limit + 1
  std::vector<Diag> diags;
  atomic<bool> dying{false}; // a thread is in fatal()
};

// Prints an error and ends the link. It may be called from any thread.
[[noreturn]] void fatal(Ctx &ctx, const string &msg);
[[noreturn]] void unsupported(Ctx &ctx, const string &what);
// Prints an error. checkErrors() or fatal() ends the link later.
void error(Ctx &ctx, const string &msg);
void warn(Ctx &ctx, const string &msg);
// Prints a message for --verbose.
void log(Ctx &ctx, const string &msg);
void errorOrWarn(Ctx &ctx, const string &msg);
// Ends the link or, with --noinhibit-exec, prints a warning. It may be called from any thread.
void fatalOrWarn(Ctx &ctx, const string &msg);
// Returns the message of an error that ends the link although lld goes on with --noinhibit-exec.
string withoutRecovery(Ctx &ctx, const string &msg);
// Collects a message of a parallel loop. reportDiags() and checkErrors() print them in the order of their keys. An
// error is a warning with --noinhibit-exec unless it is `always` one.
void diag(Ctx &ctx, DiagKey key, const string &msg, bool isWarning = false, bool always = false);
// Whether diag() would keep the message.
bool isWanted(Ctx &ctx, DiagKey key);
void reportDiags(Ctx &ctx);
// Like reportDiags(), but exits if there has been any error.
void checkErrors(Ctx &ctx);

// Changes a mapped input file, to go on after an error.
void makeWritable(const void *p, size_t size);
template <class T> void overwrite(const void *at, T value) {
  makeWritable(at, sizeof(T));
  memcpy((void *)at, &value, sizeof(T));
}

// Sets a flag that all threads set. Most calls only read it, which leaves the cache line shared.
inline void setFlag(atomic<bool> &flag) {
  if (!flag.load(relaxed))
    flag.store(true, relaxed);
}

inline string str(string_view s) { return string(s); }
string hex(u64 value);
bool isCIdentifier(string_view s);
// Parses all of s, which starts with a digit. base 0: as in C
bool toInteger(const string &s, u64 &value, int base = 0);
std::vector<string_view> splitLines(string_view s);
// Returns the order in which an llvm::DenseMap iterates over keys with these hashes that were inserted in this order.
std::vector<u32> denseMapOrder(const std::vector<u32> &hashes);
} // namespace yauld
