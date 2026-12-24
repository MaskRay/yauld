// Types, arena, thread pool, diagnostics.
#pragma once
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <elf.h>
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

template <class T> T read(const void *p) {
  T v;
  memcpy(&v, p, sizeof v);
  return v;
}
template <class T> void write(void *p, std::type_identity_t<T> v) { memcpy(p, &v, sizeof v); }
inline u64 alignTo(u64 v, u64 a) { return (v + a - 1) & -a; }
inline u64 divCeil(u64 v, u64 d) { return (v + d - 1) / d; }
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
static_assert(sizeof(Ehdr) == 64 && sizeof(Shdr) == 64 && sizeof(Phdr) == 56 && sizeof(ElfSym) == 24 &&
              sizeof(Rela) == 24);

// Memory is never freed and starts out as zeros. Like malloc() this is state of the process, not of a link.
void arenaInit();
u64 freeHugeBlocks();
void *arenaSlow(size_t size);
struct ArenaChunk {
  char *p, *end;
};
extern thread_local ArenaChunk arenaChunk;

inline void *arenaAlloc(size_t size) {
  size = alignTo(size, 8);
#ifdef YAULD_ASAN
  constexpr size_t gap = 16;
#else
  constexpr size_t gap = 0;
#endif
  ArenaChunk &c = arenaChunk;
  if (unlikely(size + gap > size_t(c.end - c.p)))
    return arenaSlow(size);
  void *p = c.p;
  c.p += size + gap;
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
inline string_view save(string_view s) {
  char *p = alloc<char>(s.size() + 1);
  memcpy(p, s.data(), s.size());
  return {p, s.size()};
}

template <class T> struct Vec {
  T *p = nullptr;
  u32 n = 0, cap = 0;
  void reserve(u32 c) {
    if (c <= cap)
      return;
    T *q = alloc<T>(c);
    if (n)
      memcpy((void *)q, p, n * sizeof(T));
    p = q;
    cap = c;
  }
  void push(const T &v) {
    if (unlikely(n == cap))
      reserve(cap ? cap * 2 : 16);
    p[n++] = v;
  }
  T *begin() const { return p; }
  T *end() const { return p + n; }
  T &operator[](size_t i) const { return p[i]; }
  T &back() const { return p[n - 1]; }
  T pop() { return p[--n]; }
};

constexpr int maxThreads = 256;
extern thread_local int threadId; // 0: the main thread
struct alignas(64) ThreadPool {
  int numThreads = 1;
  // Starts threads - 1 workers.
  void start(Ctx &ctx, int threads);
  // Runs f(arg) on the main thread and on every worker that shows up before the main thread is done with it.
  void run(void (*f)(void *), void *arg);

private:
  static void *work(void *arg);
  void (*fn)(void *) = nullptr;
  void *fnArg = nullptr;
  // Epoch in the high half; whether threads may join the job (bit 31) and how many have in the low half.
  atomic<u64> state{0};
  atomic<u32> numSleeping{0};
  static constexpr u64 joinable = 1u << 31;
  u32 *epochWord() { return (u32 *)&state + 1; }
};

template <class T> struct alignas(64) PerThread {
  struct alignas(64) Slot {
    T v{};
  } slots[maxThreads];
  T &operator*() { return slots[threadId].v; }
  template <class F> void each(F &&f) {
    for (Slot &s : slots)
      f(s.v);
  }
};

// Waits for another thread, which may not be running if there are more threads than CPUs.
template <class F> void spinUntil(F &&done) {
  for (u32 n = 0; !done(); ++n)
    if (n < 2000)
      _mm_pause();
    else
      sched_yield();
}

struct Mutex {
  atomic<u32> v{0};
  void lock() {
    while (v.exchange(1, acquire))
      spinUntil([&] { return !v.load(relaxed); });
  }
  void unlock() { v.store(0, release); }
};

// The order of messages from parallel code.
struct DiagKey {
  u64 major, minor = 0;
  auto operator<=>(const DiagKey &) const = default;
};
// Diagnostics. fatal() ends the link. diag() collects errors of parallel loops, which checkErrors() prints in the order
// of their keys.
struct ErrorHandler {
  bool color = false, fatalWarnings = false, suppressWarnings = false;
  bool vsDiagnostics = false; // print the location of an error in the source as Visual Studio wants it
  bool noinhibitExec = false; // errorOrWarn() and diag() warn
  bool separate = false;      // the last message had several lines: a blank line follows it
  u64 count = 0, limit = 20;  // of errors; limit 0: none
  string program = "yauld";   // the name in messages
  string tempFile;            // removed if the link fails
  Mutex mutex;
  struct Diag {
    DiagKey key;
    string msg;
    bool isWarning;
    auto operator<=>(const Diag &) const = default;
  };
  std::vector<Diag> diags; // if they are errors, a heap of the first limit + 1
  atomic<bool> dying{false};
};
[[noreturn]] void fatal(Ctx &ctx, const string &msg);
void error(Ctx &ctx, const string &msg); // checkErrors() or fatal() ends the link
[[noreturn]] void unsupported(Ctx &ctx, const string &what);
void warn(Ctx &ctx, const string &msg);
void errorOrWarn(Ctx &ctx, const string &msg);
void fatalOrWarn(Ctx &ctx, const string &msg); // from any thread
// The message of an error that ends the link although lld goes on with --noinhibit-exec.
string withoutRecovery(Ctx &ctx, const string &msg);
// From any thread; an error is a warning with --noinhibit-exec unless it is `always` one.
void diag(Ctx &ctx, DiagKey key, const string &msg, bool isWarning = false, bool always = false);
bool isWanted(Ctx &ctx, DiagKey key); // whether diag() would keep the message
void reportDiags(Ctx &ctx);           // prints them
void checkErrors(Ctx &ctx);           // prints them, and exits if there was any error
// Changes a mapped input file, to go on after an error.
void makeWritable(const void *p, size_t size);
template <class T> void overwrite(const void *at, T v) {
  makeWritable(at, sizeof(T));
  memcpy((void *)at, &v, sizeof(T));
}
inline void setFlag(atomic<bool> &flag) { // of all threads
  if (!flag.load(relaxed))
    flag.store(true, relaxed);
}
string hex(u64 v);
bool isCIdentifier(string_view s);
std::vector<string_view> splitLines(string_view s);
// The order in which an llvm::DenseMap iterates over keys with these hashes that were inserted in this order
std::vector<u32> denseMapOrder(const std::vector<u32> &hashes);
bool toInteger(const string &s, u64 &v, int base = 0); // all of s, which starts with a digit
inline string str(string_view s) { return string(s); }
} // namespace yauld
