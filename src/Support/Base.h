//===- Base.h - Types and small functions for all files ---------*- C++ -*-===//

#pragma once

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <string_view>
#include <type_traits>
#include <vector>

#if defined(__has_feature)
#if __has_feature(address_sanitizer)
#define YAULD_ASAN 1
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
inline void prefetch(const void *p) { __builtin_prefetch(p); }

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
