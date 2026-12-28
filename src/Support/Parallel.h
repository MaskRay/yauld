//===- Parallel.h - The thread pool -----------------------------*- C++ -*-===//

#pragma once
#include "Arena.h"
#include <emmintrin.h>
#include <sched.h>

namespace yauld {
constexpr int maxThreads = 256;
extern thread_local int threadId; // 0: the main thread

struct alignas(64) ThreadPool {
  int numThreads = 1;
  // Starts threads - 1 workers.
  void start(int threads);
  // Runs newFn(arg) on the main thread and on every worker that shows up before the main thread is done with it.
  void run(void (*newFn)(void *), void *arg);

private:
  static void *work(void *arg);
  void createWorkers();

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
  u32 size = to.size;
  from.each([&](Vec<T> &list) { size += list.size; });
  to.reserve(size);
  from.each([&](Vec<T> &list) {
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
} // namespace yauld
