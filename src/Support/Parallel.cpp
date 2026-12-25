//===- Parallel.cpp - The thread pool -------------------------------------===//

#include "Parallel.h"
#include <algorithm>
#include <linux/futex.h>
#include <pthread.h>
#include <sys/syscall.h>
#include <unistd.h>

using namespace yauld;

thread_local int yauld::threadId;

namespace {
struct WorkerArg {
  ThreadPool *pool;
  int id;
};
} // namespace

// The main function of a worker: waits for the next epoch, that is for the next job, and joins it if it still may.
void *ThreadPool::work(void *arg) {
  ThreadPool &pool = *((WorkerArg *)arg)->pool;
  threadId = ((WorkerArg *)arg)->id;
  pool.createWorkers();
  auto epochOf = [](u64 state) { return u32(state >> 32); };
  u32 lastEpoch = 0;
  for (;;) {
    u64 state = pool.state.load(acquire);
    int numSpins = 0;
    while (epochOf(state) == lastEpoch) {
      constexpr int maxSpins = 4000;
      if (++numSpins < maxSpins) {
        _mm_pause();
      } else {
        pool.numSleeping.fetch_add(1);
        syscall(SYS_futex, pool.epochWord(), FUTEX_WAIT_PRIVATE, lastEpoch, nullptr, nullptr, 0);
        pool.numSleeping.fetch_sub(1);
        numSpins = 0;
      }
      state = pool.state.load(acquire);
    }

    lastEpoch = epochOf(state);
    while (state & joinable && epochOf(state) == lastEpoch) {
      if (!pool.state.compare_exchange_weak(state, state + 1, acquire, acquire))
        continue;
      pool.fn(pool.fnArg);
      pool.state.fetch_sub(1, release);
      break;
    }
  }
}

void ThreadPool::start(int threads) {
  numThreads = threads;
  createWorkers();
}

// Creates the two children of this thread in a binary tree of all threads: creating one takes 50 us. If this fails,
// jobs run on fewer threads.
void ThreadPool::createWorkers() {
  pthread_attr_t attr;
  pthread_attr_init(&attr);
  pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
  const int firstChild = 2 * threadId + 1;
  for (int i = firstChild; i < std::min(firstChild + 2, numThreads); ++i) {
    pthread_t thread;
    WorkerArg *arg = new (alloc<WorkerArg>()) WorkerArg{this, i};
    pthread_create(&thread, &attr, work, arg);
  }
}

void ThreadPool::run(void (*newFn)(void *), void *arg) {
  if (numThreads == 1) {
    newFn(arg);
    return;
  }
  fn = newFn;
  fnArg = arg;
  const u64 epoch = (state.load(relaxed) >> 32) + 1;
  state.store(epoch << 32 | joinable);
  if (numSleeping.load())
    syscall(SYS_futex, epochWord(), FUTEX_WAKE_PRIVATE, INT32_MAX, nullptr, nullptr, 0);
  newFn(arg);
  // No more workers may join. Wait for those that have.
  state.fetch_and(~joinable, relaxed);
  spinUntil([&] { return !u32(state.load(acquire)); });
}
