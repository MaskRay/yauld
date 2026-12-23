#include "Link.h"
#include <algorithm>
#include <linux/futex.h>
#include <pthread.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <utility>

// Arena

#if defined(BOLD_ASAN) || defined(BOLD_TSAN)
static constexpr size_t arenaSize = size_t(64) << 30;
#else
static constexpr size_t arenaSize = size_t(1) << 40;
#endif
static constexpr size_t chunkSize = 2 << 20; // a huge page: two threads that touch the same new one both clear it
static char *arenaBase;
static atomic<size_t> arenaUsed;
thread_local ArenaChunk arenaChunk;

// The number of free 2 MB blocks on the NUMA node of this thread. Without enough of them the kernel would compact
// memory.
u64 freeHugeBlocks() {
  unsigned cpu, node = 0;
  syscall(SYS_getcpu, &cpu, &node, nullptr);
  u64 sum = 0;
  if (FILE *f = fopen("/proc/buddyinfo", "r")) {
    char line[512];
    while (fgets(line, sizeof line, f)) {
      unsigned n;
      int at = 0;
      if (sscanf(line, "Node %u, zone %*s %n", &n, &at) != 1 || n != node)
        continue;
      char *p = line + at;
      for (int order = 0;; ++order) {
        char *e;
        u64 v = strtoull(p, &e, 10);
        if (e == p)
          break;
        p = e;
        if (order >= 9)
          sum += v << (order - 9);
      }
    }
    fclose(f);
  }
  return sum;
}

[[noreturn]] static void outOfMemory() {
  fputs("bold: error: out of memory\n", stderr);
  _exit(1);
}

void arenaInit() {
  arenaBase =
      (char *)mmap(nullptr, arenaSize, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
  if (arenaBase == MAP_FAILED)
    outOfMemory();
  arenaUsed = -(uintptr_t)arenaBase % chunkSize;
  if (freeHugeBlocks() >= 256)
    madvise(arenaBase, arenaSize, MADV_HUGEPAGE);
}

static char *carve(size_t size) {
  size_t off = arenaUsed.fetch_add(size, relaxed);
  if (off + size > arenaSize)
    outOfMemory();
#ifdef BOLD_ASAN
  __asan_poison_memory_region(arenaBase + off, size);
#endif
  return arenaBase + off;
}

void *arenaSlow(size_t size) {
  if (size > chunkSize / 4) {
    char *p = carve(alignTo(size + 64, chunkSize));
#ifdef BOLD_ASAN
    __asan_unpoison_memory_region(p, size);
#endif
    return p;
  }
  char *p = carve(chunkSize);
  arenaChunk = {p, p + chunkSize};
  return arenaAlloc(size);
}

// Pool

thread_local int threadId;

struct WorkerArg {
  ThreadPool *pool;
  int id;
};

void *ThreadPool::work(void *p) {
  ThreadPool &pool = *((WorkerArg *)p)->pool;
  threadId = ((WorkerArg *)p)->id;
  u32 seen = 0;
  for (;;) {
    u64 s = pool.state.load(acquire);
    for (int spin = 0; u32(s >> 32) == seen; s = pool.state.load(acquire)) {
      if (++spin < 4000) {
        _mm_pause();
        continue;
      }
      pool.numSleeping.fetch_add(1);
      syscall(SYS_futex, pool.epochWord(), FUTEX_WAIT_PRIVATE, seen, nullptr, nullptr, 0);
      pool.numSleeping.fetch_sub(1);
      spin = 0;
    }
    seen = u32(s >> 32);
    while (s & joinable && u32(s >> 32) == seen)
      if (pool.state.compare_exchange_weak(s, s + 1, acquire, acquire)) {
        pool.fn(pool.fnArg);
        pool.state.fetch_sub(1, release);
        break;
      }
  }
}

void ThreadPool::start(Ctx &ctx, int threads) {
  numThreads = threads;
  pthread_attr_t attr;
  pthread_attr_init(&attr);
  pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
  for (int i = 1; i < threads; ++i) {
    pthread_t t;
    if (pthread_create(&t, &attr, work, new (alloc<WorkerArg>()) WorkerArg{this, i}))
      fatal(ctx, "cannot create a thread");
  }
}

void ThreadPool::run(void (*f)(void *), void *arg) {
  if (numThreads == 1)
    return f(arg);
  fn = f;
  fnArg = arg;
  u64 epoch = (state.load(relaxed) >> 32) + 1;
  state.store(epoch << 32 | joinable);
  if (numSleeping.load())
    syscall(SYS_futex, epochWord(), FUTEX_WAKE_PRIVATE, INT32_MAX, nullptr, nullptr, 0);
  f(arg);
  state.fetch_and(~joinable, relaxed);
  spinUntil([&] { return !u32(state.load(acquire)); });
}

// Diagnostics

static void print(Ctx &ctx, const char *color, const char *kind, const string &msg) {
  string s = string(ctx.e.separate ? "\n" : "") + "bold: " + (ctx.e.color ? color : "") + kind + ": " +
             (ctx.e.color ? "\033[0m" : "") + msg + "\n";
  ctx.e.separate = msg.find('\n') != string::npos;
  fwrite(s.data(), 1, s.size(), stderr);
}

[[noreturn]] static void quit(Ctx &ctx) {
  if (!ctx.e.tempFile.empty())
    unlink(ctx.e.tempFile.c_str());
  fflush(stdout);
  _exit(1);
}

void error(Ctx &ctx, const string &msg) {
  bool tooMany = ctx.e.count++ == ctx.e.limit && ctx.e.limit;
  print(ctx, "\033[0;31m", "error",
        tooMany ? "too many errors emitted, stopping now (use --error-limit=0 to see all errors)" : msg);
  if (tooMany)
    quit(ctx);
}

void warn(Ctx &ctx, const string &msg) {
  if (ctx.e.fatalWarnings)
    error(ctx, msg);
  else if (!ctx.e.suppressWarnings)
    print(ctx, "\033[0;35m", "warning", msg);
}

void fatal(Ctx &ctx, const string &msg) {
  if (ctx.e.dying.exchange(true))
    for (;;)
      pause();
  error(ctx, msg);
  quit(ctx);
}
void unsupported(Ctx &ctx, const string &what) { fatal(ctx, what + " is not supported yet"); }

bool isWanted(Ctx &ctx, DiagKey key) {
  ctx.e.mutex.lock();
  bool r = !ctx.e.limit || ctx.e.diags.size() <= ctx.e.limit || key < ctx.e.diags[0].first;
  ctx.e.mutex.unlock();
  return r;
}

void diag(Ctx &ctx, DiagKey key, const string &msg) {
  auto &diags = ctx.e.diags;
  ctx.e.mutex.lock();
  diags.emplace_back(key, msg);
  std::push_heap(diags.begin(), diags.end());
  if (ctx.e.limit && diags.size() > ctx.e.limit + 1) {
    std::pop_heap(diags.begin(), diags.end());
    diags.pop_back();
  }
  ctx.e.mutex.unlock();
}

void reportDiags(Ctx &ctx) {
  std::sort(ctx.e.diags.begin(), ctx.e.diags.end());
  for (auto &[key, msg] : ctx.e.diags)
    error(ctx, msg);
  ctx.e.diags.clear();
}

void checkErrors(Ctx &ctx) {
  reportDiags(ctx);
  if (ctx.e.count)
    quit(ctx);
}

string hex(u64 v) {
  char buf[20];
  snprintf(buf, sizeof buf, "0x%lx", v);
  return buf;
}
