#include "Link.h"
#include <algorithm>
#include <linux/futex.h>
#include <pthread.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <utility>

using namespace yauld;

// Arena

#if defined(YAULD_ASAN) || defined(YAULD_TSAN)
static constexpr size_t arenaSize = size_t(64) << 30;
#else
static constexpr size_t arenaSize = size_t(1) << 40;
#endif
static constexpr size_t chunkSize = 2 << 20; // a huge page: two threads that touch the same new one both clear it
static char *arenaBase;
static atomic<size_t> arenaUsed;
thread_local ArenaChunk yauld::arenaChunk;

// The number of free 2 MB blocks on the NUMA node of this thread. Without enough of them the kernel would compact
// memory.
u64 yauld::freeHugeBlocks() {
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
  fputs("yauld: error: out of memory\n", stderr);
  _exit(1);
}

void yauld::arenaInit() {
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
#ifdef YAULD_ASAN
  __asan_poison_memory_region(arenaBase + off, size);
#endif
  return arenaBase + off;
}

void *yauld::arenaSlow(size_t size) {
  if (size > chunkSize / 4) {
    char *p = carve(alignTo(size + 64, chunkSize));
#ifdef YAULD_ASAN
    __asan_unpoison_memory_region(p, size);
#endif
    return p;
  }
  char *p = carve(chunkSize);
  arenaChunk = {p, p + chunkSize};
  return arenaAlloc(size);
}

// Pool

thread_local int yauld::threadId;

namespace {
struct WorkerArg {
  ThreadPool *pool;
  int id;
};
} // namespace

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

// FILE(LINE) for the FILE:LINE at the start of `s`, or for the last one in parentheses.
static string sourceLine(string_view s, bool inParens) {
  for (size_t p = inParens ? s.rfind('(') : 0; p != string_view::npos;
       p = p ? s.rfind('(', p - 1) : string_view::npos) {
    string_view t = s.substr(p + inParens);
    t = t.substr(0, t.find_first_of(" \t"));
    for (size_t c = t.rfind(':'); c && c != string_view::npos; c = t.rfind(':', c - 1)) {
      size_t end = std::min(t.find_first_not_of("0123456789", c + 1), t.size());
      if (end > c + 1 && (!inParens || (end < t.size() && t[end] == ')')))
        return str(t.substr(0, c)) + "(" + str(t.substr(c + 1, end - c - 1)) + ")";
    }
    if (!inParens)
      break;
  }
  return "";
}

std::vector<string_view> yauld::splitLines(string_view s) {
  std::vector<string_view> lines;
  for (size_t p = 0, end; p <= s.size(); p = end + 1) {
    end = std::min(s.find('\n', p), s.size());
    lines.push_back(s.substr(p, end - p));
  }
  return lines;
}

// lld: ErrorHandler::getLocation
static string locationOf(Ctx &ctx, const string &msg) {
  constexpr string_view referenced = ">>> referenced by ", definedAt = ">>> defined at ", definedIn = ">>> defined in ";
  if (!ctx.e.vsDiagnostics)
    return ctx.e.program;
  std::vector<string_view> lines = splitLines(msg);
  string_view first = lines[0];
  auto place = [&](size_t i, string_view prefix) -> string {
    if (i >= lines.size() || !lines[i].starts_with(prefix))
      return "";
    string s = sourceLine(lines[i].substr(prefix.size()), true);
    return s.empty() ? sourceLine(lines[i].substr(prefix.size()), false) : s;
  };
  string s;
  if (first.starts_with("undefined ")) {
    s = place(1, referenced);
    if (s.empty() && first.starts_with("undefined symbol:") && lines.size() > 1 && lines[1].starts_with(referenced))
      if (size_t colon = lines[1].rfind(':'); colon != string_view::npos)
        s = lines[1].substr(referenced.size(), colon - referenced.size());
  } else if (first.starts_with("duplicate symbol: ")) {
    if (lines.size() > 2 && lines[1].starts_with(definedIn) && lines[2].starts_with(definedIn))
      s = lines[1].substr(definedIn.size());
    else
      s = place(1, definedAt);
  } else if (first.ends_with(": unclosed quote"))
    s = sourceLine(first, false);
  for (size_t i = 1; s.empty() && i < lines.size(); ++i)
    if (lines[i].starts_with(definedIn))
      s = place(i + 1, referenced);
  return s.empty() ? ctx.e.program : s;
}

static void print(Ctx &ctx, const char *color, const char *kind, const string &msg) {
  string s = string(ctx.e.separate ? "\n" : "") + locationOf(ctx, msg) + ": " + (ctx.e.color ? color : "") + kind +
             ": " + (ctx.e.color ? "\033[0m" : "") + msg + "\n";
  ctx.e.separate = msg.find('\n') != string::npos;
  fwrite(s.data(), 1, s.size(), stderr);
}

[[noreturn]] static void quit(Ctx &ctx) {
  if (!ctx.e.tempFile.empty())
    unlink(ctx.e.tempFile.c_str());
  fflush(stdout);
  _exit(1);
}

void yauld::error(Ctx &ctx, const string &msg) {
  if (ctx.e.vsDiagnostics) {
    // One message for each of two locations with source lines.
    std::vector<string_view> l = splitLines(msg);
    constexpr string_view definedAt = ">>> defined at ";
    auto hasLine = [&](string_view s) {
      return s.starts_with(definedAt) && !sourceLine(s.substr(definedAt.size()), false).empty();
    };
    if (l.size() == 5 && l[0].starts_with("duplicate symbol: ") && hasLine(l[1]) && hasLine(l[3])) {
      for (int i : {1, 3})
        error(ctx, str(l[0]) + "\n" + str(l[i]) + "\n" + str(l[i + 1]));
      return;
    }
  }
  bool tooMany = ctx.e.count++ == ctx.e.limit && ctx.e.limit;
  print(ctx, "\033[0;31m", "error",
        tooMany ? "too many errors emitted, stopping now (use --error-limit=0 to see all errors)" : msg);
  if (tooMany)
    quit(ctx);
}

void yauld::warn(Ctx &ctx, const string &msg) {
  if (ctx.e.fatalWarnings)
    error(ctx, msg);
  else if (!ctx.e.suppressWarnings)
    print(ctx, "\033[0;35m", "warning", msg);
}

void yauld::fatal(Ctx &ctx, const string &msg) {
  if (ctx.e.dying.exchange(true))
    for (;;)
      pause();
  error(ctx, msg);
  quit(ctx);
}
void yauld::unsupported(Ctx &ctx, const string &what) { fatal(ctx, what + " is not supported yet"); }

void yauld::errorOrWarn(Ctx &ctx, const string &msg) { (ctx.e.noinhibitExec ? warn : error)(ctx, msg); }

void yauld::fatalOrWarn(Ctx &ctx, const string &msg) {
  if (!ctx.e.noinhibitExec)
    fatal(ctx, msg);
  ctx.e.mutex.lock();
  warn(ctx, msg);
  ctx.e.mutex.unlock();
}

string yauld::withoutRecovery(Ctx &ctx, const string &msg) {
  return ctx.e.noinhibitExec ? "--noinhibit-exec after the error '" + msg + "' is not supported yet" : msg;
}

bool yauld::isWanted(Ctx &ctx, DiagKey key) {
  if (ctx.e.noinhibitExec || !ctx.e.limit)
    return true;
  ctx.e.mutex.lock();
  bool r = ctx.e.diags.size() <= ctx.e.limit || key < ctx.e.diags[0].key;
  ctx.e.mutex.unlock();
  return r;
}

void yauld::diag(Ctx &ctx, DiagKey key, const string &msg, bool isWarning, bool always) {
  auto &diags = ctx.e.diags;
  ctx.e.mutex.lock();
  isWarning |= ctx.e.noinhibitExec && !always;
  diags.push_back({key, msg, isWarning});
  std::push_heap(diags.begin(), diags.end());
  if (!isWarning && ctx.e.limit && diags.size() > ctx.e.limit + 1) {
    std::pop_heap(diags.begin(), diags.end());
    diags.pop_back();
  }
  ctx.e.mutex.unlock();
}

void yauld::reportDiags(Ctx &ctx) {
  std::sort(ctx.e.diags.begin(), ctx.e.diags.end());
  for (const ErrorHandler::Diag &d : ctx.e.diags)
    (d.isWarning ? warn : error)(ctx, d.msg);
  ctx.e.diags.clear();
}

void yauld::checkErrors(Ctx &ctx) {
  reportDiags(ctx);
  if (ctx.e.count)
    quit(ctx);
}

bool yauld::isCIdentifier(string_view s) {
  return !s.empty() && !isdigit((unsigned char)s[0]) &&
         std::all_of(s.begin(), s.end(), [](unsigned char c) { return isalnum(c) || c == '_'; });
}
string yauld::hex(u64 v) {
  char buf[20];
  snprintf(buf, sizeof buf, "0x%lx", v);
  return buf;
}

// Inserts the keys into a hash table with linear probing, as llvm::DenseMap does.
std::vector<u32> yauld::denseMapOrder(const std::vector<u32> &hashes) {
  constexpr size_t minBuckets = 64;
  constexpr u32 empty = -1;
  std::vector<u32> buckets; // indices into hashes
  auto insert = [&](u32 key) {
    const u32 mask = buckets.size() - 1;
    u32 bucket = hashes[key] & mask;
    while (buckets[bucket] != empty)
      bucket = (bucket + 1) & mask;
    buckets[bucket] = key;
  };

  for (u32 key = 0; key < hashes.size(); ++key) {
    // The table grows once it is three quarters full. The keys move in the order of the old buckets.
    const size_t numKeys = key + 1;
    if (numKeys * 4 >= buckets.size() * 3) {
      std::vector<u32> old(std::max(minBuckets, buckets.size() * 2), empty);
      old.swap(buckets);
      for (u32 oldKey : old)
        if (oldKey != empty)
          insert(oldKey);
    }
    insert(key);
  }
  std::erase(buckets, empty);
  return buckets;
}
