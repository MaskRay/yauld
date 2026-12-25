//===- Base.cpp - Memory, threads and diagnostics -------------------------===//

#include "Link.h"
#include <algorithm>
#include <linux/futex.h>
#include <pthread.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <utility>

using namespace yauld;

// Memory

// Address space, which costs nothing until it is used. The shadow memory of the sanitizers limits it.
#if defined(YAULD_ASAN) || defined(YAULD_TSAN)
static constexpr size_t arenaSize = size_t(64) << 30;
#else
static constexpr size_t arenaSize = size_t(1) << 40;
#endif

// What a thread takes from the arena at a time: a huge page. If two threads touched the same new one, both would clear
// it.
static constexpr size_t chunkSize = 2 << 20;

static char *arenaBase;
static atomic<size_t> arenaUsed;
thread_local ArenaChunk yauld::arenaChunk;

// Returns the number of free 2 MB blocks on the NUMA node of this thread. Without enough of them the kernel would
// compact memory.
u64 yauld::freeHugeBlocks() {
  unsigned cpu;
  unsigned node = 0;
  syscall(SYS_getcpu, &cpu, &node, nullptr);
  FILE *file = fopen("/proc/buddyinfo", "r");
  if (!file)
    return 0;

  // Node 0, zone Normal, and then the numbers of free blocks of 4 KB, 8 KB, 16 KB, ...
  constexpr int hugeOrder = 9;
  u64 numBlocks = 0;
  char line[512];
  while (fgets(line, sizeof line, file)) {
    unsigned lineNode;
    int prefixSize = 0;
    if (sscanf(line, "Node %u, zone %*s %n", &lineNode, &prefixSize) != 1 || lineNode != node)
      continue;
    char *pos = line + prefixSize;
    for (int order = 0;; ++order) {
      char *end;
      const u64 numFree = strtoull(pos, &end, 10);
      if (end == pos)
        break;
      pos = end;
      if (order >= hugeOrder)
        numBlocks += numFree << (order - hugeOrder);
    }
  }
  fclose(file);
  return numBlocks;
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
  // The first chunk starts at a multiple of the chunk size.
  arenaUsed = -(uintptr_t)arenaBase % chunkSize;
  constexpr u64 enoughBlocks = 256;
  if (freeHugeBlocks() >= enoughBlocks)
    madvise(arenaBase, arenaSize, MADV_HUGEPAGE);
}

// Takes memory from the arena for one thread.
static char *takeFromArena(size_t size) {
  const size_t off = arenaUsed.fetch_add(size, relaxed);
  if (off + size > arenaSize)
    outOfMemory();
#ifdef YAULD_ASAN
  __asan_poison_memory_region(arenaBase + off, size);
#endif
  return arenaBase + off;
}

void *yauld::arenaSlow(size_t size) {
  // Large allocations have chunks of their own.
  if (size > chunkSize / 4) {
    char *p = takeFromArena(alignTo(size + 64, chunkSize));
#ifdef YAULD_ASAN
    __asan_unpoison_memory_region(p, size);
#endif
    return p;
  }
  char *chunk = takeFromArena(chunkSize);
  arenaChunk = {chunk, chunk + chunkSize};
  return arenaAlloc(size);
}

// Threads

thread_local int yauld::threadId;

namespace {
struct WorkerArg {
  ThreadPool *pool;
  Ctx *ctx;
  int id;
};
} // namespace

// The main function of a worker: waits for the next epoch, that is for the next job, and joins it if it still may.
void *ThreadPool::work(void *arg) {
  ThreadPool &pool = *((WorkerArg *)arg)->pool;
  threadId = ((WorkerArg *)arg)->id;
  pool.createWorkers(*((WorkerArg *)arg)->ctx);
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

void ThreadPool::start(Ctx &ctx, int threads) {
  numThreads = threads;
  createWorkers(ctx);
}

// Creates the two children of this thread in a binary tree of all threads: creating one takes 50 us.
void ThreadPool::createWorkers(Ctx &ctx) {
  pthread_attr_t attr;
  pthread_attr_init(&attr);
  pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
  const int firstChild = 2 * threadId + 1;
  for (int i = firstChild; i < std::min(firstChild + 2, numThreads); ++i) {
    pthread_t thread;
    WorkerArg *arg = new (alloc<WorkerArg>()) WorkerArg{this, &ctx, i};
    if (pthread_create(&thread, &attr, work, arg))
      fatal(ctx, "cannot create a thread");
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

// The locations of --vs-diagnostics

static constexpr string_view referencedBy = ">>> referenced by ";
static constexpr string_view definedAt = ">>> defined at ";
static constexpr string_view definedIn = ">>> defined in ";

// Returns FILE(LINE) for a string that starts with FILE:LINE, or an empty string. closing: a ) must follow
static string leadingSourceLine(string_view s, bool closing) {
  s = s.substr(0, s.find_first_of(" \t"));
  size_t colon = s.rfind(':');
  while (colon != string_view::npos && colon != 0) {
    const size_t end = std::min(s.find_first_not_of("0123456789", colon + 1), s.size());
    const bool hasNumber = end > colon + 1;
    const bool isClosed = end < s.size() && s[end] == ')';
    if (hasNumber && (!closing || isClosed))
      return str(s.substr(0, colon)) + "(" + str(s.substr(colon + 1, end - colon - 1)) + ")";
    colon = s.rfind(':', colon - 1);
  }
  return "";
}

// Returns FILE(LINE) for the last (FILE:LINE), or an empty string.
static string sourceLineInParens(string_view s) {
  size_t paren = s.rfind('(');
  while (paren != string_view::npos) {
    const string line = leadingSourceLine(s.substr(paren + 1), /*closing=*/true);
    if (!line.empty() || paren == 0)
      return line;
    paren = s.rfind('(', paren - 1);
  }
  return "";
}

std::vector<string_view> yauld::splitLines(string_view s) {
  std::vector<string_view> lines;
  size_t begin = 0;
  while (begin <= s.size()) {
    const size_t end = std::min(s.find('\n', begin), s.size());
    lines.push_back(s.substr(begin, end - begin));
    begin = end + 1;
  }
  return lines;
}

// Returns what a message starts with: the name of the program or, for Visual Studio, a location in the source.
// (lld: ErrorHandler::getLocation)
static string locationOf(Ctx &ctx, const string &msg) {
  if (!ctx.e.vsDiagnostics)
    return ctx.e.program;

  const std::vector<string_view> lines = splitLines(msg);
  // The location in a line that starts with the prefix
  auto locationIn = [&](size_t lineIndex, string_view prefix) -> string {
    if (lineIndex >= lines.size() || !lines[lineIndex].starts_with(prefix))
      return "";
    const string_view place = lines[lineIndex].substr(prefix.size());
    const string location = sourceLineInParens(place);
    return location.empty() ? leadingSourceLine(place, /*closing=*/false) : location;
  };

  const string_view first = lines[0];
  string location;
  if (first.starts_with("undefined ")) {
    location = locationIn(1, referencedBy);
    // Without debug information, it is the name of the source file.
    if (location.empty() && first.starts_with("undefined symbol:") && lines.size() > 1 &&
        lines[1].starts_with(referencedBy)) {
      const size_t colon = lines[1].rfind(':');
      if (colon != string_view::npos)
        location = lines[1].substr(referencedBy.size(), colon - referencedBy.size());
    }
  } else if (first.starts_with("duplicate symbol: ")) {
    if (lines.size() > 2 && lines[1].starts_with(definedIn) && lines[2].starts_with(definedIn))
      location = lines[1].substr(definedIn.size());
    else
      location = locationIn(1, definedAt);
  } else if (first.ends_with(": unclosed quote")) {
    location = leadingSourceLine(first, /*closing=*/false);
  }
  for (size_t i = 1; location.empty() && i < lines.size(); ++i)
    if (lines[i].starts_with(definedIn))
      location = locationIn(i + 1, referencedBy);
  return location.empty() ? ctx.e.program : location;
}

// Splits an error about a duplicate symbol into one for each of its two locations. Returns false if it is another
// error, or if the locations have no source lines.
static bool reportDuplicateTwice(Ctx &ctx, const string &msg) {
  const std::vector<string_view> lines = splitLines(msg);
  auto hasLocation = [](string_view line) {
    return line.starts_with(definedAt) && !leadingSourceLine(line.substr(definedAt.size()), /*closing=*/false).empty();
  };
  if (lines.size() != 5 || !lines[0].starts_with("duplicate symbol: ") || !hasLocation(lines[1]) ||
      !hasLocation(lines[3]))
    return false;
  for (int i : {1, 3})
    error(ctx, str(lines[0]) + "\n" + str(lines[i]) + "\n" + str(lines[i + 1]));
  return true;
}

// Diagnostics

// kind: may be empty
static void print(Ctx &ctx, const char *color, const string &kind, const string &msg) {
  string text;
  if (ctx.e.separate)
    text += "\n";
  text += locationOf(ctx, msg) + ": ";
  if (!kind.empty())
    text += ctx.e.color ? color + kind + ": \033[0m" : kind + ": ";
  text += msg + "\n";
  ctx.e.separate = msg.find('\n') != string::npos;
  fwrite(text.data(), 1, text.size(), stderr);
}

[[noreturn]] static void quit(Ctx &ctx) {
  if (!ctx.e.tempFile.empty())
    unlink(ctx.e.tempFile.c_str());
  fflush(stdout);
  _exit(1);
}

void yauld::error(Ctx &ctx, const string &msg) {
  if (ctx.e.vsDiagnostics && reportDuplicateTwice(ctx, msg))
    return;
  constexpr const char *red = "\033[0;31m";
  const bool isTooMany = ctx.e.limit && ctx.e.count == ctx.e.limit;
  ++ctx.e.count;
  if (isTooMany) {
    print(ctx, red, "error", "too many errors emitted, stopping now (use --error-limit=0 to see all errors)");
    quit(ctx);
  }
  print(ctx, red, "error", msg);
}

void yauld::log(Ctx &ctx, const string &msg) {
  if (ctx.e.verbose)
    print(ctx, "", "", msg);
}

void yauld::warn(Ctx &ctx, const string &msg) {
  if (ctx.e.fatalWarnings)
    error(ctx, msg);
  else if (!ctx.e.suppressWarnings)
    print(ctx, "\033[0;35m", "warning", msg);
}

void yauld::fatal(Ctx &ctx, const string &msg) {
  // Another thread is already printing its error and will end the process.
  if (ctx.e.dying.exchange(true))
    for (;;)
      pause();
  error(ctx, msg);
  quit(ctx);
}

void yauld::unsupported(Ctx &ctx, const string &what) { fatal(ctx, what + " is not supported yet"); }

void yauld::errorOrWarn(Ctx &ctx, const string &msg) {
  if (ctx.e.noinhibitExec)
    warn(ctx, msg);
  else
    error(ctx, msg);
}

void yauld::fatalOrWarn(Ctx &ctx, const string &msg) {
  if (!ctx.e.noinhibitExec)
    fatal(ctx, msg);
  ctx.e.mutex.lock();
  warn(ctx, msg);
  ctx.e.mutex.unlock();
}

string yauld::withoutRecovery(Ctx &ctx, const string &msg) {
  if (!ctx.e.noinhibitExec)
    return msg;
  return "--noinhibit-exec after the error '" + msg + "' is not supported yet";
}

bool yauld::isWanted(Ctx &ctx, DiagKey key) {
  if (ctx.e.noinhibitExec || !ctx.e.limit)
    return true;
  ctx.e.mutex.lock();
  const bool isWanted = ctx.e.diags.size() <= ctx.e.limit || key < ctx.e.diags[0].key;
  ctx.e.mutex.unlock();
  return isWanted;
}

void yauld::diag(Ctx &ctx, DiagKey key, const string &msg, bool isWarning, bool always) {
  std::vector<ErrorHandler::Diag> &diags = ctx.e.diags;
  if (ctx.e.noinhibitExec && !always)
    isWarning = true;
  ctx.e.mutex.lock();
  diags.push_back({key, msg, isWarning});
  std::push_heap(diags.begin(), diags.end());
  // One more than the limit, for which error() prints that there are too many.
  if (!isWarning && ctx.e.limit && diags.size() > ctx.e.limit + 1) {
    std::pop_heap(diags.begin(), diags.end());
    diags.pop_back();
  }
  ctx.e.mutex.unlock();
}

void yauld::reportDiags(Ctx &ctx) {
  std::sort(ctx.e.diags.begin(), ctx.e.diags.end());
  for (const ErrorHandler::Diag &diag : ctx.e.diags) {
    if (diag.isWarning)
      warn(ctx, diag.msg);
    else
      error(ctx, diag.msg);
  }
  ctx.e.diags.clear();
}

void yauld::checkErrors(Ctx &ctx) {
  reportDiags(ctx);
  if (ctx.e.count)
    quit(ctx);
}

// Strings and hash tables

bool yauld::isCIdentifier(string_view s) {
  auto isIdentifierChar = [](unsigned char c) { return isalnum(c) || c == '_'; };
  return !s.empty() && !isdigit((unsigned char)s[0]) && std::all_of(s.begin(), s.end(), isIdentifierChar);
}

string yauld::hex(u64 value) {
  char buf[20];
  snprintf(buf, sizeof buf, "0x%lx", value);
  return buf;
}

bool yauld::toInteger(const string &s, u64 &value, int base) {
  char *end;
  errno = 0;
  value = strtoull(s.c_str(), &end, base);
  // strtoull() would skip spaces and take a sign.
  const bool startsWithDigit = !s.empty() && isdigit((unsigned char)s[0]);
  return startsWithDigit && !*end && !errno;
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
