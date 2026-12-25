//===- Arena.cpp - Memory that is never freed -----------------------------===//

#include "Arena.h"
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

using namespace yauld;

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
