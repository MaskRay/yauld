//===- OutputFile.cpp - The mapping of the output file --------------------===//

// Most of the time of a large link is spent on the pages of the output file. An old file that nobody else uses is
// overwritten, because its pages exist already. The blocks of a new one on tmpfs become huge pages if there are enough.

#include "Link.h"
#include <algorithm>
#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <fcntl.h>
#include <sched.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/vfs.h>
#include <unistd.h>

using namespace yauld;

static u64 nanoseconds() {
  timespec time;
  clock_gettime(CLOCK_MONOTONIC, &time);
  return u64(time.tv_sec) * 1000000000 + time.tv_nsec;
}

// Makes the pages of a block present, unless another thread does or has done so.
void OutputFile::prepareBlock(u64 block) {
  u8 expected = Untouched;
  if (!blockState[block].compare_exchange_strong(expected, InProgress, acquire)) {
    spinUntil([&] { return blockState[block].load(acquire) == Prepared; });
    return;
  }

  const u64 off = block * blockSize;
  u8 *at = buf + off;
  if (off < oldSize) {
    constexpr int populateRead = 22; // MADV_POPULATE_READ
    madvise(at, std::min(blockSize, size - off), populateRead);
  } else if (!stopCollapsing.load(relaxed) && off + blockSize <= size) {
    constexpr int collapse = 25; // MADV_COLLAPSE
    constexpr u64 maxNanoseconds = 4000000;
    // The kernel wants one page to be present.
    (void)*(volatile u8 *)at;
    const u64 start = nanoseconds();
    const bool isCollapsed = !madvise(at, blockSize, collapse);
    if (!isCollapsed || nanoseconds() - start > maxNanoseconds)
      stopCollapsing.store(true, relaxed);
  }
  blockState[block].store(Prepared, release);
}

// The link whose output file is incomplete, for the signal handler
static atomic<Ctx *> writingCtx;

// Removes the incomplete output file. The kernel sends SIGBUS if there is no space for a page of it.
static void removeOutput(int sig, siginfo_t *info, void *) {
  static std::atomic_flag isHandled;
  // Another thread is about to end the process.
  while (isHandled.test_and_set())
    pause();
  if (Ctx *ctx = writingCtx.load()) {
    unlink(ctx->e.tempFile.c_str());
    if (sig == SIGBUS && ctx->out.contains(info->si_addr)) {
      // fatal() allocates memory, which a signal handler may not do.
      dprintf(STDERR_FILENO, "%s: error: failed to write output '%s': No space left on device\n",
              ctx->e.program.c_str(), ctx->arg.output.c_str());
      _exit(1);
    }
  }
  signal(sig, SIG_DFL);
  raise(sig);
}

static void handleSignals(Ctx &ctx) {
  writingCtx = &ctx;
  struct sigaction action{};
  action.sa_sigaction = removeOutput;
  action.sa_flags = SA_SIGINFO;
  for (int sig : {SIGHUP, SIGINT, SIGTERM, SIGBUS}) {
    struct sigaction old;
    // nohup makes the process ignore SIGHUP.
    if (!sigaction(sig, nullptr, &old) && old.sa_handler != SIG_IGN)
      sigaction(sig, &action, nullptr);
  }
}

[[noreturn]] static void failedTo(Ctx &ctx, const char *what) {
  fatal(ctx, string(what) + " " + ctx.arg.output + ": " + strerror(errno));
}

// Opens the output file to write into it if this is its only name and nobody else has it open. Returns false if a new
// file must replace it.
bool OutputFile::openOldFile(Ctx &ctx) {
  const string &path = ctx.arg.output;
  struct stat st;
  if (lstat(path.c_str(), &st) || !S_ISREG(st.st_mode) || st.st_nlink != 1 || st.st_uid != geteuid() || !st.st_size)
    return false;
  // This fails if the file is running.
  fd = ::open(path.c_str(), O_RDWR | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0)
    return false;
  // The kernel grants a write lease only if there is no other descriptor.
  if (fcntl(fd, F_SETLEASE, F_WRLCK) || fcntl(fd, F_SETLEASE, F_UNLCK)) {
    ::close(fd);
    return false;
  }
  // Until it is complete it is neither an ELF file nor up to date.
  const timespec never[2] = {};
  if (pwrite(fd, "\0\0\0", 4, 0) != 4 || futimens(fd, never))
    failedTo(ctx, "cannot write");
  oldSize = st.st_size;
  tempPath = path;
  return true;
}

void OutputFile::open(Ctx &ctx, u64 newSize) {
  const string &path = ctx.arg.output;
  size = newSize;
  const u64 mapSize = std::max<u64>(size, 1); // The output of --oformat=binary may be empty.
  struct stat st;
  const bool exists = !stat(path.c_str(), &st);
  if (exists && S_ISDIR(st.st_mode)) {
    errno = EISDIR;
    failedTo(ctx, "failed to open");
  }
  if (path == "-" || (exists && !S_ISREG(st.st_mode))) {
    buf = (u8 *)mmap(nullptr, mapSize, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (buf == MAP_FAILED)
      failedTo(ctx, "cannot map");
    return;
  }

  overwriting = openOldFile(ctx);
  if (!overwriting) {
    tempPath = path + ".tmpXXXXXX";
    fd = mkostemp(tempPath.data(), O_CLOEXEC);
    if (fd < 0)
      failedTo(ctx, "failed to open");
  }
  ctx.e.tempFile = tempPath;
  handleSignals(ctx);
  if (ftruncate(fd, size))
    failedTo(ctx, "cannot set the size of");
  constexpr u32 tmpfsMagic = 0x01021994; // TMPFS_MAGIC
  struct statfs fs;
  const bool isTmpfs = !fstatfs(fd, &fs) && fs.f_type == tmpfsMagic;
  // Allocate all blocks at once, as that is faster than for each page that is written. tmpfs would clear them here.
  if (!overwriting && !isTmpfs && fallocate(fd, 0, 0, size) && errno == ENOSPC)
    failedTo(ctx, "cannot set the size of");

  // Reserve more address space than needed, to map the file at a multiple of the block size.
  void *reserved = mmap(nullptr, size + blockSize, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
  if (reserved == MAP_FAILED)
    failedTo(ctx, "cannot map");
  void *aligned = (void *)alignTo((u64)reserved, blockSize);
  buf = (u8 *)mmap(aligned, mapSize, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_FIXED, fd, 0);
  if (buf == MAP_FAILED)
    failedTo(ctx, "cannot map");

#if !defined(YAULD_ASAN) && !defined(YAULD_TSAN)
  if (!isTmpfs)
    return;
  // Leave some huge pages for others.
  constexpr u64 numSpareBlocks = 128;
  stopCollapsing = oldSize < size && freeHugeBlocks() < (size - oldSize) / blockSize + numSpareBlocks;
  if (overwriting || !stopCollapsing)
    blockState = alloc<atomic<u8>>(size / blockSize + 1);
#endif
}

[[noreturn]] static void failedToWrite(Ctx &ctx) {
  fatal(ctx, "failed to write output '" + ctx.arg.output + "': " + strerror(errno));
}

// Writes the buffer to standard output or a device.
void OutputFile::writeBuffer(Ctx &ctx) {
  const int out = ctx.arg.output == "-" ? STDOUT_FILENO : ::open(ctx.arg.output.c_str(), O_WRONLY | O_CLOEXEC);
  if (out < 0)
    failedToWrite(ctx);
  u64 off = 0;
  while (off < size) {
    const ssize_t numWritten = ::write(out, buf + off, size - off);
    if (numWritten >= 0)
      off += numWritten;
    else if (errno != EINTR)
      failedToWrite(ctx);
  }
}

void OutputFile::writeMagic(Ctx &ctx) {
  if (!ctx.arg.oformatBinary)
    memcpy(buf, ElfMagic, strlen(ElfMagic));
}

void OutputFile::close(Ctx &ctx) {
  if (fd < 0) {
    writeMagic(ctx);
    writeBuffer(ctx);
    return;
  }

  // Drop small pages from the page table in parallel. munmap() would do that on one thread.
  const bool hasSmallPages = !blockState || stopCollapsing || overwriting;
  if (hasSmallPages)
    parallelFor(ctx, divCeil(size, blockSize), [&](size_t block) {
      const u64 off = block * blockSize;
      madvise(buf + off, std::min(blockSize, size - off), MADV_DONTNEED);
    });
  writeMagic(ctx);
  munmap(buf, size);

  const mode_t mask = umask(0);
  umask(mask);
  const mode_t mode = ctx.arg.relocatable ? 0666 : 0777;
  if (fchmod(fd, mode & ~mask))
    failedToWrite(ctx);
  if (overwriting ? futimens(fd, nullptr) : rename(tempPath.c_str(), ctx.arg.output.c_str()))
    failedToWrite(ctx);
  writingCtx = nullptr;
  // Otherwise the helper of exitFast() would have it open for writing, and running the file would fail.
  ::close(fd);
}

// Runs in the helper process of exitFast(). The pipe ends once every thread of the linker has let go of its
// descriptors, which is after its memory.
[[maybe_unused]] static int waitForLinker(void *pipeFds) {
  dup2(*(int *)pipeFds, 0);
  syscall(SYS_close_range, 1, ~0u, 0);
  char byte;
  while (::read(0, &byte, 1) < 0 && errno == EINTR)
    ;
  syscall(SYS_exit_group, 0);
  return 0;
}

// Exits without waiting until the kernel has freed the memory, unless --no-fork is given: a helper process shares it and
// frees it later.
void yauld::exitFast(Ctx &ctx) {
  fflush(stdout);
#if !defined(YAULD_ASAN) && !defined(YAULD_TSAN)
  constexpr size_t stackSize = 16384;
  int *pipeFds = alloc<int>(2);
  char *stack = alloc<char>(stackSize);
  char *stackTop = (char *)alignTo((u64)stack, 16) + stackSize - 16;
  if (ctx.arg.fork && !pipe2(pipeFds, O_CLOEXEC))
    clone(waitForLinker, stackTop, CLONE_VM, pipeFds);
#endif
  _exit(0);
}
