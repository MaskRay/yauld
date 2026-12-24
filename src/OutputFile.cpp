#include "Link.h"
#include <algorithm>
#include <cerrno>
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

void OutputFile::prepareBlock(u64 b) {
  u8 s = 0;
  if (!blockState[b].compare_exchange_strong(s, 1, acquire)) {
    spinUntil([&] { return blockState[b].load(acquire) == 2; });
    return;
  }
  u8 *p = buf + b * blockSize;
  if (b * blockSize < oldSize) {
    madvise(p, std::min(blockSize, size - b * blockSize), 22 /*MADV_POPULATE_READ*/);
  } else if (!stopCollapsing.load(relaxed) && (b + 1) * blockSize <= size) {
    (void)*(volatile u8 *)p; // the kernel wants one page to be present
    timespec t, u;
    clock_gettime(CLOCK_MONOTONIC, &t);
    bool ok = !madvise(p, blockSize, 25 /*MADV_COLLAPSE*/);
    clock_gettime(CLOCK_MONOTONIC, &u);
    if (!ok || (u.tv_sec - t.tv_sec) * 1000000000 + u.tv_nsec - t.tv_nsec > 4000000)
      stopCollapsing.store(true, relaxed);
  }
  blockState[b].store(2, release);
}

void OutputFile::open(Ctx &ctx, u64 newSize) {
  const string &path = ctx.arg.output;
  size = newSize;
  auto check = [&](bool ok, const char *what) {
    if (!ok)
      fatal(ctx, string(what) + " " + path + ": " + strerror(errno));
  };
  struct stat st;
  bool exists = !stat(path.c_str(), &st);
  if (path == "-" || (exists && !S_ISREG(st.st_mode))) {
    buf = (u8 *)mmap(nullptr, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    check(buf != MAP_FAILED, "cannot map");
    return;
  }
  // Write into the old file if this is its only name and nobody else has it open. open() fails if it is running.
  if (exists && !lstat(path.c_str(), &st) && S_ISREG(st.st_mode) && st.st_nlink == 1 && st.st_uid == geteuid() &&
      st.st_size && (fd = ::open(path.c_str(), O_RDWR | O_CLOEXEC | O_NOFOLLOW)) >= 0) {
    if (!fcntl(fd, F_SETLEASE, F_WRLCK) && !fcntl(fd, F_SETLEASE, F_UNLCK)) {
      overwriting = true;
      oldSize = st.st_size;
      tempPath = path;
      // Until it is complete it is neither an ELF file nor up to date.
      timespec never[2] = {};
      check(pwrite(fd, "\0\0\0", 4, 0) == 4 && !futimens(fd, never), "cannot write");
    } else
      ::close(fd);
  }
  if (!overwriting) {
    tempPath = path + ".tmpXXXXXX";
    fd = mkostemp(tempPath.data(), O_CLOEXEC);
    check(fd >= 0, "failed to open");
  }
  ctx.e.tempFile = tempPath;
  check(!ftruncate(fd, size), "cannot set the size of");
  u8 *p = (u8 *)mmap(nullptr, size + blockSize, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
  check(p != MAP_FAILED, "cannot map");
  buf = (u8 *)mmap((void *)alignTo((u64)p, blockSize), size, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_FIXED, fd, 0);
  check(buf != MAP_FAILED, "cannot map");
#if !defined(YAULD_ASAN) && !defined(YAULD_TSAN)
  struct statfs fs;
  if (fstatfs(fd, &fs) || fs.f_type != 0x01021994 /*TMPFS_MAGIC*/)
    return;
  stopCollapsing = oldSize < size && freeHugeBlocks() < (size - oldSize) / blockSize + 128;
  if (overwriting || !stopCollapsing)
    blockState = alloc<atomic<u8>>(size / blockSize + 1);
#endif
}

void OutputFile::close(Ctx &ctx) {
  auto failed = [&] { fatal(ctx, "failed to write output '" + ctx.arg.output + "': " + strerror(errno)); };
  if (fd < 0) {
    memcpy(buf, ELFMAG, SELFMAG);
    int out = ctx.arg.output == "-" ? 1 : ::open(ctx.arg.output.c_str(), O_WRONLY | O_CLOEXEC);
    if (out < 0)
      failed();
    for (u64 off = 0; off < size;) {
      ssize_t n = ::write(out, buf + off, size - off);
      if (n < 0 && errno != EINTR)
        failed();
      off += std::max<ssize_t>(n, 0);
    }
    return;
  }
  if (!blockState || stopCollapsing || overwriting)
    parallelFor(ctx, divCeil(size, blockSize), [&](size_t b) {
      madvise(buf + b * blockSize, std::min(blockSize, size - b * blockSize), MADV_DONTNEED);
    });
  memcpy(buf, ELFMAG, SELFMAG);
  munmap(buf, size);
  mode_t mask = umask(0);
  umask(mask);
  if (fchmod(fd, (ctx.arg.relocatable ? 0666 : 0777) & ~mask) ||
      (overwriting ? futimens(fd, nullptr) : rename(tempPath.c_str(), ctx.arg.output.c_str())))
    failed();
  ::close(fd); // or the helper of exitFast() has it open for writing, and running the file fails
}

// Exits without waiting until the kernel has freed the memory: a helper process shares it and frees it later.
void yauld::exitFast() {
  fflush(stdout);
#if !defined(YAULD_ASAN) && !defined(YAULD_TSAN)
  int *pipeFds = alloc<int>(2);
  constexpr size_t stackSize = 16384;
  char *stack = alloc<char>(stackSize);
  if (!pipe2(pipeFds, O_CLOEXEC)) {
    auto helper = [](void *arg) -> int {
      // The read ends once every thread of the linker has let go of its descriptors, which is after its memory.
      dup2(*(int *)arg, 0);
      syscall(SYS_close_range, 1, ~0u, 0);
      char c;
      while (::read(0, &c, 1) < 0 && errno == EINTR)
        ;
      syscall(SYS_exit_group, 0);
      return 0;
    };
    clone(helper, (char *)alignTo((u64)stack, 16) + stackSize - 16, CLONE_VM, pipeFds);
  }
#endif
  _exit(0);
}
