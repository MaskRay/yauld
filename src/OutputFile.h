//===- OutputFile.h ---------------------------------------------*- C++ -*-===//

#pragma once

#include "Support/Base.h"

namespace yauld {
// The unit in which the output file gets its pages: a huge page.
constexpr u64 blockSize = 2 << 20;

// The mapping of the output file. Tasks write to it in parallel.
class OutputFile {
public:
  void open(Ctx &ctx, u64 newSize);
  // Writes the magic number, with which the file becomes valid, and moves the file to its place.
  void close(Ctx &ctx);

  // Must precede the first write to the range [off, off + n).
  void prepare(u64 off, u64 n) {
    // SynPlace::discarded is not in the file.
    if (!blockState || !n || off >= size)
      return;
    for (u64 block = off / blockSize; block <= (off + n - 1) / blockSize; ++block)
      if (unlikely(blockState[block].load(acquire) != Prepared))
        prepareBlock(block);
  }

  // Fills the space between two sections or parts of one.
  void fillGap(u64 off, u64 end, int byte = 0) {
    const bool hasZeros = !byte && !overwriting;
    if (hasZeros || off >= end)
      return;
    prepare(off, end - off);
    memset(buf + off, byte, end - off);
  }

  bool contains(const void *at) const { return at >= buf && at < buf + size; }

  u8 *buf = nullptr;

private:
  enum BlockState : u8 { Untouched, InProgress, Prepared };

  void prepareBlock(u64 block);
  bool openOldFile(Ctx &ctx);
  void writeBuffer(Ctx &ctx);
  void writeMagic(Ctx &ctx);

  // The file has its old contents: gaps need zeros.
  bool overwriting = false;
  // A BlockState for each block, or null: blocks need no preparation.
  atomic<u8> *blockState = nullptr;
  string tempPath;
  // -1: the output is no regular file, and close() writes the buffer to it.
  int fd = -1;
  u64 size = 0;
  u64 oldSize = 0;
  // Huge pages have run out, or they are slow to get.
  atomic<bool> stopCollapsing{false};
};

[[noreturn]] void exitFast(Ctx &ctx);
} // namespace yauld
