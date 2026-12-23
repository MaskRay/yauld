#pragma once
#include "Base.h"

namespace yauld {
constexpr u64 blockSize = 2 << 20;

// The mapping of the output file.
struct OutputFile {
  u8 *buf = nullptr;
  void open(Ctx &ctx, u64 size);
  void close(Ctx &ctx);
  // Must precede the first write to the range.
  void prepare(u64 off, u64 n) {
    if (blockState && n && off < size) // not for SynPlace::discarded
      for (u64 b = off / blockSize; b <= (off + n - 1) / blockSize; ++b)
        if (unlikely(blockState[b].load(acquire) != 2))
          prepareBlock(b);
  }
  // Fills the space between two sections or parts of one.
  void fillGap(u64 off, u64 end, int byte = 0) {
    if ((byte || overwriting) && off < end) {
      prepare(off, end - off);
      memset(buf + off, byte, end - off);
    }
  }

private:
  void prepareBlock(u64 b);
  bool overwriting = false;         // the file has old contents: gaps need zeros
  atomic<u8> *blockState = nullptr; // null: blocks need no preparation
  string tempPath;
  int fd = -1; // -1: the output is no regular file, and close() writes it
  u64 size = 0, oldSize = 0;
  atomic<bool> stopCollapsing{false};
};
[[noreturn]] void exitFast();
} // namespace yauld
