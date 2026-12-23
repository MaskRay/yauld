// --build-id with a hash of the output file
#include "Layout.h"
#include "OutputFile.h"
#include <llvm-c/blake3.h>
#define XXH_INLINE_ALL
#include <xxhash.h>

using namespace yauld;

static void hash(Ctx &ctx, u8 *dest, const u8 *p, size_t n) {
  if (ctx.arg.buildIdHash == Config::XXH3) {
    u64 h = XXH3_64bits(p, n);
    memcpy(dest, &h, sizeof h);
    return;
  }
  llvm_blake3_hasher hasher;
  llvm_blake3_hasher_init(&hasher);
  llvm_blake3_hasher_update(&hasher, p, n);
  llvm_blake3_hasher_finalize(&hasher, dest, ctx.arg.buildId->size());
}

// lld: Writer::writeBuildId and computeHash. The hash of the hashes of the chunks.
void yauld::writeBuildId(Ctx &ctx) {
  constexpr u64 chunk = 1 << 20;
  const size_t n = divCeil(ctx.fileSize, chunk), size = ctx.arg.buildId->size();
  u8 *hashes = alloc<u8>(n * size);
  parallelFor(ctx, n, [&](size_t i) {
    const u8 *p = ctx.out.buf + i * chunk;
    u64 len = std::min(chunk, ctx.fileSize - i * chunk);
    if (!i) { // OutputFile::close() writes the magic
      u8 *first = alloc<u8>(len);
      memcpy(first, p, len);
      p = (u8 *)memcpy(first, ELFMAG, SELFMAG);
    }
    hash(ctx, hashes + i * size, p, len);
  });
  hash(ctx, synAt(ctx, SynBuildId) + buildIdOffset, hashes, n * size);
}
