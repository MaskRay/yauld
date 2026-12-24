//===- BuildId.cpp - --build-id with a hash of the output file ------------===//

#include "Layout.h"
#include "OutputFile.h"
#include <llvm-c/blake3.h>
#define XXH_INLINE_ALL
#include <xxhash.h>

using namespace yauld;

static void computeHash(Ctx &ctx, u8 *dest, const u8 *data, size_t size) {
  if (ctx.arg.buildIdHash == Config::XXH3) {
    write<u64>(dest, XXH3_64bits(data, size));
    return;
  }
  llvm_blake3_hasher hasher;
  llvm_blake3_hasher_init(&hasher);
  llvm_blake3_hasher_update(&hasher, data, size);
  llvm_blake3_hasher_finalize(&hasher, dest, ctx.arg.buildId->size());
}

// The build ID is the hash of the hashes of the chunks. (lld: Writer::writeBuildId and computeHash)
void yauld::writeBuildId(Ctx &ctx) {
  constexpr u64 chunkSize = 1 << 20;
  const size_t numChunks = divCeil(ctx.fileSize, chunkSize);
  const size_t hashSize = ctx.arg.buildId->size();
  u8 *hashes = alloc<u8>(numChunks * hashSize);
  parallelFor(ctx, numChunks, [&](size_t i) {
    const u8 *data = ctx.out.buf + i * chunkSize;
    const u64 size = std::min(chunkSize, ctx.fileSize - i * chunkSize);
    if (i == 0 && !ctx.arg.oformatBinary) {
      // The magic is still missing: OutputFile::close() writes it.
      u8 *copy = alloc<u8>(size);
      memcpy(copy, data, size);
      memcpy(copy, ElfMagic, strlen(ElfMagic));
      data = copy;
    }
    computeHash(ctx, hashes + i * hashSize, data, size);
  });
  computeHash(ctx, synAt(ctx, SynBuildId) + buildIdOffset, hashes, numChunks * hashSize);
}
