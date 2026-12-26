//===- Compress.cpp - SHF_COMPRESSED --------------------------------------===//

// lld: InputSection::decompress, OutputSection::maybeCompress

#include "Compress.h"
#include "Arch.h"
#include <optional>
#include <zlib.h>
#include <zstd.h>

using namespace yauld;

Elf64_Chdr yauld::readChdr(const ObjFile &file, u64 off) {
  const u8 *at = file.data + off;
  if (file.data[EI_CLASS] == ELFCLASS64)
    return read<Elf64_Chdr>(at);
  const Elf32_Chdr chdr = read<Elf32_Chdr>(at);
  return {chdr.ch_type, 0, chdr.ch_size, chdr.ch_addralign};
}

u64 yauld::decompressedSize(const ObjFile &file, u32 header) {
  return readChdr(file, file.shdrs[header].offset).ch_size;
}

const char *yauld::decompress(const ObjFile &file, u32 header, u8 *out) {
  const Shdr &shdr = file.shdrs[header];
  const Elf64_Chdr chdr = readChdr(file, shdr.offset);
  const u32 headerSize = formatOf(file.data).chdr;
  const u8 *in = file.data + shdr.offset + headerSize;
  const size_t inSize = shdr.size - headerSize;
  uLongf outSize = chdr.ch_size;
  if (chdr.ch_type == ELFCOMPRESS_ZSTD) {
    outSize = ZSTD_decompress(out, outSize, in, inSize);
    if (ZSTD_isError(outSize))
      return ZSTD_getErrorName(outSize);
  } else {
    switch (uncompress(out, &outSize, in, inSize)) {
    case Z_OK:
      break;
    case Z_MEM_ERROR:
      return "zlib error: Z_MEM_ERROR";
    case Z_BUF_ERROR:
      return "zlib error: Z_BUF_ERROR";
    case Z_DATA_ERROR:
      return "zlib error: Z_DATA_ERROR";
    default:
      return "zlib error";
    }
  }
  // The data may be shorter than ch_size says.
  memset(out + outSize, 0, chdr.ch_size - outSize);
  return nullptr;
}

// Compression. Threads compress shards of this size, whose concatenation is the result.
constexpr size_t shardSize = 1 << 20;
// More than any compressed shard needs
constexpr size_t shardBufferSize = 2 * shardSize;

static u8 *shardBuffer() {
  static thread_local u8 *buf = alloc<u8>(shardBufferSize);
  return buf;
}

static string_view deflateShard(string_view in, int level, int flush, int &status) {
  // Initializing a stream is slow, so each thread has one that it resets.
  static thread_local z_stream stream;
  static thread_local std::optional<int> streamLevel;
  if (streamLevel == level) {
    deflateReset(&stream);
  } else {
    // The negative number of window bits means neither a header nor a checksum.
    status = deflateInit2(&stream, level, Z_DEFLATED, -15, 8, Z_DEFAULT_STRATEGY);
    if (status != Z_OK)
      return {};
    streamLevel = level;
  }
  stream.next_in = (Bytef *)in.data();
  stream.avail_in = in.size();
  stream.next_out = shardBuffer();
  stream.avail_out = shardBufferSize;
  deflate(&stream, flush);
  return save({(char *)shardBuffer(), size_t(stream.next_out - shardBuffer())});
}

static string_view zstdShard(string_view data, int level) {
  static thread_local ZSTD_CCtx *cctx = ZSTD_createCCtx();
  ZSTD_CCtx_reset(cctx, ZSTD_reset_session_and_parameters);
  ZSTD_CCtx_setParameter(cctx, ZSTD_c_compressionLevel, level);

  // As in lld, start with a small output buffer. With space for the largest possible output, ZSTD_compressStream2()
  // would produce other bytes than in several steps.
  ZSTD_inBuffer in{data.data(), data.size(), 0};
  ZSTD_outBuffer out{shardBuffer(), std::max<size_t>(data.size() / 4, 64), 0};
  while (ZSTD_compressStream2(cctx, &out, &in, ZSTD_e_end))
    if (out.pos == out.size)
      out.size = out.size * 3 / 2;
  return save({(char *)shardBuffer(), out.pos});
}

std::vector<string_view> yauld::compress(Ctx &ctx, string_view data, Compression compression) {
  const bool isZlib = compression.type == ELFCOMPRESS_ZLIB;
  if (isZlib && !compression.level)
    compression.level = Z_BEST_SPEED;

  // The first part is the header.
  const size_t numShards = divCeil(data.size(), shardSize);
  std::vector<string_view> parts(numShards + 1);
  std::vector<u32> checksums(numShards);
  std::vector<int> statuses(numShards, Z_OK);
  parallelFor(ctx, numShards, [&](size_t i) {
    const string_view in = data.substr(i * shardSize, shardSize);
    if (!isZlib) {
      parts[i + 1] = zstdShard(in, compression.level);
      return;
    }
    // Z_SYNC_FLUSH ends at a byte boundary, so that the shards can be concatenated.
    const bool isLast = i + 1 == numShards;
    parts[i + 1] = deflateShard(in, compression.level, isLast ? Z_FINISH : Z_SYNC_FLUSH, statuses[i]);
    checksums[i] = adler32(1, (const Bytef *)in.data(), in.size());
  });
  for (int status : statuses)
    if (status != Z_OK)
      errorOrWarn(ctx, "--compress-sections: deflateInit2 returned " + std::to_string(status));

  string header;
  if (ctx.arch->elf.elfClass == ELFCLASS32) {
    const Elf32_Chdr chdr{compression.type, u32(data.size()), 1};
    header.assign((const char *)&chdr, sizeof chdr);
  } else {
    const Elf64_Chdr chdr{compression.type, 0, data.size(), 1};
    header.assign((const char *)&chdr, sizeof chdr);
  }
  if (isZlib)
    header += "\x78\x01"; // CMF and FLG
  parts[0] = save(header);
  if (isZlib) {
    uLong checksum = 1;
    for (size_t i = 0; i < numShards; ++i)
      checksum = adler32_combine(checksum, checksums[i], std::min(shardSize, data.size() - i * shardSize));
    u32 *bigEndian = alloc<u32>();
    *bigEndian = __builtin_bswap32(checksum);
    parts.push_back({(char *)bigEndian, sizeof *bigEndian});
  }

  // Without a gain, the section remains as it is.
  size_t size = 0;
  for (string_view part : parts)
    size += part.size();
  if (size >= data.size())
    parts.clear();
  return parts;
}
