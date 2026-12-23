// SHF_COMPRESSED (lld: InputSection::decompress, OutputSection::maybeCompress)
#include "Compress.h"
#include <zlib.h>
#include <zstd.h>

using namespace yauld;

u64 yauld::decompressedSize(const ObjFile &f, u32 header) {
  return read<Elf64_Chdr>(f.data + f.shdrs[header].offset).ch_size;
}

const char *yauld::decompress(const ObjFile &f, u32 header, u8 *out) {
  const Shdr &sh = f.shdrs[header];
  const Elf64_Chdr h = read<Elf64_Chdr>(f.data + sh.offset);
  const u8 *in = f.data + sh.offset + sizeof h;
  size_t size = sh.size - sizeof h;
  uLongf n = h.ch_size;
  if (h.ch_type == ELFCOMPRESS_ZSTD) {
    n = ZSTD_decompress(out, n, in, size);
    if (ZSTD_isError(n))
      return ZSTD_getErrorName(n);
  } else if (int e = uncompress(out, &n, in, size))
    return e == Z_MEM_ERROR    ? "zlib error: Z_MEM_ERROR"
           : e == Z_BUF_ERROR  ? "zlib error: Z_BUF_ERROR"
           : e == Z_DATA_ERROR ? "zlib error: Z_DATA_ERROR"
                               : "zlib error";
  memset(out + n, 0, h.ch_size - n);
  return nullptr;
}

constexpr size_t shardSize = 1 << 20;

// More than any compressed shard needs
static u8 *shardBuffer() {
  static thread_local u8 *buf = alloc<u8>(2 * shardSize);
  return buf;
}
static string_view copyOf(const u8 *p, size_t n) { return {(char *)memcpy(alloc<u8>(n), p, n), n}; }

static string_view deflateShard(Ctx &ctx, string_view in, int level, int flush) {
  static thread_local z_stream s;
  static thread_local int readyLevel = -1;
  if (readyLevel == level)
    deflateReset(&s);
  else if (int e = deflateInit2(&s, level, Z_DEFLATED, -15 /* no header or checksum */, 8, Z_DEFAULT_STRATEGY)) {
    error(ctx, "--compress-sections: deflateInit2 returned " + std::to_string(e));
    return {};
  } else
    readyLevel = level;
  s.next_in = (Bytef *)in.data();
  s.avail_in = in.size();
  s.next_out = shardBuffer();
  s.avail_out = 2 * shardSize;
  deflate(&s, flush);
  return copyOf(shardBuffer(), s.next_out - shardBuffer());
}

static string_view zstdShard(string_view in, int level) {
  static thread_local ZSTD_CCtx *c = ZSTD_createCCtx();
  ZSTD_CCtx_reset(c, ZSTD_reset_session_and_parameters);
  ZSTD_CCtx_setParameter(c, ZSTD_c_compressionLevel, level);
  ZSTD_inBuffer from{in.data(), in.size(), 0};
  // With space for the largest possible output, ZSTD_compressStream2 would produce other bytes than in several steps.
  ZSTD_outBuffer to{shardBuffer(), std::max<size_t>(in.size() / 4, 64), 0};
  while (ZSTD_compressStream2(c, &to, &from, ZSTD_e_end))
    if (to.pos == to.size)
      to.size = to.size * 3 / 2;
  return copyOf(shardBuffer(), to.pos);
}

std::vector<string_view> yauld::compress(Ctx &ctx, string_view data, Compression c) {
  const size_t n = divCeil(data.size(), shardSize);
  std::vector<string_view> parts(n + 1);
  std::vector<u32> sums(n);
  const bool zlib = c.type == ELFCOMPRESS_ZLIB;
  if (zlib && !c.level)
    c.level = Z_BEST_SPEED;
  parallelFor(ctx, n, [&](size_t i) {
    string_view in = data.substr(i * shardSize, shardSize);
    // Z_SYNC_FLUSH ends at a byte boundary, so that the shards can be concatenated.
    parts[i + 1] = zlib ? deflateShard(ctx, in, c.level, i + 1 < n ? Z_SYNC_FLUSH : Z_FINISH) : zstdShard(in, c.level);
    if (zlib)
      sums[i] = adler32(1, (const Bytef *)in.data(), in.size());
  });

  struct Header {
    Elf64_Chdr chdr;
    u8 zlib[2]; // CMF and FLG
  } &h = *alloc<Header>();
  h = {{c.type, 0, data.size(), 1}, {0x78, 1}};
  parts[0] = {(char *)&h, sizeof h.chdr + (zlib ? 2 : 0)};
  if (zlib) {
    uLong sum = 1;
    for (size_t i = 0; i < n; ++i)
      sum = adler32_combine(sum, sums[i], std::min(shardSize, data.size() - i * shardSize));
    u32 *bigEndian = alloc<u32>();
    *bigEndian = __builtin_bswap32(sum);
    parts.push_back({(char *)bigEndian, 4});
  }
  size_t size = 0;
  for (string_view p : parts)
    size += p.size();
  if (size >= data.size())
    parts.clear();
  return parts;
}
