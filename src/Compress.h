#pragma once
#include "Link.h"

namespace yauld {
// The size without compression that the Elf64_Chdr of a section with SHF_COMPRESSED has.
u64 decompressedSize(const ObjFile &f, u32 header);
// Decompresses it to out. Returns an error message or null.
const char *decompress(const ObjFile &f, u32 header, u8 *out);

// Gives some output sections without SHF_ALLOC their compressed contents.
void compressSections(Ctx &ctx);
// The parts of a section with SHF_COMPRESSED: the Elf64_Chdr, compressed shards and a checksum. Empty if it would not
// be smaller.
std::vector<string_view> compress(Ctx &ctx, string_view data, Compression c);
} // namespace yauld
