//===- Compress.h - SHF_COMPRESSED ----------------------------------------===//

#pragma once
#include "Link.h"

namespace yauld {
// Returns the size without compression, according to the Elf64_Chdr of a section with SHF_COMPRESSED. header: its
// section header index.
u64 decompressedSize(const ObjFile &file, u32 header);
// Decompresses the section to out. Returns an error message or null.
const char *decompress(const ObjFile &file, u32 header, u8 *out);

// Gives some output sections without SHF_ALLOC their compressed contents.
void compressSections(Ctx &ctx);
// Returns the parts of a section with SHF_COMPRESSED: the Elf64_Chdr, compressed shards and a checksum. Returns none if
// the section would not be smaller.
std::vector<string_view> compress(Ctx &ctx, string_view data, Compression compression);
} // namespace yauld
