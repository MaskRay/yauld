//===- Compress.h - SHF_COMPRESSED ------------------------------*- C++ -*-===//

#pragma once
#include "Link.h"

namespace yauld {
// Reads the header of a section with SHF_COMPRESSED at an offset.
Elf64_Chdr readChdr(const ObjFile &file, u64 off);
// Returns the size without compression, according to the header of a section with SHF_COMPRESSED. header: its
// section header index.
u64 decompressedSize(const ObjFile &file, u32 header);
// Decompresses the section to out. Returns an error message or null.
const char *decompress(const ObjFile &file, u32 header, u8 *out);

// Returns the parts of a section with SHF_COMPRESSED: the header, compressed shards and a checksum. Returns none if
// the section would not be smaller.
std::vector<string_view> compress(Ctx &ctx, string_view data, Compression compression);
} // namespace yauld
