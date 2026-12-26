//===- Crel.cpp - Reading of relocation sections --------------------------===//
//
// SHT_CREL starts with the ULEB128 number of relocations * 8 + a flag for addends * 4 + a shift for offsets. In each
// relocation, the first byte has flags for the members that differ from those of the previous one, and the low bits of
// the difference of the offsets. The other bits follow as ULEB128 if bit 7 is set, then the differences of the members
// as SLEB128.
//
//===----------------------------------------------------------------------===//

#include "Crel.h"
#include "DWARF.h"

using namespace yauld;

// Reads a LEB128 number. A last byte of `negativeFrom` or more makes the number negative: 64 for SLEB128, 128 for
// ULEB128. Sets `pos` to null if the number is malformed.
static inline u64 readLEB(const u8 *&pos, const u8 *end, u32 negativeFrom) {
  u64 value = 0;
  for (u32 shift = 0; pos != end && shift < 64; shift += 7) {
    const u32 byte = *pos++;
    if (byte < 128)
      return value | (u64(byte) - (byte >= negativeFrom ? 128 : 0)) << shift;
    value |= u64(byte - 128) << shift;
  }
  pos = nullptr;
  return 0;
}
static inline u64 readULEB(const u8 *&pos, const u8 *end) { return readLEB(pos, end, 128); }
static inline u64 readSLEB(const u8 *&pos, const u8 *end) { return readLEB(pos, end, 64); }

u64 yauld::countCrel(std::span<const u8> contents) {
  const u8 *pos = contents.data();
  const u8 *end = pos + contents.size();
  const u64 count = readULEB(pos, end) / 8;
  // Each relocation has at least one byte.
  return pos && count <= u64(end - pos) ? count : malformedCrel;
}

// llvm: decodeCrel
bool yauld::decodeCrel(std::span<const u8> contents, Rela *out) {
  const u8 *pos = contents.data();
  const u8 *end = pos + contents.size();
  const u64 header = readULEB(pos, end);
  const bool hasAddends = header & 4;
  const u32 numFlags = hasAddends ? 3 : 2;
  const u32 shift = header & 3;

  u64 offset = 0;
  Rela rel{};
  for (Rela *outEnd = out + header / 8; out != outEnd; ++out) {
    if (pos == end)
      return false;
    const u32 byte = *pos++;
    offset += byte >> numFlags;
    if (byte & 0x80)
      offset += (readULEB(pos, end) << (7 - numFlags)) - (0x80 >> numFlags);
    if (pos && byte & 1)
      rel.sym += readSLEB(pos, end);
    if (pos && byte & 2)
      rel.type += readSLEB(pos, end);
    if (pos && byte & 4 && hasAddends)
      rel.addend += readSLEB(pos, end);
    if (!pos)
      return false;
    rel.offset = offset << shift;
    *out = rel;
  }
  return true;
}

void yauld::copyRelocs(const ObjFile &file, const Shdr &shdr, std::span<Rela> out) {
  const u8 *at = file.data + shdr.offset;
  const ElfFormat &elf = formatOf(file.data);
  if (shdr.type == SHT_RELA) {
    memcpy(out.data(), at, out.size_bytes());
    if (elf.isBigEndian)
      for (Rela &rel : out)
        swapBytes(rel);
    return;
  }
  for (Rela &rel : out) {
    if (elf.elfClass == ELFCLASS32) {
      const Rel32 in = read<Rel32>(at, elf.isBigEndian);
      rel = {in.offset, in.info & 0xff, in.info >> 8, 0};
    } else {
      memcpy(&rel, at, elf.rel);
      if (elf.isBigEndian)
        swapBytes(rel);
      rel.addend = 0;
    }
    at += elf.rel;
  }
}

std::vector<Rela> yauld::readRelocs(Ctx &ctx, const ObjFile &file, const Shdr &shdr) {
  if (shdr.offset > file.size || shdr.size > file.size - shdr.offset)
    failFile(ctx, file, "a section extends past the end of the file");
  if (shdr.type != SHT_CREL) {
    std::vector<Rela> rels(shdr.size / (shdr.type == SHT_REL ? formatOf(file.data).rel : sizeof(Rela)));
    copyRelocs(file, shdr, rels);
    return rels;
  }
  const std::span contents(file.data + shdr.offset, shdr.size);
  const u64 count = countCrel(contents);
  std::vector<Rela> rels(count == malformedCrel ? 0 : count);
  if (count == malformedCrel || !decodeCrel(contents, rels.data()))
    failFile(ctx, file, "malformed SHT_CREL section");
  return rels;
}

string yauld::crelHeader(u64 count) {
  string header;
  dwarf::appendULEB(header, count * 8 + 4);
  return header;
}

void yauld::appendSLEB(string &s, i64 value) {
  for (; value < -64 || value > 63; value >>= 7)
    s += char(value | 0x80);
  s += char(value & 0x7f);
}

// llvm: encodeCrel
void CrelEncoder::add(const Rela &rel) {
  const u64 distance = rel.offset - previous.offset;
  const u32 changes =
      (rel.sym != previous.sym ? 1 : 0) | (rel.type != previous.type ? 2 : 0) | (rel.addend != previous.addend ? 4 : 0);
  if (distance < 16) {
    contents += char(distance << 3 | changes);
  } else {
    contents += char(0x80 | (distance & 15) << 3 | changes);
    dwarf::appendULEB(contents, distance >> 4);
  }
  if (changes & 1)
    appendSLEB(contents, i32(rel.sym - previous.sym));
  if (changes & 2)
    appendSLEB(contents, i32(rel.type - previous.type));
  if (changes & 4)
    appendSLEB(contents, u64(rel.addend) - u64(previous.addend));
  previous = rel;
}
