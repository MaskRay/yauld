//===- Crel.h - Reading of relocation sections ------------------*- C++ -*-===//

#pragma once
#include "Link.h"
#include <span>

namespace yauld {
constexpr u64 malformedCrel = UINT64_MAX;

// Returns the number of relocations in a section, or malformedCrel if it is too small for them.
u64 countCrel(std::span<const u8> contents);

// Decodes the countCrel() relocations of a section. Returns false if it is malformed.
bool decodeCrel(std::span<const u8> contents, Rela *out);

// Copies the relocations of a SHT_RELA or SHT_REL section. The addends of the latter are 0.
void copyRelocs(const ObjFile &file, const Shdr &shdr, std::span<Rela> out);

// Returns the relocations of a section, for those that SectionDigester does not read.
std::vector<Rela> readRelocs(Ctx &ctx, const ObjFile &file, const Shdr &shdr);

void appendSLEB(string &s, i64 value);
// What precedes the relocations in a section
string crelHeader(u64 count);

class CrelEncoder {
public:
  // previous: the relocation before the first one, or zeros
  explicit CrelEncoder(const Rela &previous) : previous(previous) {}
  void add(const Rela &rel);

  string contents;

private:
  Rela previous;
};
} // namespace yauld
