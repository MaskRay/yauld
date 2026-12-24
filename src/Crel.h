//===- Crel.h - Compact relocations (SHT_CREL) ------------------*- C++ -*-===//

#pragma once
#include "Base.h"
#include <span>

namespace yauld {
struct Ctx;
struct ObjFile;

constexpr u64 malformedCrel = UINT64_MAX;

// Returns the number of relocations in a section, or malformedCrel if it is too small for them.
u64 countCrel(std::span<const u8> contents);

// Decodes the countCrel() relocations of a section. Returns false if it is malformed.
bool decodeCrel(std::span<const u8> contents, Rela *out);

// Returns the relocations of a SHT_RELA or SHT_CREL section, for those that SectionDigester does not read.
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

// Gives SHT_CREL output sections, which -r and --emit-relocs create, their contents and sizes.
void encodeCrels(Ctx &ctx);
} // namespace yauld
