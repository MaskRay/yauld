//===- RISCVRelax.h - Linker relaxation for RISC-V --------------*- C++ -*-===//

#pragma once
#include "Layout.h"

namespace yauld {
// What replaces the instructions at a relocation, some of whose bytes may go
enum class Relaxation : u8 {
  None,
  Removed,
  Jal,      // auipc and jalr -> jal
  RvcJump,  // auipc and jalr -> c.j
  FromTp,   // the base register is tp, for %tprel_lo
  FromZero, // the base register is x0, for %lo
};

// Where a symbol starts or ends in a section
struct SymbolAnchor {
  u64 offset;
  ObjFile *file;
  u32 sym; // of the file
  bool isEnd;
};

// A section that relaxation may shrink. The contents and relocations stay, and Sec::size is the size in the output.
struct RelaxedSection {
  ObjFile *file;
  Sec *sec;
  u32 originalSize;
  bool hasRvc;                // may have compressed instructions
  u64 maxRemovable;           // a bound for the number of bytes that can go
  std::span<const Rela> rels; // sorted by offset
  // Per relocation: the number of bytes that go at it and before
  u32 *removed;
  Relaxation *kinds;
  std::vector<SymbolAnchor> anchors; // sorted by offset
  u32 index = 0;                     // in the order of the output
  atomic<int> lastPass{0};           // the last pass that is done with the section

  // Returns how many bytes go before an offset in the input.
  u32 removedBefore(u64 offset) const;
};

// Shrinks sections until their sizes no longer change. (lld: RISCV::relaxOnce)
class RISCVRelaxer {
public:
  explicit RISCVRelaxer(Ctx &ctx) : ctx(ctx) {}
  // Returns whether a section has changed. The caller then assigns addresses.
  bool run();
  // The number of calls to run()
  int pass = 0;

private:
  void findSections();
  void addAnchors();
  bool relax(RelaxedSection &section);
  u32 bytesToAlign(const RelaxedSection &section, u32 i, u64 va);
  u32 relaxCall(RelaxedSection &section, u32 i, u64 va, u32 maxRemoved);
  u64 lastVA(const RelaxedSection &section, u32 i) const;
  u64 currentVA(const RelaxedSection &section, u32 i) const;
  u64 valueOf(const RelaxedSection &section, u32 i) const;

  Ctx &ctx;
  std::vector<RelaxedSection *> sections;      // in the order of the output
  std::vector<const ElfSym *> originalSymbols; // by position in Ctx::liveObjs; ObjFile::syms has the moved ones
  u64 maxRemovable = 0;                        // how far a symbol can move, at most
};

// For -r: sections without linker relaxation have an alignment but no R_RISCV_ALIGN, and would lose the alignment if
// the next link shrinks a section before. Puts enough nops before them, with such a relocation. (lld:
// RISCV::synthesizeAlign)
class AlignSynthesizer {
public:
  explicit AlignSynthesizer(Ctx &ctx) : ctx(ctx) {}
  // Finds the sections, before the first call to assignAddresses().
  void run();
  // Adds the relocations, once the sections have offsets.
  void addRelocations();

private:
  struct Synthesized {
    const ObjFile *file; // of the section that gets the relocation
    const Sec *base;     // that section
    const Sec *aligned;
  };
  void resizeRelocs(const ObjFile &file, const Sec &base, u32 numRel);

  Ctx &ctx;
  std::vector<Synthesized> aligns;
};

// Whether a relocation neither changes anything nor separates its neighbours
bool isIgnored(Ctx &ctx, const Rela &rel);
inline bool isBeforeInSection(const Rela &a, const Rela &b) { return a.offset < b.offset; }
// The upper 20 bits of an address, to which the sign-extended lower 12 bits are added
inline u32 hi20(u32 value) { return (value + 0x800) >> 12; }
inline u32 lo12(u32 value) { return value & 4095; }

inline RelaxedSection *relaxedOf(const ObjFile &file, const Sec &sec) {
  return file.relaxedSecs ? file.relaxedSecs[file.indexOf(&sec)] : nullptr;
}
// Copies the contents without what relaxation removes. Returns the relocations with their offsets in the copy, in the
// same order as those of the section.
std::vector<Rela> copyRelaxed(Ctx &ctx, const RelaxedSection &section, u8 *at);
} // namespace yauld
