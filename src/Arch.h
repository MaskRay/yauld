//===- Arch.h - The interface of a target -----------------------*- C++ -*-===//

#pragma once
#include "Link.h"

namespace yauld {
// What a relocation asks of the linker. The scans decide by this class only.
enum RelClass : u8 {
  CNone,
  CPc,  // S + A - P
  CPlt, // the same, may go through a PLT entry
  // Classes up to here need nothing if the symbol is in the output.
  CAbs,        // S + A in less than a word, or part of it
  CWord,       // S + A in a word: may be dynamic
  CGotRelaxed, // a GOT load that Arch::relaxesGot() may do without
  CGot,
  CTlsLe,   // offset from the thread pointer
  CTlsOff,  // offset in the TLS segment; in code, as CTlsLe after the relaxation of CTlsLd
  CSize,    // the size of the symbol plus A: may be dynamic
  CTlsIe,   // the GOT entry with that offset
  CTlsDesc, // the GOT entries with a TLS descriptor
  CTlsDescCall,
  CTlsGd,
  CTlsLd, // with CTlsGd, the relocation of the call to __tls_get_addr follows
  // Relative to _GLOBAL_OFFSET_TABLE_
  CGotBasePc,  // GOT + A - P
  CGotBaseRel, // S + A - GOT
  CGotBaseGot, // the address of the GOT entry + A - GOT
  CGotBasePlt, // as CGotBaseRel, may refer to a PLT entry
  CUnknown,    // not for relocatable files
};

// A target. The virtual functions are called for a pass or a section, not for each relocation.
struct Arch {
  u16 machine;
  std::vector<string_view> emulations; // values of -m
  string_view outputFormat;
  // Defaults
  u32 maxPageSize;
  u32 commonPageSize;
  u64 imageBase;
  u8 trap; // fills gaps in code

  // The class of each relocation type
  const RelClass *classes;
  u32 numClasses;

  // Relocation types for the dynamic loader
  u32 symbolicRel;
  u32 relativeRel;
  u32 gotRel;
  u32 pltRel;
  u32 copyRel;
  u32 irelativeRel;
  u32 tlsGotRel;
  u32 tlsModuleRel;
  u32 tlsOffsetRel;
  u32 tlsDescRel;
  // Stores an unsigned 32-bit address.
  u32 abs32Rel;

  // The section type that .eh_frame can have in addition to SHT_PROGBITS, or 0
  u32 unwindType;
  // The type of the GNU property that is the AND of all files
  u32 featureAnd;

  // Whether symbols have the address of an entry in .plt.sec, while .plt only binds lazily.
  bool pltSec;
  u32 pltHeaderSize;
  u32 pltEntrySize;
  // If this is not 0, entries jump to the header, also those in .iplt.
  u32 pltSecHeaderSize;

  // For --branch-to-branch

  // The addend of a relocation whose target is the symbol itself
  i32 branchAddend;
  // The offset of the relocation in a jump
  u32 jumpField;
  // Whether a relocation is that of a branch, or of another use of the symbol as code
  virtual bool isBranch(const Rela *rels, u32 i) const = 0;
  // Whether there is a jump. Reads one byte.
  virtual bool isJump(const u8 *loc) const = 0;
  virtual bool isJumpRel(u32 type) const = 0;

  bool accepts(const Ehdr &ehdr) const {
    return ehdr.ident[EI_CLASS] == ELFCLASS64 && ehdr.ident[EI_DATA] == ELFDATA2LSB && ehdr.machine == machine;
  }
  RelClass classOf(u32 type) const { return type < numClasses ? classes[type] : CUnknown; }
  bool usesPlt(u32 type) const { return classOf(type) == CPlt || classOf(type) == CGotBasePlt; }
  virtual string relocName(u32 type) const = 0;
  // Whether the instruction at a CGotRelaxed relocation can use the address of a symbol that is not preemptible.
  bool (*relaxesGot)(bool pic, const u8 *loc, const Rela &rel);
  virtual u64 threadPointer(u64 tlsAddr, u64 tlsSize, u64 tlsAlign) const = 0;

  // Applies relocations of a section to the contents at `at`, whose address is va.
  virtual void relocate(Ctx &ctx, const ObjFile &file, const Sec &sec, const Rela *rel, const Rela *end, u8 *at,
                        u64 va) const = 0;
  // Stores the value of a relocation in a section without SHF_ALLOC.
  virtual void store(Ctx &ctx, const ObjFile &file, const Sec &sec, const Rela &rel, u8 *loc, u64 value) const = 0;
  // Writes .plt, .plt.sec, .iplt and .got.plt.
  virtual void writePlt(Ctx &ctx) const = 0;

  // Returns the target with the kind of PLT that the options and Ctx::features ask for.
  virtual const Arch *withPltOf(const Config &config, u32 features) const = 0;
  // Returns the bits of the GNU property featureAnd that the options add.
  virtual u32 addedFeatures(const Config &config) const = 0;
  // Returns those of a file. Reports what it lacks.
  virtual u32 featuresOf(Ctx &ctx, const ObjFile &file) const = 0;
};

// Input sections of these types can be mixed in an output section, which then has type SHT_PROGBITS.
inline bool mergesToProgbits(Ctx &ctx, u32 type) {
  switch (type) {
  case SHT_NOBITS:
  case SHT_PROGBITS:
  case SHT_INIT_ARRAY:
  case SHT_PREINIT_ARRAY:
  case SHT_FINI_ARRAY:
  case SHT_NOTE:
  case shtLlvmCfiJumpTable:
    return true;
  default:
    return type && type == ctx.arch->unwindType;
  }
}

const Arch *getX86_64();
// These return null if the target is not supported.
const Arch *findArch(const Ehdr &ehdr);
const Arch *findArch(string_view emulation);
const Arch *findArchOfFormat(string_view outputFormat);
} // namespace yauld
