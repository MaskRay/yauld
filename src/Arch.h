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
  const RelClass *classes; // by relocation type
  u32 numClasses;
  // Relocation types for the dynamic loader
  u32 symbolicRel, relativeRel, gotRel, pltRel, tlsGotRel, tlsModuleRel, tlsOffsetRel, tlsDescRel, copyRel,
      irelativeRel;
  u32 abs32Rel;                    // stores an unsigned 32-bit address
  u32 unwindType;                  // the section type that .eh_frame can have in addition to SHT_PROGBITS, or 0
  u32 maxPageSize, commonPageSize; // the defaults, as imageBase
  u64 imageBase;
  bool pltSec; // Symbols have the address of an entry in .plt.sec. .plt only binds lazily.
  u32 pltHeaderSize, pltEntrySize;
  u32 pltSecHeaderSize; // Not 0: entries jump to the header, also those in .iplt.
  u32 featureAnd;       // the type of the GNU property that is the AND of all files
  u8 trap;              // fills gaps in code
  // For --branch-to-branch
  i32 branchAddend;                                         // of a relocation whose target is the symbol itself
  u32 jumpField;                                            // offset of the relocation in a jump
  virtual bool isBranch(const Rela *rels, u32 i) const = 0; // or another use of the symbol as code
  virtual bool isJump(const u8 *loc) const = 0;             // reads one byte
  virtual bool isJumpRel(u32 type) const = 0;

  bool accepts(const Ehdr &eh) const {
    return eh.ident[EI_CLASS] == ELFCLASS64 && eh.ident[EI_DATA] == ELFDATA2LSB && eh.machine == machine;
  }
  RelClass classOf(u32 type) const { return type < numClasses ? classes[type] : CUnknown; }
  bool usesPlt(u32 type) const { return classOf(type) == CPlt || classOf(type) == CGotBasePlt; }
  virtual string relocName(u32 type) const = 0;
  // Whether the instruction at a CGotRelaxed relocation can use the address of a symbol that is not preemptible.
  bool (*relaxesGot)(bool pic, const u8 *loc, const Rela &r);
  virtual u64 threadPointer(u64 tlsAddr, u64 tlsSize, u64 tlsAlign) const = 0;
  // Applies relocations of s to the contents at `at`, whose address is va.
  virtual void relocate(Ctx &ctx, const ObjFile &f, const Sec &s, const Rela *r, const Rela *end, u8 *at,
                        u64 va) const = 0;
  // Stores the value of a relocation in a section without SHF_ALLOC.
  virtual void store(Ctx &ctx, const ObjFile &f, const Sec &s, const Rela &r, u8 *loc, u64 v) const = 0;
  virtual void writePlt(Ctx &ctx) const = 0; // and .plt.sec, .iplt, .got.plt
  // The one with the kind of PLT that the options and ctx.features ask for
  virtual const Arch *withPltOf(const Config &c, u32 features) const = 0;
  // Bits of the GNU property featureAnd: those that the options add, and those of a file. Reports what the file lacks.
  virtual u32 addedFeatures(const Config &c) const = 0;
  virtual u32 featuresOf(Ctx &ctx, const ObjFile &f) const = 0;
};
// Input sections of these types can be mixed in an output section, which then has type SHT_PROGBITS.
inline bool mergesToProgbits(Ctx &ctx, u32 t) {
  return t == SHT_NOBITS || t == SHT_PROGBITS || t == SHT_INIT_ARRAY || t == SHT_PREINIT_ARRAY || t == SHT_FINI_ARRAY ||
         t == SHT_NOTE || t == shtLlvmCfiJumpTable || (t && t == ctx.arch->unwindType);
}

const Arch *getX86_64();
const Arch *findArch(const Ehdr &eh); // null if it is not supported
const Arch *findArch(string_view emulation);
const Arch *findArchOfFormat(string_view outputFormat);
} // namespace yauld
