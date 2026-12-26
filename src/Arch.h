//===- Arch.h - The interface of a target -----------------------*- C++ -*-===//

#pragma once
#include "Link.h"
#include <span>

namespace yauld {
// What a relocation asks of the linker. The scans decide by this class only.
enum RelClass : u8 {
  CNone,
  CLow, // the lowest 12 bits of S + A, which do not depend on where the output is loaded
  // S + A is part of a difference of two addresses, which one more relocation at the same place completes.
  CDiff,    // of a size that the type tells
  CUlebSet, // of a ULEB128. A CUlebSub follows.
  CUlebSub,
  CPc,  // S + A - P, also in pages
  CPlt, // the same, may go through a PLT entry
  // Classes up to here need nothing if the symbol is in the output.
  CAbs,        // S + A in less than a word, or part of it
  CWord,       // S + A in a word: may be dynamic
  CGotRelaxed, // a GOT load that Arch::relaxesGot() may do without
  CGot,
  CPltAddress, // as CPlt, the result may be the target of an indirect branch
  CTlsLe,      // offset from the thread pointer
  CTlsOff,     // offset in the TLS segment; in code, as CTlsLe after the relaxation of CTlsLd
  CSize,       // the size of the symbol plus A: may be dynamic
  CTlsIe,      // the GOT entry with that offset
  CTlsIeOnly,  // the same, but an executable has it, too
  CTlsDesc,    // the GOT entries with a TLS descriptor
  CTlsDescCall,
  CTlsGdOnly, // the GOT entries for __tls_get_addr, also in an executable
  CTlsGd,
  CTlsLd,     // with CTlsGd, the relocation of the call to __tls_get_addr follows
  CTlsLdOnly, // the same, also in an executable, without that relocation
  CHint,     // matters for relaxation only
  CRelax,    // allows to relax the relocation before it
  CTlsDebug, // the offset in the TLS segment, only in sections without SHF_ALLOC
  // Relative to _GLOBAL_OFFSET_TABLE_
  CGotBasePc,  // GOT + A - P
  CGotBaseRel, // S + A - GOT
  CGotBaseGot, // the address of the GOT entry + A - GOT
  CGotBasePlt, // as CGotBaseRel, may refer to a PLT entry
  CUnsupported,
  CUnknown, // not for relocatable files
};

// A target. The virtual functions are called for a pass or a section, not for each relocation.
struct Arch {
  u16 machine;
  ElfFormat elf = elf64;
  // Whether relocation sections are SHT_REL: the contents of the sections have the addends. This is also the default
  // for dynamic relocations.
  bool usesRel;
  std::vector<string_view> emulations; // values of -m
  std::vector<string_view> outputFormats;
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
  // Store an address in 4 and in 8 bytes.
  u32 abs32Rel;
  u32 abs64Rel = ~0u; // if there is one
  // What DTPREL relocations and the GOT entries like them subtract
  u32 dtpBias;

  // The SHF_* for SMachine, which no other target supports
  u64 machineFlag;
  // Whether an output section has the flag only if all of its input sections do
  bool machineFlagIsCommon;
  // The section type that .eh_frame can have in addition to SHT_PROGBITS, or 0
  u32 unwindType;
  // The distance between the sections for range extension thunks, or 0 if there are no thunks
  u32 thunkSpacing;
  // Returns how far a branch with the relocation type goes back, or 0 if it cannot go to a thunk.
  virtual u64 branchRange(u32 type) const { return 0; }
  // The type of the GNU property that is the AND of all files
  u32 featureAnd;

  // Whether _GLOBAL_OFFSET_TABLE_ is the start of .got.plt instead of .got
  bool gotBaseInGotPlt;
  // The number of entries before those for symbols. The first one of .got has the address of .dynamic.
  u32 gotHeaderEntries;
  u32 gotPltHeaderEntries;
  // Whether symbols have the address of an entry in .plt.sec, while .plt only binds lazily.
  bool pltSec;
  u32 pltHeaderSize;
  u32 pltEntrySize;
  // If this is not 0, entries jump to the header, also those in .iplt.
  u32 pltSecHeaderSize;
  // Local symbols that tell code from data, of the header of .plt and of the entries of .plt and .iplt. As in lld, only
  // ARM has them.
  struct MappingSymbol {
    string_view name;
    u32 offset;
  };
  std::vector<MappingSymbol> pltHeaderSymbols;
  std::vector<MappingSymbol> pltEntrySymbols;

  // For --branch-to-branch, which has no effect without isBranch()

  // Whether the addend of a branch selects the target, instead of being a constant of the instruction or the data
  virtual bool addendIsOffset(u32 type, bool isSectionSymbol) const { return false; }
  // Whether a branch keeps its relocation type if it is redirected to the target of a jump
  bool keepsBranchType;
  // The addend of a relocation whose target is the symbol itself
  i32 branchAddend;
  // The offset of the relocation in a jump
  u32 jumpField;
  // Whether a relocation is that of a branch, or of another use of the symbol as code
  virtual bool isBranch(const Rela *rels, u32 i) const { return false; }
  // Whether there is a jump. Reads one byte.
  virtual bool isJump(const u8 *loc) const { return false; }
  virtual bool isJumpRel(u32 type) const { return false; }

  // data: an ELF file
  bool accepts(const u8 *data) const {
    static_assert(offsetof(Ehdr, machine) == offsetof(Ehdr32, machine));
    return data[EI_CLASS] == elf.elfClass && isBigEndian(data) == elf.isBigEndian &&
           read<u16>(data + offsetof(Ehdr, machine), elf.isBigEndian) == machine;
  }
  RelClass classOf(u32 type) const { return type < numClasses ? classes[type] : CUnknown; }
  bool usesPlt(u32 type) const {
    const RelClass cls = classOf(type);
    return cls == CPlt || cls == CPltAddress || cls == CGotBasePlt;
  }
  virtual string relocName(u32 type) const = 0;
  // With usesRel, sets the addends of the relocations of a section, and replaces the types that options define.
  virtual void readAddends(Ctx &ctx, std::span<const u8> contents, std::span<Rela> rels) const {}
  // Whether the instruction at a CGotRelaxed relocation can use the address of a symbol that is not preemptible.
  bool (*relaxesGot)(bool pic, const u8 *loc, const Rela &rel);
  // Returns e_flags, after a check that the files can be linked with each other.
  virtual u32 elfFlags(Ctx &ctx) const { return 0; }
  virtual u64 threadPointer(u64 tlsAddr, u64 tlsSize, u64 tlsAlign) const = 0;

  // Applies relocations of a section to the contents at `at`, whose address is va.
  virtual void relocate(Ctx &ctx, const ObjFile &file, const Sec &sec, const Rela *rel, const Rela *end, u8 *at,
                        u64 va) const = 0;
  // Applies all relocations of a section, some of which ObjFile::redirects replaces.
  virtual void relocateRedirected(Ctx &ctx, const ObjFile &file, const Sec &sec, u8 *at, u64 va) const;
  // Returns an addition to the message about a value that is out of range. targetFlags: of the output section with it
  virtual const char *rangeNote(u32 type, u64 targetFlags) const { return ""; }
  // Whether sections without SHF_ALLOC can have the relocation type
  virtual bool isDebugRel(u32 type) const { return true; }
  // Stores the value of a relocation in a section without SHF_ALLOC.
  virtual void store(Ctx &ctx, const ObjFile &file, const Sec &sec, const Rela &rel, u8 *loc, u64 value) const = 0;
  // Reads a section of a type from SHT_LOPROC on. Returns whether it is only for the linker.
  virtual bool readSection(ObjFile &file, u32 type, std::span<const u8> contents) const { return false; }
  // Writes .plt, .plt.sec, .iplt and .got.plt.
  virtual void writePlt(Ctx &ctx) const = 0;

  // Returns the target with the instructions that the build attributes of the files allow.
  virtual const Arch *withAttributesOf(Ctx &ctx) const { return this; }
  // Returns the target with the kind of PLT that the options and Ctx::features ask for.
  virtual const Arch *withPltOf(const Config &config, u32 features) const { return this; }
};

// Accesses to data, and to ARM code, in the byte order of the target. Other code and .gdb_index are little-endian.
template <class T> T read(Ctx &ctx, const void *p) { return read<T>(p, ctx.arch->elf.isBigEndian); }
template <class T> void write(Ctx &ctx, void *p, std::type_identity_t<T> value) {
  write<T>(p, value, ctx.arch->elf.isBigEndian);
}
template <class T> void writeArray(Ctx &ctx, u8 *at, const T *values, size_t numValues) {
  if (likely(!ctx.arch->elf.isBigEndian)) {
    if (numValues)
      memcpy(at, values, numValues * sizeof(T));
    return;
  }
  for (size_t i = 0; i < numValues; ++i)
    write<T>(at + i * sizeof(T), values[i], /*isBigEndian=*/true);
}

// Writes an address or a similar number to the output.
inline void writeWord(Ctx &ctx, u8 *at, u64 value) {
  if (ctx.arch->elf.word == 8)
    write<u64>(ctx, at, value);
  else
    write<u32>(ctx, at, value);
}

// Returns the flags of an output section with sections that have the flags a and b.
inline u64 mergeOutFlags(Ctx &ctx, u64 a, u64 b) {
  const u64 common = ctx.arch->machineFlagIsCommon ? ctx.arch->machineFlag : 0;
  return (a | b) & ~((a ^ b) & common);
}

// Input sections of these types can be mixed in an output section, which then has type SHT_PROGBITS.
inline bool mergesToProgbits(Ctx &ctx, u32 type) {
  switch (type) {
  case SHT_NOBITS:
  case SHT_PROGBITS:
  case SHT_INIT_ARRAY:
  case SHT_PREINIT_ARRAY:
  case SHT_FINI_ARRAY:
  case SHT_NOTE:
  case SHT_LLVM_CFI_JUMP_TABLE:
    return true;
  default:
    return type && type == ctx.arch->unwindType;
  }
}

const Arch *getX86_64();
const Arch *getAArch64();
const Arch *getAArch64BE();
const Arch *getRISCV();
const Arch *getARM();
const Arch *getARMBE();
// These return null if the target is not supported.
const Arch *findArch(const u8 *data);
const Arch *findArch(string_view emulation);
const Arch *findArchOfFormat(string_view outputFormat);
} // namespace yauld
