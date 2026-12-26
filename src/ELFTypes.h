//===- ELFTypes.h - The structures of ELF files -----------------*- C++ -*-===//

#pragma once
#include "Support/Base.h"
#include "llvm/BinaryFormat/ELF.h"
#include <type_traits>

namespace yauld {
using namespace llvm::ELF;

// ELF structures as they are in a file: unaligned.
struct [[gnu::packed]] Ehdr {
  u8 ident[16];
  u16 type, machine;
  u32 version;
  u64 entry, phoff, shoff;
  u32 flags;
  u16 ehsize, phentsize, phnum, shentsize, shnum, shstrndx;
};
struct [[gnu::packed]] Shdr {
  u32 name, type;
  u64 flags, addr, offset, size;
  u32 link, info;
  u64 addralign, entsize;
};
struct [[gnu::packed]] Phdr {
  u32 type, flags;
  u64 offset, vaddr, paddr, filesz, memsz, align;
};
struct [[gnu::packed]] ElfSym {
  u32 name;
  u8 info, other;
  u16 shndx;
  u64 value, size;
  u8 type() const { return info & 15; }
  u8 binding() const { return info >> 4; }
};
struct [[gnu::packed]] Rela {
  u64 offset;
  u32 type, sym;
  i64 addend;
};
// llvm/BinaryFormat/ELF.h has all other Elf64_* structures.
struct Elf64_Verdef {
  u16 vd_version, vd_flags, vd_ndx, vd_cnt;
  u32 vd_hash, vd_aux, vd_next;
};
struct Elf64_Verdaux {
  u32 vda_name, vda_next;
};
struct Elf64_Verneed {
  u16 vn_version, vn_cnt;
  u32 vn_file, vn_aux, vn_next;
};
struct Elf64_Vernaux {
  u32 vna_hash;
  u16 vna_flags, vna_other;
  u32 vna_name, vna_next;
};
static_assert(sizeof(Ehdr) == 64 && sizeof(Shdr) == 64 && sizeof(Phdr) == 56 && sizeof(ElfSym) == 24 &&
              sizeof(Rela) == 24);

// The structures of 32-bit files. Input is widened to those above when it is read, and output is narrowed when it is
// written, so that nothing in between depends on the size of a word.
struct [[gnu::packed]] Ehdr32 {
  u8 ident[16];
  u16 type, machine;
  u32 version;
  u32 entry, phoff, shoff;
  u32 flags;
  u16 ehsize, phentsize, phnum, shentsize, shnum, shstrndx;

  Ehdr32() = default;
  Ehdr32(const Ehdr &h)
      : type(h.type), machine(h.machine), version(h.version), entry(h.entry), phoff(h.phoff), shoff(h.shoff),
        flags(h.flags), ehsize(h.ehsize), phentsize(h.phentsize), phnum(h.phnum), shentsize(h.shentsize),
        shnum(h.shnum), shstrndx(h.shstrndx) {
    memcpy(ident, h.ident, sizeof ident);
  }
  operator Ehdr() const {
    Ehdr h{{},    type,      machine, version,   entry, phoff,   shoff,
           flags, ehsize, phentsize, phnum,   shentsize, shnum, shstrndx};
    memcpy(h.ident, ident, sizeof ident);
    return h;
  }
};
struct [[gnu::packed]] Shdr32 {
  u32 name, type, flags, addr, offset, size, link, info, addralign, entsize;

  Shdr32() = default;
  Shdr32(const Shdr &h)
      : name(h.name), type(h.type), flags(h.flags), addr(h.addr), offset(h.offset), size(h.size), link(h.link),
        info(h.info), addralign(h.addralign), entsize(h.entsize) {}
  operator Shdr() const { return {name, type, flags, addr, offset, size, link, info, addralign, entsize}; }
};
struct [[gnu::packed]] Phdr32 {
  u32 type, offset, vaddr, paddr, filesz, memsz, flags, align;

  Phdr32() = default;
  Phdr32(const Phdr &h)
      : type(h.type), offset(h.offset), vaddr(h.vaddr), paddr(h.paddr), filesz(h.filesz), memsz(h.memsz),
        flags(h.flags), align(h.align) {}
  operator Phdr() const { return {type, flags, offset, vaddr, paddr, filesz, memsz, align}; }
};
struct [[gnu::packed]] ElfSym32 {
  u32 name, value, size;
  u8 info, other;
  u16 shndx;

  ElfSym32() = default;
  ElfSym32(const ElfSym &s)
      : name(s.name), value(s.value), size(s.size), info(s.info), other(s.other), shndx(s.shndx) {}
  operator ElfSym() const { return {name, info, other, shndx, value, size}; }
};
struct [[gnu::packed]] Rel32 {
  u32 offset;
  u32 info; // the type in the lowest 8 bits, and the symbol
};
static_assert(sizeof(Ehdr32) == 52 && sizeof(Shdr32) == 40 && sizeof(Phdr32) == 32 && sizeof(ElfSym32) == 16 &&
              sizeof(Rel32) == 8);

// The sizes of the structures in a file
struct ElfFormat {
  u8 elfClass;
  u32 word;
  u32 ehdr, phdr, shdr, sym;
  u32 rel, rela, chdr;
};
constexpr ElfFormat elf64 = {ELFCLASS64, 8, 64, 56, 64, 24, 16, 24, 24};
constexpr ElfFormat elf32 = {ELFCLASS32, 4, 52, 32, 40, 16, 8, 12, 12};
// data: a file, whose class is valid
inline const ElfFormat &formatOf(const u8 *data) { return data[EI_CLASS] == ELFCLASS32 ? elf32 : elf64; }
inline Ehdr readEhdr(const u8 *data) {
  return data[EI_CLASS] == ELFCLASS32 ? Ehdr(read<Ehdr32>(data)) : read<Ehdr>(data);
}
} // namespace yauld
