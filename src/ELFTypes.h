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
} // namespace yauld
