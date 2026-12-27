//===- ELFTypes.h - The structures of ELF files -----------------*- C++ -*-===//

#pragma once
#include "Support/Base.h"
#include "llvm/BinaryFormat/ELF.h"
#include <algorithm>
#include <type_traits>

namespace yauld {
using namespace llvm::ELF;

// ELF structures as they are in a file: unaligned. Those of 32-bit files are widened to these when they are read, and
// narrowed when they are written, so that nothing in between depends on the size of a word.
struct Ehdr32;
struct Shdr32;
struct Phdr32;
struct ElfSym32;
struct [[gnu::packed]] Ehdr {
  u8 ident[16];
  u16 type, machine;
  u32 version;
  u64 entry, phoff, shoff;
  u32 flags;
  u16 ehsize, phentsize, phnum, shentsize, shnum, shstrndx;
  operator Ehdr32() const;
};
struct [[gnu::packed]] Shdr {
  u32 name, type;
  u64 flags, addr, offset, size;
  u32 link, info;
  u64 addralign, entsize;
  operator Shdr32() const;
};
struct [[gnu::packed]] Phdr {
  u32 type, flags;
  u64 offset, vaddr, paddr, filesz, memsz, align;
  operator Phdr32() const;
};
struct [[gnu::packed]] ElfSym {
  u32 name;
  u8 info, other;
  u16 shndx;
  u64 value, size;
  u8 type() const { return info & 15; }
  u8 binding() const { return info >> 4; }
  operator ElfSym32() const;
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

struct [[gnu::packed]] Ehdr32 {
  u8 ident[16];
  u16 type, machine;
  u32 version;
  u32 entry, phoff, shoff;
  u32 flags;
  u16 ehsize, phentsize, phnum, shentsize, shnum, shstrndx;
  operator Ehdr() const {
    Ehdr h{{},    type,      machine, version,   entry, phoff,   shoff,
           flags, ehsize, phentsize, phnum,   shentsize, shnum, shstrndx};
    memcpy(h.ident, ident, sizeof ident);
    return h;
  }
};
struct [[gnu::packed]] Shdr32 {
  u32 name, type, flags, addr, offset, size, link, info, addralign, entsize;
  operator Shdr() const { return {name, type, flags, addr, offset, size, link, info, addralign, entsize}; }
};
struct [[gnu::packed]] Phdr32 {
  u32 type, offset, vaddr, paddr, filesz, memsz, flags, align;
  operator Phdr() const { return {type, flags, offset, vaddr, paddr, filesz, memsz, align}; }
};
struct [[gnu::packed]] ElfSym32 {
  u32 name, value, size;
  u8 info, other;
  u16 shndx;
  operator ElfSym() const { return {name, info, other, shndx, value, size}; }
};
struct [[gnu::packed]] Rel32 {
  u32 offset;
  u32 info; // the type in the lowest 8 bits, and the symbol
};
inline Ehdr::operator Ehdr32() const {
  Ehdr32 h{{},     type,      machine, version,   u32(entry), u32(phoff), u32(shoff), flags,
           ehsize, phentsize, phnum,   shentsize, shnum,      shstrndx};
  memcpy(h.ident, ident, sizeof ident);
  return h;
}
inline Shdr::operator Shdr32() const {
  return {name, type, u32(flags), u32(addr), u32(offset), u32(size), link, info, u32(addralign), u32(entsize)};
}
inline Phdr::operator Phdr32() const {
  return {type, u32(offset), u32(vaddr), u32(paddr), u32(filesz), u32(memsz), flags, u32(align)};
}
inline ElfSym::operator ElfSym32() const { return {name, u32(value), u32(size), info, other, shndx}; }
static_assert(sizeof(Ehdr32) == 52 && sizeof(Shdr32) == 40 && sizeof(Phdr32) == 32 && sizeof(ElfSym32) == 16 &&
              sizeof(Rel32) == 8);

// Reverses the bytes of a number, or of each field of a structure.
template <class T>
  requires std::is_integral_v<T>
void swapBytes(T &value) {
  if constexpr (sizeof(T) == 8)
    value = __builtin_bswap64(value);
  else if constexpr (sizeof(T) == 4)
    value = __builtin_bswap32(value);
  else if constexpr (sizeof(T) == 2)
    value = __builtin_bswap16(value);
}
// Initializes only a field of Size bytes.
template <u32 Size> struct FieldOfSize {
  template <class T>
    requires(sizeof(T) == Size)
  operator T() const;
};
template <u32... Sizes, class T> void swapFields(T &structure) {
  static_assert((Sizes + ...) == sizeof(T) && requires { T{FieldOfSize<Sizes>()...}; });
  u8 *at = (u8 *)&structure;
  ((std::reverse(at, at + Sizes), at += Sizes), ...);
}
inline void swapBytes(Ehdr &h) {
  swapFields<1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 2, 2, 4, 8, 8, 8, 4, 2, 2, 2, 2, 2, 2>(h);
}
inline void swapBytes(Ehdr32 &h) {
  swapFields<1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 2, 2, 4, 4, 4, 4, 4, 2, 2, 2, 2, 2, 2>(h);
}
inline void swapBytes(Shdr &s) { swapFields<4, 4, 8, 8, 8, 8, 4, 4, 8, 8>(s); }
inline void swapBytes(Shdr32 &s) { swapFields<4, 4, 4, 4, 4, 4, 4, 4, 4, 4>(s); }
inline void swapBytes(Phdr &p) { swapFields<4, 4, 8, 8, 8, 8, 8, 8>(p); }
inline void swapBytes(Phdr32 &p) { swapFields<4, 4, 4, 4, 4, 4, 4, 4>(p); }
inline void swapBytes(ElfSym &s) { swapFields<4, 1, 1, 2, 8, 8>(s); }
inline void swapBytes(ElfSym32 &s) { swapFields<4, 4, 4, 1, 1, 2>(s); }
inline void swapBytes(Rela &r) {
  struct [[gnu::packed]] Numbers {
    u64 offset, info, addend; // info: the type and the symbol
  };
  swapFields<8, 8, 8>((Numbers &)r);
}
inline void swapBytes(Rel32 &r) { swapFields<4, 4>(r); }
inline void swapBytes(Elf64_Verdef &v) { swapFields<2, 2, 2, 2, 4, 4, 4>(v); }
inline void swapBytes(Elf64_Verdaux &v) { swapFields<4, 4>(v); }
inline void swapBytes(Elf64_Verneed &v) { swapFields<2, 2, 4, 4, 4>(v); }
inline void swapBytes(Elf64_Vernaux &v) { swapFields<4, 2, 2, 4, 4>(v); }
inline void swapBytes(Elf64_Chdr &c) { swapFields<4, 4, 8, 8>(c); }
inline void swapBytes(Elf32_Chdr &c) { swapFields<4, 4, 4>(c); }

// Accesses to a file in either byte order
template <class T> T read(const void *p, bool isBigEndian) {
  T value = read<T>(p);
  if (unlikely(isBigEndian))
    swapBytes(value);
  return value;
}
template <class T> void write(void *p, std::type_identity_t<T> value, bool isBigEndian) {
  if (unlikely(isBigEndian))
    swapBytes(value);
  write<T>(p, value);
}
// The same for a number of 1 to 8 bytes
inline u64 readSized(const void *p, u32 size, bool isBigEndian) {
  u64 value = 0;
  memcpy(isBigEndian ? (u8 *)&value + sizeof value - size : (u8 *)&value, p, size);
  return isBigEndian ? __builtin_bswap64(value) : value;
}
inline void writeSized(void *p, u64 value, u32 size, bool isBigEndian) {
  if (isBigEndian)
    value = __builtin_bswap64(value) >> (64 - 8 * size);
  memcpy(p, &value, size);
}

// The byte order, and the sizes of the structures in a file
struct ElfFormat {
  u8 elfClass;
  bool isBigEndian;
  u32 word;
  u32 ehdr, phdr, shdr, sym;
  u32 rel, rela, chdr;
};
constexpr ElfFormat elf64 = {ELFCLASS64, false, 8, 64, 56, 64, 24, 16, 24, 24};
constexpr ElfFormat elf64be = {ELFCLASS64, true, 8, 64, 56, 64, 24, 16, 24, 24};
constexpr ElfFormat elf32 = {ELFCLASS32, false, 4, 52, 32, 40, 16, 8, 12, 12};
constexpr ElfFormat elf32be = {ELFCLASS32, true, 4, 52, 32, 40, 16, 8, 12, 12};
// data: a file, whose class and byte order are valid
inline bool isBigEndian(const u8 *data) { return data[EI_DATA] == ELFDATA2MSB; }
inline const ElfFormat &formatOf(const u8 *data) {
  if (data[EI_CLASS] == ELFCLASS32)
    return isBigEndian(data) ? elf32be : elf32;
  return isBigEndian(data) ? elf64be : elf64;
}
inline Ehdr readEhdr(const u8 *data) {
  return data[EI_CLASS] == ELFCLASS32 ? Ehdr(read<Ehdr32>(data, isBigEndian(data)))
                                      : read<Ehdr>(data, isBigEndian(data));
}
#ifdef COPY_TABLES
constexpr bool copiesTables = true;
#else
constexpr bool copiesTables = false;
#endif
// Whether the structures in the file are those above, so that they can be used in place
inline bool isNative(const u8 *data) {
  return !copiesTables && read<u16>(data + EI_CLASS) == (ELFCLASS64 | ELFDATA2LSB << 8);
}
} // namespace yauld
