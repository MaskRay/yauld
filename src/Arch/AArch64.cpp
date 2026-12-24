//===- AArch64.cpp - the AArch64 target -----------------------------------===//

// lld: Arch/AArch64.cpp

#include "../DWARF.h"
#include "../Layout.h"
#include "RelocValue.h"
#include "Scan.h"
#include <algorithm>

using namespace yauld;

namespace {
struct AArch64 final : Arch {
  // Whether PLT entries that an indirect branch may go to, and the header, start with a BTI instruction
  bool hasBti;
  // Whether PLT entries authenticate the address before they go there
  bool hasPac;

  AArch64(bool hasBti, bool hasPac) : hasBti(hasBti), hasPac(hasPac) {
    machine = EM_AARCH64;
    emulations = {"aarch64linux", "aarch64elf"};
    outputFormats = {"elf64-littleaarch64", "elf64-aarch64"};
    classes = AArch64Scan::classes.data();
    numClasses = AArch64Scan::classes.size();
    relaxesGot = AArch64Scan::relaxesGot;
    symbolicRel = R_AARCH64_ABS64;
    relativeRel = R_AARCH64_RELATIVE;
    gotRel = R_AARCH64_GLOB_DAT;
    pltRel = R_AARCH64_JUMP_SLOT;
    tlsGotRel = R_AARCH64_TLS_TPREL64;
    tlsModuleRel = R_AARCH64_TLS_DTPMOD64;
    tlsOffsetRel = R_AARCH64_TLS_DTPREL64;
    tlsDescRel = R_AARCH64_TLSDESC;
    copyRel = R_AARCH64_COPY;
    irelativeRel = R_AARCH64_IRELATIVE;
    abs32Rel = R_AARCH64_ABS32;
    machineFlag = SHF_AARCH64_PURECODE;
    machineFlagIsCommon = true;
    maxPageSize = 65536;
    commonPageSize = 4096;
    imageBase = 0x200000;
    pltHeaderSize = 32;
    pltEntrySize = hasBti || hasPac ? 24 : 16;
    thunkSpacing = (128 << 20) - 0x30000; // with some room for the thunks
    featureAnd = GNU_PROPERTY_AARCH64_FEATURE_1_AND;
    keepsBranchType = true;
  }

  u64 branchRange(u32 type) const override {
    if (type == R_AARCH64_CALL26 || type == R_AARCH64_JUMP26)
      return 128 << 20;
    return type == R_AARCH64_PLT32 ? 1ull << 31 : 0;
  }
  bool isBranch(const Rela *rels, u32 i) const override { return branchRange(rels[i].type); }
  bool isJump(const u8 *loc) const override { return true; } // isJumpRel() tells.
  bool isJumpRel(u32 type) const override { return type == R_AARCH64_JUMP26; }
  // R_AARCH64_PLT32 is for data that has the address of a function plus the addend.
  bool addendIsOffset(u32 type, bool isSectionSymbol) const override { return type != R_AARCH64_PLT32; }
  string relocName(u32 type) const override;
  bool isDebugRel(u32 type) const override {
    return type == R_AARCH64_ABS32 || type == R_AARCH64_ABS64 || type == R_AARCH64_PREL32 || type == R_AARCH64_PREL64 ||
           type == R_AARCH64_TLS_DTPREL64;
  }
  // The thread pointer is before the TLS segment. Between them are two words, and padding.
  u64 threadPointer(u64 addr, u64 size, u64 align) const override {
    const u64 end = addr - 2 * sizeof(u64);
    return end - (end & (align - 1));
  }
  void relocate(Ctx &ctx, const ObjFile &file, const Sec &sec, const Rela *rel, const Rela *end, u8 *at,
                u64 va) const override;
  void relocateRedirected(Ctx &ctx, const ObjFile &file, const Sec &sec, u8 *at, u64 va) const override;
  void store(Ctx &ctx, const ObjFile &file, const Sec &sec, const Rela &rel, u8 *loc, u64 value) const override;
  bool readSection(ObjFile &file, u32 type, std::span<const u8> contents) const override;
  void writePlt(Ctx &ctx) const override;
  const Arch *withPltOf(const Config &config, u32 features) const override;

private:
  void writeEntry(Ctx &ctx, u8 *entry, u32 slot, bool isLanding) const;
};
} // namespace

const Arch *yauld::getAArch64() {
  static const AArch64 arch(/*hasBti=*/false, /*hasPac=*/false);
  return &arch;
}

const Arch *AArch64::withPltOf(const Config &config, u32 features) const {
  static const AArch64 arch(features & GNU_PROPERTY_AARCH64_FEATURE_1_BTI, config.zPacPlt);
  return &arch;
}

string AArch64::relocName(u32 type) const {
  switch (type) {
#define RELOC(name, relClass)                                                                                          \
  case name:                                                                                                           \
    return #name;
#include "AArch64.inc"
#undef RELOC
  }
  return "Unknown (" + std::to_string(type) + ")";
}

// Build attributes

// Reads .ARM.attributes, which has the same information as .note.gnu.property. After a version, there are subsections,
// each with its size, a name, whether it is optional, the type of its values, and pairs of a tag and a value. Returns
// false if it is malformed. (lld: extractBuildAttributesSubsections)
static bool readAttributes(ObjFile &file, std::span<const u8> contents) {
  constexpr u32 minSize = 8;
  enum { Uleb128, String }; // types
  const u8 *at = contents.data();
  const u8 *end = at + contents.size();
  if (at == end || *at++ != 'A')
    return false;

  while (at != end) {
    if (end - at < minSize)
      return false;
    const u32 size = read<u32>(at);
    if (size < minSize || size > u64(end - at))
      return false;
    const u8 *next = at + size;
    const string_view rest((const char *)at + 4, size - 4);
    const string_view name = rest.substr(0, rest.find('\0'));
    at += 4 + name.size() + 1;
    if (next - at < 2 || at[0] > 1 || at[1] > String)
      return false;
    const u32 type = at[1];
    at += 2;

    auto readUleb128 = [&](u64 &value) {
      unsigned numBytes;
      const char *error = nullptr;
      value = dwarf::decodeULEB128(at, &numBytes, next, &error);
      at += numBytes;
      return !error;
    };
    while (at < next) {
      u64 tag;
      u64 value = 0;
      if (!readUleb128(tag))
        return false;
      if (type == String) {
        at = (const u8 *)memchr(at, 0, next - at);
        if (!at)
          return false;
        ++at;
      } else if (!readUleb128(value)) {
        return false;
      }
      if (name == "aeabi_feature_and_bits" && tag <= 2) // BTI, PAC and GCS, as in the GNU property
        file.features |= u32(value) << tag;
      if (name == "aeabi_pauthabi" && value)
        setUnsupported(file, "the PAuth ABI");
    }
  }
  return true;
}

bool AArch64::readSection(ObjFile &file, u32 type, std::span<const u8> contents) const {
  if (type == SHT_AARCH64_ATTRIBUTES && !readAttributes(file, contents))
    setUnsupported(file, "a malformed .ARM.attributes section");
  return type == SHT_AARCH64_ATTRIBUTES || type == SHT_AARCH64_MEMTAG_GLOBALS_STATIC;
}

// Instructions

constexpr u32 nop = 0xd503201f;
constexpr u32 btiC = 0xd503245f;
constexpr u32 brX17 = 0xd61f0220;

static u64 pageOf(u64 addr) { return addr & ~u64(0xfff); }
static bool fitsSigned(i64 value, u32 bits) { return value << (64 - bits) >> (64 - bits) == value; }

// Replaces the bits of an instruction that the mask has.
static void setBits(u8 *loc, u32 mask, u32 bits) { write<u32>(loc, (read<u32>(loc) & ~mask) | bits); }
// The immediate operand of add, ldr and str
static void setImm12(u8 *loc, u64 imm) { setBits(loc, 0xfff << 10, (imm & 0xfff) << 10); }
// That of b and bl
static void setImm26(u8 *loc, u64 distance) { setBits(loc, 0x3ffffff, distance >> 2 & 0x3ffffff); }
// That of adr and adrp
static void setImm21(u8 *loc, u64 imm) {
  setBits(loc, 3 << 29 | 0x7ffff << 5, (imm & 3) << 29 | (imm >> 2 & 0x7ffff) << 5);
}
// That of movz, movk and movn
static void setImm16(u8 *loc, u64 imm) { setBits(loc, 0xffff << 5, (imm & 0xffff) << 5); }

// Sets the operand of movk, or makes the instruction a movz or a movn, whichever has the sign of the value. imm: the
// value from the lowest bit of the operand on
static void setSignedImm16(u8 *loc, u64 imm) {
  constexpr u32 isMovkBit = 1u << 29;
  constexpr u32 isMovzBit = 1u << 30;
  const u32 insn = read<u32>(loc);
  if (insn & isMovkBit) {
    write<u32>(loc, insn | (imm & 0xffff) << 5);
  } else if (imm & 0x10000) {
    write<u32>(loc, (insn & ~isMovzBit) | (~imm & 0xffff) << 5);
  } else {
    write<u32>(loc, insn | isMovzBit | (imm & 0xffff) << 5);
  }
}

// Applying relocations

// Returns the number of bytes that a relocation of the type changes.
static u32 fieldSize(u32 type) {
  switch (type) {
  case R_AARCH64_NONE:
    return 1;
  case R_AARCH64_ABS16:
  case R_AARCH64_PREL16:
    return 2;
  case R_AARCH64_ABS64:
  case R_AARCH64_PREL64:
  case R_AARCH64_TLS_DTPREL64:
    return 8;
  default:
    return 4;
  }
}

static void checkEnd(Ctx &ctx, const ObjFile &file, const Sec &sec, const Rela &rel) {
  if (rel.offset + fieldSize(rel.type) > sec.size)
    unsupported(ctx, locationOf(ctx, file, &sec, rel.offset) + ": a relocation past the end of the section");
}

namespace {
// A place that a relocation changes
struct Place {
  Ctx &ctx;
  const ObjFile &file;
  const Sec &sec;
  const Rela &rel;
  u8 *loc;
  mutable u32 numErrors = 0;

  void checkSigned(i64 value, u32 bits) const {
    if (!fitsSigned(value, bits))
      rangeError(ctx, file, sec, rel, loc, value, -(1ll << (bits - 1)), (1ull << (bits - 1)) - 1, numErrors++);
  }
  void checkUnsigned(u64 value, u32 bits) const {
    if (value >> bits)
      rangeError(ctx, file, sec, rel, loc, value, 0, (1ull << bits) - 1, numErrors++);
  }
  // For a field that can have a signed or an unsigned value
  void checkEither(u64 value, u32 bits) const {
    if (value >> bits && !fitsSigned(value, bits))
      rangeError(ctx, file, sec, rel, loc, value, -(1ll << (bits - 1)), (1ull << bits) - 1, numErrors++);
  }
  void checkAlign(u64 value, u32 align) const {
    if (value & (align - 1))
      alignmentError(ctx, file, sec, rel, loc, value, align, numErrors++);
  }
  // Stores the lowest 12 bits of an address in a load or store of `size` bytes, which counts in units of this size.
  void storeOffset(u64 value, u32 size) const {
    checkAlign(value, size);
    setImm12(loc, (value & 0xfff) / size);
  }

  void store(u32 type, u64 value) const;
};
} // namespace

// Stores what a relocation of the type evaluates to. (lld: AArch64::relocate)
void Place::store(u32 type, u64 value) const {
  switch (type) {
  // Data
  case R_AARCH64_ABS64:
  case R_AARCH64_PREL64:
  case R_AARCH64_TLS_DTPREL64:
    return write<u64>(loc, value);
  case R_AARCH64_ABS32:
    checkEither(value, 32);
    return write<u32>(loc, value);
  case R_AARCH64_ABS16:
    checkEither(value, 16);
    return write<u16>(loc, value);
  case R_AARCH64_PREL32:
  case R_AARCH64_GOTPCREL32:
    checkSigned(value, 32);
    return write<u32>(loc, value);
  case R_AARCH64_PLT32:
    checkSigned(value, 32);
    return write<u32>(loc, value);
  case R_AARCH64_PREL16:
    checkSigned(value, 16);
    return write<u16>(loc, value);

  // Branches
  case R_AARCH64_JUMP26:
    checkSigned(value, 28);
    write<u32>(loc, 0x14000000);
    return setImm26(loc, value);
  case R_AARCH64_CALL26:
    checkSigned(value, 28);
    return setImm26(loc, value);
  case R_AARCH64_TSTBR14:
    checkSigned(value, 16);
    return setBits(loc, 0x3fff << 5, (value >> 2 & 0x3fff) << 5);
  case R_AARCH64_CONDBR19:
  case R_AARCH64_LD_PREL_LO19:
  case R_AARCH64_GOT_LD_PREL19:
    checkAlign(value, 4);
    checkSigned(value, 21);
    return setBits(loc, 0x7ffff << 5, (value >> 2 & 0x7ffff) << 5);

  // adr and adrp
  case R_AARCH64_ADR_PREL_LO21:
    checkSigned(value, 21);
    return setImm21(loc, value);
  case R_AARCH64_ADR_GOT_PAGE:
  case R_AARCH64_ADR_PREL_PG_HI21:
  case R_AARCH64_TLSIE_ADR_GOTTPREL_PAGE21:
  case R_AARCH64_TLSDESC_ADR_PAGE21:
    checkSigned(value, 33);
    [[fallthrough]];
  case R_AARCH64_ADR_PREL_PG_HI21_NC:
    return setImm21(loc, value >> 12);

  // The lowest bits of an address in an add, a load or a store
  case R_AARCH64_TLSLE_ADD_TPREL_LO12:
  case R_AARCH64_TLSLE_LDST8_TPREL_LO12:
    checkUnsigned(value, 12);
    [[fallthrough]];
  case R_AARCH64_ADD_ABS_LO12_NC:
  case R_AARCH64_LDST8_ABS_LO12_NC:
  case R_AARCH64_TLSLE_ADD_TPREL_LO12_NC:
  case R_AARCH64_TLSLE_LDST8_TPREL_LO12_NC:
  case R_AARCH64_TLSDESC_ADD_LO12:
    return setImm12(loc, value);
  case R_AARCH64_TLSLE_LDST16_TPREL_LO12:
    checkUnsigned(value, 12);
    [[fallthrough]];
  case R_AARCH64_LDST16_ABS_LO12_NC:
  case R_AARCH64_TLSLE_LDST16_TPREL_LO12_NC:
    return storeOffset(value, 2);
  case R_AARCH64_TLSLE_LDST32_TPREL_LO12:
    checkUnsigned(value, 12);
    [[fallthrough]];
  case R_AARCH64_LDST32_ABS_LO12_NC:
  case R_AARCH64_TLSLE_LDST32_TPREL_LO12_NC:
    return storeOffset(value, 4);
  case R_AARCH64_TLSLE_LDST64_TPREL_LO12:
    checkUnsigned(value, 12);
    [[fallthrough]];
  case R_AARCH64_LDST64_ABS_LO12_NC:
  case R_AARCH64_LD64_GOT_LO12_NC:
  case R_AARCH64_TLSIE_LD64_GOTTPREL_LO12_NC:
  case R_AARCH64_TLSLE_LDST64_TPREL_LO12_NC:
  case R_AARCH64_TLSDESC_LD64_LO12:
    return storeOffset(value, 8);
  case R_AARCH64_TLSLE_LDST128_TPREL_LO12:
    checkUnsigned(value, 12);
    [[fallthrough]];
  case R_AARCH64_LDST128_ABS_LO12_NC:
  case R_AARCH64_TLSLE_LDST128_TPREL_LO12_NC:
    return storeOffset(value, 16);
  case R_AARCH64_LD64_GOTPAGE_LO15:
    checkAlign(value, 8);
    return setImm12(loc, (value & 0x7fff) / 8);
  case R_AARCH64_TLSLE_ADD_TPREL_HI12: {
    checkUnsigned(value, 24);
    // add xN, xN, 0 does nothing. With 32-bit registers, it clears the upper half.
    const u32 insn = read<u32>(loc);
    const bool isSameReg = (insn & 0x1f) == (insn >> 5 & 0x1f);
    if (ctx.arg.relax && !(value >> 12) && insn >> 31 && isSameReg)
      return write<u32>(loc, nop);
    return setImm12(loc, value >> 12);
  }

  // movz, movk and movn
  case R_AARCH64_MOVW_UABS_G0:
    checkUnsigned(value, 16);
    [[fallthrough]];
  case R_AARCH64_MOVW_UABS_G0_NC:
    return setImm16(loc, value);
  case R_AARCH64_MOVW_UABS_G1:
    checkUnsigned(value, 32);
    [[fallthrough]];
  case R_AARCH64_MOVW_UABS_G1_NC:
    return setImm16(loc, value >> 16);
  case R_AARCH64_MOVW_UABS_G2:
    checkUnsigned(value, 48);
    [[fallthrough]];
  case R_AARCH64_MOVW_UABS_G2_NC:
    return setImm16(loc, value >> 32);
  case R_AARCH64_MOVW_UABS_G3:
    return setImm16(loc, value >> 48);
  case R_AARCH64_MOVW_PREL_G0:
  case R_AARCH64_MOVW_SABS_G0:
  case R_AARCH64_TLSLE_MOVW_TPREL_G0:
    checkSigned(value, 17);
    [[fallthrough]];
  case R_AARCH64_MOVW_PREL_G0_NC:
  case R_AARCH64_TLSLE_MOVW_TPREL_G0_NC:
    return setSignedImm16(loc, value);
  case R_AARCH64_MOVW_PREL_G1:
  case R_AARCH64_MOVW_SABS_G1:
  case R_AARCH64_TLSLE_MOVW_TPREL_G1:
    checkSigned(value, 33);
    [[fallthrough]];
  case R_AARCH64_MOVW_PREL_G1_NC:
  case R_AARCH64_TLSLE_MOVW_TPREL_G1_NC:
    return setSignedImm16(loc, value >> 16);
  case R_AARCH64_MOVW_PREL_G2:
  case R_AARCH64_MOVW_SABS_G2:
  case R_AARCH64_TLSLE_MOVW_TPREL_G2:
    checkSigned(value, 49);
    [[fallthrough]];
  case R_AARCH64_MOVW_PREL_G2_NC:
    return setSignedImm16(loc, value >> 32);
  case R_AARCH64_MOVW_PREL_G3:
    return setSignedImm16(loc, value >> 48);
  }
}

void AArch64::store(Ctx &ctx, const ObjFile &file, const Sec &sec, const Rela &rel, u8 *loc, u64 value) const {
  checkEnd(ctx, file, sec, rel);
  Place{ctx, file, sec, rel, loc}.store(rel.type, value);
}

// Relaxation

namespace {
// Relocates a section with SHF_ALLOC.
class Relocator {
public:
  Relocator(Ctx &ctx, const AArch64 &arch, const ObjFile &file, const Sec &sec, u8 *at, u64 va)
      : ctx(ctx), arch(arch), file(file), sec(sec), at(at), va(va) {}
  void run(const Rela *rel, const Rela *end);

  std::span<const Redirect> redirects; // of the section

private:
  u64 symVAOf(const Rela &rel) const {
    return rel.sym >= file.firstGlobal ? ctx.symVA[file.symId[rel.sym - file.firstGlobal]] : file.localVA[rel.sym];
  }
  const Rela *nextOf(const Rela *rel) const;
  bool isPair(const Rela &first, const Rela &second) const;
  bool canRelaxGot(const Rela &adrp, const Rela &ldr) const;
  bool isRedirected(const Rela &rel) const;
  void findKeptGotSymbols();
  bool relaxGot(const Rela &adrp, const Rela *ldr);
  bool relaxPage(const Rela &adrp, const Rela *add, u64 symVA);
  u64 stringVA(const Rela &rel);
  void relaxTlsDesc(const Place &place, const RelocValue &resolved, u64 pc) const;
  void relaxTlsIe(const Place &place, i64 tpOffset) const;
  void relocateSlow(const Rela &rel, u8 *loc, u64 pc, u64 symVA);

  Ctx &ctx;
  const AArch64 &arch;
  const ObjFile &file;
  const Sec &sec;
  const Rela *end = nullptr; // of those for run()
  u8 *const at;
  const u64 va; // of `at`

  // The symbols, as indices in the symbol table, whose loads from the GOT are not relaxed in this section. Sorted
  std::vector<u32> keptGotSymbols;
  bool hasKeptGotSymbols = false;

  // The last lookup of stringVA()
  u32 stringSym = 0;
  i64 stringAddend = 0;
  u64 stringValue = slowVA;
};
} // namespace

// Returns the next relocation that does anything, or `end`.
const Rela *Relocator::nextOf(const Rela *rel) const {
  do
    ++rel;
  while (rel < end && rel->type == R_AARCH64_NONE);
  return rel;
}

// Whether the relocations are those of an adrp and the next instruction, for the address of the same symbol
bool Relocator::isPair(const Rela &first, const Rela &second) const {
  auto idOf = [&](const Rela &rel) { return rel.sym >= file.firstGlobal ? file.symId[rel.sym - file.firstGlobal] : 0; };
  const bool isSameSymbol = first.sym == second.sym || (idOf(first) && idOf(first) == idOf(second));
  if (first.offset + 4 != second.offset || !isSameSymbol || first.addend || second.addend)
    return false;
  if (second.offset + 4 > sec.size)
    return false;
  constexpr u32 adrpMask = 0x9f000000;
  return (read<u32>(at + first.offset) & adrpMask) == 0x90000000;
}

// Whether the instruction is in a patch for an erratum. (Relocations of branches do not matter here.)
bool Relocator::isRedirected(const Rela &rel) const {
  const u32 index = &rel - file.rels(&sec);
  return std::binary_search(redirects.begin(), redirects.end(), Redirect{0, index, 0, {}},
                            [](const Redirect &a, const Redirect &b) { return a.index < b.index; });
}

// Whether adrp and ldr can compute the address of the symbol instead of loading it from the GOT. (lld:
// isLegalAdrpLdrRelaxationCandidate)
bool Relocator::canRelaxGot(const Rela &adrp, const Rela &ldr) const {
  if (ldr.type != R_AARCH64_LD64_GOT_LO12_NC || !isPair(adrp, ldr) || isRedirected(ldr))
    return false;
  const Target target = targetOf(ctx, file, adrp.sym);
  if (target.undef || target.preempt || (ctx.arg.pic && target.absolute))
    return false;
  // The address of a canonical ifunc is that of its PLT entry.
  if (target.ifunc && !isCanonical(ctx, file, adrp.sym))
    return false;
  if (target.id && kindOf(ctx, target.id) != KDefined)
    return false;
  // Only the dynamic loader knows the tag.
  if (isTagged(ctx, file, adrp.sym))
    return false;

  const u32 adrpInsn = read<u32>(at + adrp.offset);
  const u32 ldrInsn = read<u32>(at + ldr.offset);
  const bool isLdr64 = (ldrInsn & 0x3b000000) == 0x39000000 && ldrInsn >> 31;
  const u32 reg = adrpInsn & 0x1f;
  if (!isLdr64 || (ldrInsn & 0x1f) != reg || (ldrInsn >> 5 & 0x1f) != reg)
    return false;
  const u64 symbol = targetVA(ctx, file, adrp, symVAOf(adrp));
  return fitsSigned(pageOf(symbol) - pageOf(va + adrp.offset), 33);
}

// As in lld, all or none of the loads of a symbol are relaxed: there may be a jump to the second instruction of a pair.
// (lld: AArch64Relaxer)
void Relocator::findKeptGotSymbols() {
  hasKeptGotSymbols = true;
  const Rela *begin = file.rels(&sec);
  const Rela *sectionEnd = begin + sec.numRel;
  for (const Rela *rel = begin; rel < sectionEnd; ++rel) {
    if (rel->type == R_AARCH64_ADR_GOT_PAGE) {
      const Rela *next = rel + 1;
      while (next < sectionEnd && next->type == R_AARCH64_NONE)
        ++next;
      if (next < sectionEnd && canRelaxGot(*rel, *next))
        rel = next;
      else
        keptGotSymbols.push_back(u32(rel->sym));
    } else if (rel->type == R_AARCH64_LD64_GOT_LO12_NC && !isRedirected(*rel)) {
      keptGotSymbols.push_back(u32(rel->sym));
    }
  }
  std::sort(keptGotSymbols.begin(), keptGotSymbols.end());
}

// adrp xN, :got:foo; ldr xN, [xN, :got_lo12:foo] -> adrp xN, foo; add xN, xN, :lo12:foo. Returns whether both
// relocations are done. (lld: tryRelaxAdrpLdr)
bool Relocator::relaxGot(const Rela &adrp, const Rela *ldr) {
  if (!ctx.arg.relax || ldr == end || ldr->type != R_AARCH64_LD64_GOT_LO12_NC)
    return false;
  if (!hasKeptGotSymbols)
    findKeptGotSymbols();
  if (std::binary_search(keptGotSymbols.begin(), keptGotSymbols.end(), u32(adrp.sym)))
    return false;

  u8 *adrpLoc = at + adrp.offset;
  u8 *addLoc = at + ldr->offset;
  const u32 reg = read<u32>(adrpLoc) & 0x1f;
  write<u32>(adrpLoc, 0x90000000 | reg);
  write<u32>(addLoc, 0x91000000 | reg << 5 | reg);
  const Rela page{adrp.offset, R_AARCH64_ADR_PREL_PG_HI21, adrp.sym, 0};
  const Rela low{ldr->offset, R_AARCH64_ADD_ABS_LO12_NC, ldr->sym, 0};
  if (relaxPage(page, &low, symVAOf(adrp)))
    return true;
  const u64 symbol = targetVA(ctx, file, adrp, symVAOf(adrp));
  setImm21(adrpLoc, (pageOf(symbol) - pageOf(va + adrp.offset)) >> 12);
  setImm12(addLoc, symbol);
  return true;
}

// adrp xN, foo; add xN, xN, :lo12:foo -> nop; adr xN, foo, if foo is less than 1 MiB away. Returns whether both
// relocations are done. (lld: tryRelaxAdrpAdd)
bool Relocator::relaxPage(const Rela &adrp, const Rela *add, u64 symVA) {
  if (!ctx.arg.relax || add == end || add->type != R_AARCH64_ADD_ABS_LO12_NC || !isPair(adrp, *add))
    return false;
  u8 *adrpLoc = at + adrp.offset;
  u8 *addLoc = at + add->offset;
  const u32 addInsn = read<u32>(addLoc);
  const u32 reg = read<u32>(adrpLoc) & 0x1f;
  if ((addInsn & 0xffc00000) != 0x91000000 || (addInsn & 0x1f) != reg || (addInsn >> 5 & 0x1f) != reg)
    return false;
  const i64 distance = targetVA(ctx, file, adrp, symVA) - (va + add->offset);
  if (!fitsSigned(distance, 21))
    return false;
  write<u32>(adrpLoc, nop);
  write<u32>(addLoc, 0x10000000 | reg);
  setImm21(addLoc, distance);
  return true;
}

// TLS descriptors to initial-exec or local-exec. The input is adrp x0, :tlsdesc:foo; ldr x1, [x0, :tlsdesc_lo12:foo];
// add x0, x0, :tlsdesc_lo12:foo; blr x1. (lld: relaxTlsGdToIe, relaxTlsGdToLe)
void Relocator::relaxTlsDesc(const Place &place, const RelocValue &resolved, u64 pc) const {
  const Rela &rel = place.rel;
  const u64 tpOffset = resolved.tpOffset;
  if (!resolved.target.preempt)
    place.checkUnsigned(tpOffset, 32);
  if (rel.type == R_AARCH64_TLSDESC_ADD_LO12 || rel.type == R_AARCH64_TLSDESC_CALL) {
    write<u32>(place.loc, nop);
    return;
  }
  const bool isAdrp = rel.type == R_AARCH64_TLSDESC_ADR_PAGE21;
  if (resolved.target.preempt) {
    // adrp x0, :gottprel:foo; ldr x0, [x0, :gottprel_lo12:foo]
    const u64 entry = gotVA(ctx, file, rel.sym, GotTlsIe) + rel.addend;
    write<u32>(place.loc, isAdrp ? 0x90000000 : 0xf9400000);
    if (isAdrp)
      place.store(R_AARCH64_TLSIE_ADR_GOTTPREL_PAGE21, pageOf(entry) - pageOf(pc));
    else
      place.store(R_AARCH64_TLSIE_LD64_GOTTPREL_LO12_NC, entry);
  } else {
    // movz x0, :tprel_g1:foo; movk x0, :tprel_g0_nc:foo
    write<u32>(place.loc, isAdrp ? 0xd2a00000 : 0xf2800000);
    setImm16(place.loc, isAdrp ? tpOffset >> 16 : tpOffset);
  }
}

// Initial-exec to local-exec: adrp xN, :gottprel:foo; ldr xN, [xN, :gottprel_lo12:foo] -> movz xN, :tprel_g1:foo;
// movk xN, :tprel_g0_nc:foo (lld: relaxTlsIeToLe)
void Relocator::relaxTlsIe(const Place &place, i64 tpOffset) const {
  place.checkUnsigned(tpOffset, 32);
  const bool isAdrp = place.rel.type == R_AARCH64_TLSIE_ADR_GOTTPREL_PAGE21;
  const u32 reg = read<u32>(place.loc) & 0x1f;
  write<u32>(place.loc, (isAdrp ? 0xd2a00000 : 0xf2800000) | reg);
  setImm16(place.loc, isAdrp ? tpOffset >> 16 : tpOffset);
}

// Relocating a section

// Applies a relocation that is not a pair with another one. symVA: as in Ctx::symVA.
[[gnu::noinline]] void Relocator::relocateSlow(const Rela &rel, u8 *loc, u64 pc, u64 symVA) {
  if (rel.type == R_AARCH64_NONE)
    return;
  checkEnd(ctx, file, sec, rel);
  const RelocValue resolved = resolve(ctx, file, sec, rel, symVA);
  if (resolved.isUnused)
    return;

  const Target &target = resolved.target;
  const Place place{ctx, file, sec, rel, loc};
  const bool shared = ctx.arg.shared;
  const bool isPage = rel.type == R_AARCH64_ADR_PREL_PG_HI21 || rel.type == R_AARCH64_ADR_PREL_PG_HI21_NC;
  u64 value = resolved.value;
  switch (arch.classOf(rel.type)) {
  case CPc:
  case CPlt:
  case CPltAddress:
    // An undefined symbol without a PLT entry: a branch goes to the next instruction, the rest to the place itself.
    if (target.undef && !(arch.usesPlt(rel.type) && slotsOf(ctx, file, rel.sym).plt)) {
      const bool isBranch = arch.classOf(rel.type) == CPlt;
      // A localized one resolves to 0: lld no longer regards it as weak.
      const bool isWeak = target.id && ctx.symState[target.id] & Weak && !isLocalized(ctx.symState[target.id]);
      if (!isPage || isWeak)
        value = pc + rel.addend + (isBranch ? 4 : 0);
    }
    place.store(rel.type, isPage ? pageOf(value) - pageOf(pc) : value - pc);
    return;
  case CWord:
    write<u64>(loc, resolved.hasDynRel && target.preempt ? rel.addend : value);
    return;
  case CGot: {
    const u64 entry = gotVA(ctx, file, rel.sym, GotAddress) + rel.addend;
    if (rel.type == R_AARCH64_ADR_GOT_PAGE)
      place.store(rel.type, pageOf(entry) - pageOf(pc));
    else if (rel.type == R_AARCH64_LD64_GOT_LO12_NC)
      place.store(rel.type, entry);
    else if (rel.type == R_AARCH64_LD64_GOTPAGE_LO15)
      place.store(rel.type, entry - pageOf(synAddr(ctx, SynGot)));
    else
      place.store(rel.type, entry - pc);
    return;
  }
  case CTlsLe:
    place.store(rel.type, resolved.tpOffset);
    return;
  case CTlsIe:
    if (!target.preempt && !shared) {
      relaxTlsIe(place, resolved.tpOffset);
      return;
    }
    value = gotVA(ctx, file, rel.sym, GotTlsIe) + rel.addend;
    if (rel.type == R_AARCH64_TLSIE_ADR_GOTTPREL_PAGE21)
      value = pageOf(value) - pageOf(pc);
    place.store(rel.type, value);
    return;
  case CTlsDesc:
  case CTlsDescCall:
    if (!shared) {
      relaxTlsDesc(place, resolved, pc);
      return;
    }
    if (rel.type == R_AARCH64_TLSDESC_CALL)
      return;
    value = gotVA(ctx, file, rel.sym, GotTlsDesc) + rel.addend;
    if (rel.type == R_AARCH64_TLSDESC_ADR_PAGE21)
      value = pageOf(value) - pageOf(pc);
    place.store(rel.type, value);
    return;
  default:
    place.store(rel.type, value);
  }
}

// Returns a value in place of slowVA, that of the section symbol of a merge section, with which S + A is right for this
// addend. An adrp and the instructions that use its result follow one another, so that one lookup does for them.
u64 Relocator::stringVA(const Rela &rel) {
  if (rel.sym != stringSym || rel.addend != stringAddend) {
    stringSym = rel.sym;
    stringAddend = rel.addend;
    const i64 value = targetVA(ctx, file, rel, slowVA) - rel.addend;
    stringValue = value > 0 ? value : slowVA;
  }
  return stringValue;
}

void Relocator::run(const Rela *rel, const Rela *runEnd) {
  end = runEnd;
  const bool pic = ctx.arg.pic;
  // Whether the loop stores words: not those with a relocation in .rela.dyn.
  const bool storesWords = !pic || usesRelr(ctx, sec, 0);
  for (; rel < end; ++rel) {
    u8 *loc = at + rel->offset;
    const u64 pc = va + rel->offset;
    u64 symVA = symVAOf(*rel);
    if (symVA == slowVA && rel->sym < file.firstGlobal && file.syms[rel->sym].type() == STT_SECTION)
      symVA = stringVA(*rel);
    const u64 symbol = addressOf(symVA);
    // Symbols that are undefined have the address 0.
    const bool isSimple = likely(!(symVA & slowVA) && symbol && rel->offset + 4 <= sec.size);
    if (rel->type == R_AARCH64_CALL26 && isSimple) {
      const u64 distance = symbol + rel->addend - pc;
      Place{ctx, file, sec, *rel, loc}.checkSigned(distance, 28);
      setImm26(loc, distance);
    } else if (rel->type == R_AARCH64_ADD_ABS_LO12_NC && isSimple) {
      setImm12(loc, symbol + rel->addend);
    } else if (rel->type == R_AARCH64_ABS64 &&
               likely(!(symVA >> 62) && rel->offset + 8 <= sec.size && storesWords && !(pic && rel->offset & 1))) {
      write<u64>(loc, symVA + rel->addend);
    } else {
      if (rel->type == R_AARCH64_ADR_PREL_PG_HI21 || rel->type == R_AARCH64_ADR_GOT_PAGE) {
        const Rela *next = nextOf(rel);
        const bool isDone = rel->type == R_AARCH64_ADR_GOT_PAGE ? relaxGot(*rel, next) : relaxPage(*rel, next, symVA);
        if (isDone) {
          rel = next;
          continue;
        }
        if (rel->type == R_AARCH64_ADR_PREL_PG_HI21 && isSimple && !(symVA & pcOnlyVA)) {
          Place{ctx, file, sec, *rel, loc}.store(rel->type, pageOf(symbol + rel->addend) - pageOf(pc));
          continue;
        }
      }
      relocateSlow(*rel, loc, pc, symVA);
    }
  }
}

void AArch64::relocate(Ctx &ctx, const ObjFile &file, const Sec &sec, const Rela *rel, const Rela *end, u8 *at,
                       u64 va) const {
  Relocator(ctx, *this, file, sec, at, va).run(rel, end);
}

// Which loads from the GOT are relaxed depends on the whole section before any change, so there is one Relocator.
void AArch64::relocateRedirected(Ctx &ctx, const ObjFile &file, const Sec &sec, u8 *at, u64 va) const {
  Relocator relocator(ctx, *this, file, sec, at, va);
  const Rela *rels = file.rels(&sec);
  const Rela *next = rels;
  relocator.redirects = redirectsOf(file, file.indexOf(&sec));
  for (const Redirect &redirect : relocator.redirects) {
    // Those after the last relocation of the section replace none.
    relocator.run(next, rels + std::min(redirect.index, sec.numRel));
    relocate(ctx, *ctx.objs[redirect.file], sec, &redirect.rela, &redirect.rela + 1, at, va);
    next = rels + std::min(redirect.index + 1, sec.numRel);
  }
  relocator.run(next, rels + sec.numRel);
}

// PLT

// Writes adrp x16, page of the slot; ldr x17, [x16, offset]; add x16, x16, offset; br x17. (lld: AArch64::writePlt)
static void writeJump(u8 *at, u64 va, u64 slotVA) {
  const u32 insns[] = {0x90000010, 0xf9400211, 0x91000210, brX17};
  memcpy(at, insns, sizeof insns);
  setImm21(at, (pageOf(slotVA) - pageOf(va)) >> 12);
  setImm12(at + 4, (slotVA & 0xfff) / 8);
  setImm12(at + 8, slotVA);
}
constexpr u32 jumpSize = 16;

static void fillNops(u8 *begin, const u8 *end) {
  for (; begin < end; begin += 4)
    write<u32>(begin, nop);
}

// isLanding: an indirect branch may go to the entry.
void AArch64::writeEntry(Ctx &ctx, u8 *entry, u32 slot, bool isLanding) const {
  u8 *at = entry;
  if (hasBti && isLanding) {
    write<u32>(at, btiC);
    at += 4;
  }
  writeJump(at, pltEntryVA(ctx, slot) + (at - entry), gotPltEntryVA(ctx, slot));
  at += jumpSize;
  if (hasPac) {
    write<u32>(at - 4, 0xd503219f); // autia1716
    write<u32>(at, brX17);
    at += 4;
  }
  fillNops(at, entry + pltEntrySize);
}

void AArch64::writePlt(Ctx &ctx) const {
  for (u32 i = 0; i < ctx.ifuncs.size; ++i)
    writeEntry(ctx, synAt(ctx, SynIplt) + pltEntrySize * u64(i), ctx.ifuncs[i].plt, /*isLanding=*/true);
  u8 *header = synAt(ctx, SynPlt);
  if (!header)
    return;
  const u64 headerVA = synAddr(ctx, SynPlt);
  u8 *at = header;
  if (hasBti) {
    write<u32>(at, btiC);
    at += 4;
  }
  // stp x16, x30, [sp, -16]!
  write<u32>(at, 0xa9bf7bf0);
  at += 4;
  // The third word of .got.plt has the function of the dynamic linker that binds lazily.
  writeJump(at, headerVA + (at - header), synAddr(ctx, SynGotPlt) + 16);
  fillNops(at + jumpSize, header + pltHeaderSize);

  constexpr u64 gotPltHeaderEntries = 3;
  for (u32 i = 0; i < ctx.pltSyms.size; ++i) {
    const u16 flags = ctx.symFlags[ctx.pltSyms[i]].load(relaxed);
    const bool isLanding = flags & (NeedAddress | NeedCopy | NeedLanding);
    writeEntry(ctx, header + pltHeaderSize + pltEntrySize * u64(i), i + 1, isLanding);
    write<u64>(synAt(ctx, SynGotPlt) + sizeof(u64) * (gotPltHeaderEntries + i), headerVA);
  }
}
