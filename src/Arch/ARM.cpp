//===- ARM.cpp - the 32-bit ARM target ------------------------------------===//

// lld: Arch/ARM.cpp
//
// There are two instruction sets. The lowest bit of the address of a function is set if its code is Thumb, so symbols
// have that bit in their values from the input on.

#include "ARM.h"
#include "../Arch.h"
#include "../BuildAttributes.h"
#include "../Diagnostics.h"
#include "../DynRelocs.h"
#include "../InputFiles.h"
#include "../Layout.h"
#include "../Relocations.h"
#include "../SymbolTables.h"
#include "RelocValue.h"
#include "Scan.h"
#include <algorithm>
#include <bit>

using namespace yauld;

namespace {
// What the build attributes of the files tell. An instruction that one file may use is for the linker, too.
struct Features {
  bool hasBlx = false;
  bool hasJ1J2 = false; // branches of Thumb code reach 16 MiB instead of 4 MiB
  bool hasMovtMovw = false;
  bool hasArm = false; // the processor runs ARM code
  bool hasThumb2 = false;
  // How floating-point arguments are passed
  enum FloatAbi : u8 { Soft, Hard, ToolChain, AnyAbi } floatAbi = AnyAbi; // the values of Tag_ABI_VFP_args
};

struct ARM final : Arch {
  Features features;

  // isBigEndian: whether the input is, code and data. For the code of the output, that depends on --be8.
  explicit ARM(bool isBigEndian) {
    machine = EM_ARM;
    usesRel = true;
    if (isBigEndian) {
      elf = elf32be;
      emulations = {"armelfb_linux_eabi", "armelfb"};
      outputFormats = {"elf32-bigarm"};
    } else {
      elf = elf32;
      emulations = {"armelf_linux_eabi", "armelf"};
      outputFormats = {"elf32-littlearm"};
    }
    classes = ARMScan::classes.data();
    numClasses = ARMScan::classes.size();
    relaxesGot = ARMScan::relaxesGot;
    symbolicRel = R_ARM_ABS32;
    relativeRel = R_ARM_RELATIVE;
    gotRel = R_ARM_GLOB_DAT;
    pltRel = R_ARM_JUMP_SLOT;
    copyRel = R_ARM_COPY;
    irelativeRel = R_ARM_IRELATIVE;
    tlsGotRel = R_ARM_TLS_TPOFF32;
    tlsModuleRel = R_ARM_TLS_DTPMOD32;
    tlsOffsetRel = R_ARM_TLS_DTPOFF32;
    abs32Rel = R_ARM_ABS32;
    machineFlag = SHF_ARM_PURECODE;
    machineFlagIsCommon = true;
    maxPageSize = 65536;
    commonPageSize = 4096;
    imageBase = 0x10000;
    trap = 0xd4; // Thumb's 0xd4d4 is a branch, but a word of them is undefined in ARM code.
    gotPltHeaderEntries = 3;
    pltHeaderSize = 32;
    pltEntrySize = 16;
  }

  // Whether PLT entries are Thumb code
  bool hasThumbPlt() const { return features.hasThumb2 && !features.hasArm; }

  u64 branchRange(u32 type) const override {
    switch (type) {
    case R_ARM_PC24:
    case R_ARM_PLT32:
    case R_ARM_JUMP24:
    case R_ARM_CALL:
      return 32 << 20;
    case R_ARM_THM_JUMP24:
    case R_ARM_THM_CALL:
      return (features.hasJ1J2 ? 16 : 4) << 20;
    case R_ARM_THM_JUMP19:
      return 1 << 20;
    default:
      return 0;
    }
  }
  string relocName(u32 type) const override;
  bool isDebugRel(u32 type) const override {
    return type == R_ARM_ABS32 || type == R_ARM_REL32 || type == R_ARM_SBREL32 || type == R_ARM_TLS_LDO32;
  }
  void readAddends(Ctx &ctx, std::span<const u8> contents, std::span<Rela> rels) const override;
  u32 elfFlags(Ctx &ctx) const override;
  // The thread pointer is before the TLS segment. Between them are two words, and padding.
  u64 threadPointer(u64 addr, u64 size, u64 align) const override {
    const u64 end = addr - 2 * elf.word;
    return end - (end & (align - 1));
  }
  void relocate(Ctx &ctx, const ObjFile &file, const Sec &sec, const Rela *rel, const Rela *end, u8 *at,
                u64 va) const override;
  void store(Ctx &ctx, const ObjFile &file, const Sec &sec, const Rela &rel, u8 *loc, u64 value) const override;
  void writePlt(Ctx &ctx) const override;
  const Arch *withAttributesOf(Ctx &ctx) const override;

private:
  void setPltSymbols();
};
} // namespace

const Arch *yauld::getARM() {
  static const ARM arch(/*isBigEndian=*/false);
  return &arch;
}
const Arch *yauld::getARMBE() {
  static const ARM arch(/*isBigEndian=*/true);
  return &arch;
}

string ARM::relocName(u32 type) const {
  switch (type) {
#define RELOC(name, relClass, ...)                                                                                     \
  case name:                                                                                                           \
    return #name;
#include "ARM.inc"
#undef RELOC
  }
  return "Unknown (" + std::to_string(type) + ")";
}

// Build attributes

namespace {
enum AttributeTag : u32 { CpuArch = 6, CpuArchProfile = 7, ArmIsaUse = 8, ThumbIsaUse = 9, AbiVfpArgs = 28 };
enum CpuArchValue : u32 { V4T = 2, V6KZ = 7, V6K = 9, V6M = 11, V6SM = 12 };

// https://github.com/ARM-software/abi-aa/blob/main/addenda32/addenda32.rst
using enum KnownAttribute::Kind;
constexpr KnownAttribute knownAttributes[] = {
    {4, String}, // CPU_raw_name
    {5, String}, // CPU_name
    {CpuArch, Number, 23, "CPU_arch"},
    {CpuArchProfile},
    {ArmIsaUse, Number, 2, "ARM_ISA_use"},
    {ThumbIsaUse, Number, 4, "THUMB_ISA_use"},
    {10, Number, 9, "FP_arch"},
    {11, Number, 3, "WMMX_arch"},
    {12, Number, 5, "Advanced_SIMD_arch"},
    {13, Number, 8, "PCS_config"},
    {14, Number, 4, "ABI_PCS_R9_use"},
    {15, Number, 4, "ABI_PCS_RW_data"},
    {16, Number, 3, "ABI_PCS_RO_data"},
    {17, Number, 3, "ABI_PCS_GOT_use"},
    {18, Number, 5, "ABI_PCS_wchar_t"},
    {19, Number, 2, "ABI_FP_rounding"},
    {20, Number, 3, "ABI_FP_denormal"},
    {21, Number, 2, "ABI_FP_exceptions"},
    {22, Number, 2, "ABI_FP_user_exceptions"},
    {23, Number, 4, "ABI_FP_number_model"},
    {24}, // ABI_align_needed
    {25}, // ABI_align_preserved
    {26, Number, 4, "ABI_enum_size"},
    {27, Number, 4, "ABI_HardFP_use"},
    {AbiVfpArgs, Number, 4, "ABI_VFP_args"},
    {29, Number, 3, "ABI_WMMX_args"},
    {30, Number, 7, "ABI_optimization_goals"},
    {31, Number, 7, "ABI_FP_optimization_goals"},
    {32, NumberAndString}, // compatibility
    {34, Number, 2, "CPU_unaligned_access"},
    {36, Number, 2, "FP_HP_extension"},
    {38, Number, 3, "ABI_FP_16bit_format"},
    {42, Number, 2, "MPextension_use"},
    {44, Number, 3, "DIV_use"},
    {46, Number, 2, "DSP_extension"},
    {48, Number, 3, "MVE_arch"},
    {50, Number, 3, "PAC_extension"},
    {52, Number, 3, "BTI_extension"},
    {66, Number, 2, "T2EE_use"},
    {68, Number, 4, "Virtualization_use"},
    {74, Number, 2, "BTI_use"},
    {76, Number, 2, "PACRET_use"},
};
} // namespace

// Adds what the attributes of a file allow. (lld: updateSupportedARMFeatures)
static void addInstructions(Features &features, const DenseMap<u32, u32> &attributes) {
  const auto cpu = attributes.find(CpuArch);
  if (cpu == attributes.end())
    return;
  features.hasBlx |= cpu->second > V4T;
  // v6T2 is the first with longer branches.
  const bool hasJ1J2 = cpu->second > V6KZ && cpu->second != V6K;
  features.hasJ1J2 |= hasJ1J2;
  features.hasMovtMovw |= hasJ1J2 && cpu->second != V6M && cpu->second != V6SM;

  if (attributes.find(CpuArchProfile) == attributes.end())
    return;
  auto isAtLeast = [&](AttributeTag tag, u32 value) {
    const auto it = attributes.find(tag);
    return it != attributes.end() && it->second >= value;
  };
  features.hasArm |= isAtLeast(ArmIsaUse, 1);
  features.hasThumb2 |= isAtLeast(ThumbIsaUse, 2);
}

// Checks that files pass floating-point arguments in the same way. (lld: updateARMVFPArgs)
static void addFloatAbi(Ctx &ctx, const ObjFile &file, Features &features, const DenseMap<u32, u32> &attributes) {
  const auto it = attributes.find(AbiVfpArgs);
  // Files without such arguments have 3. Without the attribute, it is not known whether the file has any.
  if (it == attributes.end() || it->second >= Features::AnyAbi)
    return;
  const auto abi = Features::FloatAbi(it->second);
  if (features.floatAbi != Features::AnyAbi && features.floatAbi != abi)
    error(ctx, file.name() + ": incompatible Tag_ABI_VFP_args");
  else
    features.floatAbi = abi;
}

// Reads the sections with attributes. The output has the first one: some dynamic loaders need one.
const Arch *ARM::withAttributesOf(Ctx &ctx) const {
  static ARM arch(elf.isBigEndian);
  std::vector<std::vector<Sec *>> found(ctx.liveObjs.size);
  parallelFor(ctx, ctx.liveObjs.size, [&](size_t pos) {
    ObjFile &file = *ctx.liveObjs[pos];
    for (u32 i = firstSec; i < file.numSecs; ++i)
      if (secType(ctx, file.secs[i].type) == SHT_ARM_ATTRIBUTES)
        found[pos].push_back(&file.secs[i]);
  });

  bool hasSection = false;
  for (u32 pos = 0; pos < ctx.liveObjs.size; ++pos) {
    ObjFile &file = *ctx.liveObjs[pos];
    for (Sec *sec : found[pos]) {
      AttributeReader reader({(const char *)file.data + sec->off, sec->size}, elf.isBigEndian, "aeabi",
                             knownAttributes);
      const string problem = reader.read();
      if (problem.empty()) {
        addInstructions(arch.features, reader.numbers);
        addFloatAbi(ctx, file, arch.features, reader.numbers);
      } else {
        warn(ctx, file.place(sec) + ": " + problem);
      }
      if (hasSection || !problem.empty())
        file.state[file.indexOf(sec)].store(Discarded, relaxed);
      else
        hasSection = true;
    }
  }
  arch.setPltSymbols();
  // Most branches of Thumb code reach 16 MiB, or 4 MiB without J1 and J2. Leave some room for the thunks. The branches
  // that reach less get sections of their own.
  arch.thunkSpacing = arch.features.hasJ1J2 ? 0x1000000 - 0x30000 : 0x400000 - 0x7500;
  // A branch may also need a thunk to change the instruction set.
  ctx.hasFarBranch = true;
  return &arch;
}

// Whether the output has little-endian code with big-endian data
static bool hasSwappedCode(const Ctx &ctx) { return ctx.arg.be8 && ctx.arch->elf.isBigEndian; }

u32 ARM::elfFlags(Ctx &ctx) const {
  const u32 version = EF_ARM_EABI_VER5 | (hasSwappedCode(ctx) ? EF_ARM_BE8 : 0);
  switch (features.floatAbi) {
  case Features::AnyAbi:
  case Features::Soft:
    return version | EF_ARM_ABI_FLOAT_SOFT;
  case Features::Hard:
    return version | EF_ARM_ABI_FLOAT_HARD;
  case Features::ToolChain:
    return version;
  }
}

// Fields of relocations
// https://github.com/ARM-software/abi-aa/blob/main/aaelf32/aaelf32.rst

namespace {
enum Field : u8 {
  None,
  Word,
  Prel31,
  // ARM instructions
  ArmCall, // bl, blx
  Branch24,
  Movw,
  Movt,
  Alu,   // add, sub with a rotated immediate
  AluNc, // the same, without a check for overflow
  Ldr,
  Ldrs, // ldrd, ldrh, ldrsb, ldrsh
  // Thumb instructions
  ThmJump8,
  ThmJump11,
  ThmJump19,
  ThmJump24,
  ThmCall, // bl, blx
  ThmMovw,
  ThmMovt,
  ThmAluAbs, // one byte of the value
  ThmAdr,
  ThmPc8,
  ThmPc12,
};

struct RelocType {
  Field field;
  u8 group; // of Alu, AluNc, Ldr and Ldrs: which part of the value. Of ThmAluAbs: which byte
};
constexpr auto relocTypes = [] {
  std::array<RelocType, ARMScan::classes.size()> types{};
#define RELOC(name, relClass, ...) types[name] = {__VA_ARGS__};
#include "ARM.inc"
#undef RELOC
  return types;
}();
} // namespace

static RelocType relocTypeOf(u32 type) { return type < relocTypes.size() ? relocTypes[type] : RelocType{}; }

// Returns the number of bytes that a relocation changes.
static u32 sizeOf(Field field) {
  switch (field) {
  case None:
    return 0;
  case ThmJump8:
  case ThmJump11:
  case ThmAluAbs:
  case ThmPc8:
    return 2;
  default:
    return 4;
  }
}

// Whether the instruction computes an address from its own one, rounded down to a multiple of 4
static bool alignsPlace(Field field) {
  return field == Alu || field == AluNc || field == Ldr || field == Ldrs || field == ThmAdr || field == ThmPc8 ||
         field == ThmPc12;
}

static bool isStaticBaseRel(u32 type) {
  return type == R_ARM_SBREL32 || type == R_ARM_MOVW_BREL_NC || type == R_ARM_MOVT_BREL ||
         type == R_ARM_THM_MOVW_BREL_NC || type == R_ARM_THM_MOVT_BREL;
}

static i64 signExtend(u64 value, u32 bits) { return i64(value << (64 - bits)) >> (64 - bits); }

// Returns the addend that the contents have. (lld: ARM::getImplicitAddend)
static i64 readAddend(const u8 *loc, Field field, bool hasJ1J2, bool isBigEndian) {
  // An instruction of Thumb code consists of halfwords.
  const u32 hi = read<u16>(loc, isBigEndian);
  const u32 lo = sizeOf(field) == 4 ? read<u16>(loc + 2, isBigEndian) : 0;
  const u32 word = isBigEndian ? hi << 16 | lo : lo << 16 | hi;
  auto withSign = [](bool isPositive, i64 value) { return isPositive ? value : -value; };
  switch (field) {
  case None:
    return 0;
  case Word:
    return signExtend(word, 32);
  case Prel31:
    return signExtend(word, 31);
  case ArmCall:
  case Branch24:
    return signExtend(word << 2, 26);
  case Movw:
  case Movt:
    return signExtend((word >> 4 & 0xf000) | (word & 0xfff), 16);
  case Alu:
  case AluNc:
    return withSign(!(word & 1 << 22), std::rotr(word & 0xff, (word >> 8 & 0xf) * 2));
  case Ldr:
    return withSign(word & 1 << 23, word & 0xfff);
  case Ldrs:
    return withSign(word & 1 << 23, (word >> 4 & 0xf0) | (word & 0xf));
  case ThmJump8:
    return signExtend(hi << 1, 9);
  case ThmJump11:
    return signExtend(hi << 1, 12);
  case ThmJump19:
    // S:J2:J1:imm6:imm11:0
    return signExtend((hi & 0x400) << 10 | (lo & 0x800) << 8 | (lo & 0x2000) << 5 | (hi & 0x3f) << 12 |
                          (lo & 0x7ff) << 1,
                      21);
  case ThmCall:
    if (!hasJ1J2)
      return signExtend((hi & 0x7ff) << 12 | (lo & 0x7ff) << 1, 23);
    [[fallthrough]];
  case ThmJump24: {
    // S:I1:I2:imm10:imm11:0, where I1 = !(J1 ^ S) and I2 = !(J2 ^ S)
    const u32 sign = hi >> 10 & 1;
    const u32 i1 = (lo >> 13 & 1) ^ sign ^ 1;
    const u32 i2 = (lo >> 11 & 1) ^ sign ^ 1;
    return signExtend(sign << 24 | i1 << 23 | i2 << 22 | (hi & 0x3ff) << 12 | (lo & 0x7ff) << 1, 25);
  }
  case ThmMovw:
  case ThmMovt:
    // imm4:i:imm3:imm8
    return signExtend((hi & 0xf) << 12 | (hi & 0x400) << 1 | (lo & 0x7000) >> 4 | (lo & 0xff), 16);
  case ThmAluAbs:
    return hi & 0xff;
  case ThmAdr:
    return withSign(!(hi & 0xf0), (hi & 0x400) << 1 | (lo & 0x7000) >> 4 | (lo & 0xff));
  case ThmPc8:
    // 0xff stands for -4, which makes up for the offset of the program counter.
    return i64((((hi & 0xff) << 2) + 4) & 0x3ff) - 4;
  case ThmPc12:
    return withSign(hi & 0x80, lo & 0xfff);
  }
}

void ARM::readAddends(Ctx &ctx, std::span<const u8> contents, std::span<Rela> rels) const {
  for (Rela &rel : rels) {
    if (rel.type == R_ARM_TARGET1)
      rel.type = ctx.arg.target1;
    else if (rel.type == R_ARM_TARGET2)
      rel.type = ctx.arg.target2;
    const Field field = relocTypeOf(rel.type).field;
    // relocate() reports those past the end.
    if (rel.offset + sizeOf(field) <= contents.size())
      rel.addend = readAddend(contents.data() + rel.offset, field, features.hasJ1J2, elf.isBigEndian);
  }
}

// A canonical ifunc is one: its PLT entry.
bool yauld::isArmFunction(Ctx &ctx, const ObjFile &file, u32 symIndex) {
  const bool isLocal = symIndex < file.firstGlobal;
  const u32 type = isLocal ? file.syms[symIndex].type() : typeOf(ctx, file.symId[symIndex - file.firstGlobal]);
  return type == STT_FUNC || (type == STT_GNU_IFUNC && isCanonical(ctx, file, symIndex));
}

// Returns what remains of an offset for an instruction of a group: each one adds the 8 highest bits of the rest, from
// an even bit on. Also returns the number of zeros before them. (lld: getRemAndLZForGroup)
static std::pair<u32, u32> restForGroup(u32 group, u32 offset) {
  u32 numZeros = std::countl_zero(offset) & ~1;
  for (; group && numZeros != 32; --group) {
    offset &= 0xffffff >> numZeros;
    numZeros = std::countl_zero(offset) & ~1;
  }
  return {offset, numZeros};
}

namespace {
struct ARMPlace : Place {
  // value: with the sign of a 32-bit number
  void store(const ARM &arch, i64 value) const;

private:
  void warnAboutState() const;
  bool isFunction() const { return isArmFunction(ctx, file, rel.sym); }
  // Returns the value for an instruction that loads data relative to its address. That a function is Thumb code does
  // not matter there.
  i64 withoutThumbBit(i64 value) const { return isFunction() ? value & ~1 : value; }
  void storeAlu(i64 value, u32 group, bool isChecked) const;
  std::pair<u32, u32> loadOffset(i64 value, u32 group, u32 bits) const;
};
} // namespace

// Reports a call to a symbol that is no function, but in the other instruction set. (lld: stateChangeWarning)
void ARMPlace::warnAboutState() const {
  const ElfSym &sym = file.syms[rel.sym];
  const ObjFile &owner = *ctx.objs[sec.file]; // file is that of the symbol for a branch to a thunk.
  string msg = locationOf(ctx, owner, &sec, rel.offset);
  msg += ": branch and link relocation: " + ctx.arch->relocName(rel.type);
  if (sym.type() == STT_SECTION) {
    msg += " to STT_SECTION symbol " + file.secName(&file.secs[file.secOf(sym)]) + " ; interworking not performed";
  } else {
    const string name(rawName(ctx, file, rel.sym));
    msg += " to non STT_FUNC symbol: " + name +
           " interworking not performed; consider using directive '.type " + name +
           ", %function' to give symbol type STT_FUNC if interworking between ARM and Thumb is required";
  }
  if (const string source = sourceOf(ctx, owner, &sec, rel.offset, ""); !source.empty())
    msg += "; " + source;
  diag(ctx, {u64(loc - ctx.out.buf)}, msg, /*isWarning=*/true);
}

// add or sub, whose immediate operand is a byte that is rotated by an even number of bits
void ARMPlace::storeAlu(i64 value, u32 group, bool isChecked) const {
  const u32 opcode = value < 0 ? 1 << 22 : 1 << 23;
  const u64 offset = value < 0 ? -value : value;
  auto [immediate, numZeros] = restForGroup(group, offset);
  u32 rotation = 0;
  if (numZeros < 24) {
    immediate = std::rotr(immediate, 24 - numZeros);
    rotation = (numZeros + 8) << 7;
  }
  if (isChecked && immediate > 0xff)
    diag(ctx, {u64(loc - ctx.out.buf)},
         locationOf(ctx, file, &sec, rel.offset) + ": unencodeable immediate " + std::to_string(offset) +
             " for relocation " + ctx.arch->relocName(rel.type));
  write<u32>(ctx, loc, (read<u32>(ctx, loc) & 0xff3ff000) | opcode | rotation | (immediate & 0xff));
}

// Returns the offset of an instruction that loads data, and the bit that tells that it is not negative.
std::pair<u32, u32> ARMPlace::loadOffset(i64 value, u32 group, u32 bits) const {
  value = withoutThumbBit(value);
  const u32 offset = restForGroup(group, value < 0 ? -value : value).first;
  checkUnsigned(offset, bits);
  return {offset, value < 0 ? 0 : 1 << 23};
}

// lld: ARM::relocate
void ARMPlace::store(const ARM &arch, i64 value) const {
  const auto [field, group] = relocTypeOf(rel.type);
  auto setBits = [&](u32 mask, u32 bits) { write<u32>(ctx, loc, (read<u32>(ctx, loc) & ~mask) | bits); };
  auto setHalf = [&](u32 offset, u32 mask, u32 bits) {
    write<u16>(ctx, loc + offset, (read<u16>(ctx, loc + offset) & ~mask) | bits);
  };
  switch (field) {
  case None:
    return;
  case Word:
    return write<u32>(ctx, loc, value);
  case Prel31:
    checkSigned(value, 31);
    return setBits(0x7fffffff, value & 0x7fffffff);

  case ArmCall: {
    // bl stays in the instruction set, blx changes it. For a function, the linker chooses.
    const bool isThumb = value & 1;
    const bool isBlx = (read<u32>(ctx, loc) & 0xfe000000) == 0xfa000000;
    const bool canChoose = isFunction();
    if (!canChoose && isBlx != isThumb)
      warnAboutState();
    if (canChoose ? isThumb : isBlx) {
      checkSigned(value, 26);
      return write<u32>(ctx, loc, 0xfa000000 | (value & 2) << 23 | (value >> 2 & 0xffffff));
    }
    setBits(0xff000000, 0xeb000000);
  }
    [[fallthrough]];
  case Branch24:
    checkSigned(value, 26);
    return setBits(0xffffff, value >> 2 & 0xffffff);
  case Movw:
    return setBits(0xf0fff, (value & 0xf000) << 4 | (value & 0xfff));
  case Movt:
    return setBits(0xf0fff, (value >> 16 & 0xf000) << 4 | (value >> 16 & 0xfff));
  case Alu:
  case AluNc:
    return storeAlu(value, group, field == Alu);
  case Ldr: {
    const auto [offset, isPositive] = loadOffset(value, group, 12);
    return setBits(0x800fff, isPositive | offset);
  }
  case Ldrs: {
    const auto [offset, isPositive] = loadOffset(value, group, 8);
    return setBits(0x800f0f, isPositive | (offset & 0xf0) << 4 | (offset & 0xf));
  }

  case ThmJump8:
    checkSigned(value, 9);
    return setHalf(0, 0xff, value >> 1 & 0xff);
  case ThmJump11:
    checkSigned(value, 12);
    return setHalf(0, 0x7ff, value >> 1 & 0x7ff);
  case ThmJump19:
    // S:J2:J1:imm6:imm11:0
    checkSigned(value, 21);
    setHalf(0, 0x43f, (value >> 10 & 0x400) | (value >> 12 & 0x3f));
    return write<u16>(ctx, loc + 2, 0x8000 | (value >> 8 & 0x800) | (value >> 5 & 0x2000) | (value >> 1 & 0x7ff));
  case ThmCall: {
    const bool isThumb = value & 1 || arch.hasThumbPlt();
    const bool isBlx = !(read<u16>(ctx, loc + 2) & 0x1000);
    const bool canChoose = isFunction() || slotsOf(ctx, file, rel.sym).plt;
    if (!canChoose && isBlx == isThumb)
      warnAboutState();
    if (canChoose ? !isThumb : isBlx) {
      // blx is relative to its address rounded down to a multiple of 4.
      value = alignTo(value, 4);
      setHalf(2, 0x1000, 0);
    } else {
      setHalf(2, 0x1000, 0x1000);
    }
    if (!arch.features.hasJ1J2) {
      checkSigned(value, 23);
      write<u16>(ctx, loc, 0xf000 | (value >> 12 & 0x7ff));
      return setHalf(2, 0x2fff, 0x2800 | (value >> 1 & 0x7ff));
    }
  }
    [[fallthrough]];
  case ThmJump24: {
    // S:I1:I2:imm10:imm11:0, where J1 = !I1 ^ S and J2 = !I2 ^ S
    checkSigned(value, 25);
    const u32 sign = value >> 24 & 1;
    const u32 j1 = (value >> 23 & 1) ^ sign ^ 1;
    const u32 j2 = (value >> 22 & 1) ^ sign ^ 1;
    write<u16>(ctx, loc, 0xf000 | sign << 10 | (value >> 12 & 0x3ff));
    return setHalf(2, 0x2fff, j1 << 13 | j2 << 11 | (value >> 1 & 0x7ff));
  }
  case ThmMovt:
    value >>= 16;
    [[fallthrough]];
  case ThmMovw:
    // imm4:i:imm3:imm8
    write<u16>(ctx, loc, (field == ThmMovw ? 0xf240 : 0xf2c0) | (value >> 1 & 0x400) | (value >> 12 & 0xf));
    return setHalf(2, 0x70ff, (value << 4 & 0x7000) | (value & 0xff));
  case ThmAluAbs:
    return setHalf(0, 0xff, value >> (8 * group) & 0xff);
  case ThmAdr: {
    const u32 offset = value < 0 ? -value : value;
    checkUnsigned(offset, 12);
    setHalf(0, 0x4f0, (value < 0 ? 0xa0 : 0) | (offset & 0x800) >> 1);
    return setHalf(2, 0x70ff, (offset & 0x700) << 4 | (offset & 0xff));
  }
  case ThmPc8:
    value = withoutThumbBit(value);
    checkUnsigned(value, 10);
    checkAlign(value, 4);
    return setHalf(0, 0xff, value >> 2 & 0xff);
  case ThmPc12: {
    value = withoutThumbBit(value);
    const u32 offset = value < 0 ? -value : value;
    checkUnsigned(offset, 12);
    // As in lld, an instruction that subtracts the offset cannot be made from one that adds it.
    if (value >= 0)
      setHalf(0, 0, 0x80);
    return setHalf(2, 0xfff, offset & 0xfff);
  }
  }
}

// Returns the address that R_ARM_SBREL32 and the like subtract: that of the first section of the segment with the
// symbol. (lld: getARMStaticBase)
static std::optional<u64> staticBaseOf(Ctx &ctx, const ObjFile &file, u32 symIndex) {
  const Sec *sec = nullptr;
  if (symIndex >= file.firstGlobal)
    sec = ctx.symSec[file.symId[symIndex - file.firstGlobal]];
  else if (const u32 secIndex = file.secOf(file.syms[symIndex]); secIndex >= firstSec)
    sec = &file.secs[secIndex];
  const OutSec *out = sec ? outOf(ctx, sec->osec) : nullptr;
  if (!out || out->load < 0)
    return std::nullopt;
  return ctx.outs[ctx.phdrs[out->load].first].addr;
}

// Returns what a relative relocation of an undefined symbol without a PLT entry evaluates to. As the symbol is weak,
// the code does not run. (lld: getARMUndefinedRelativeWeakVA)
static i64 offsetToUndefined(Field field, i64 addend) {
  switch (field) {
  case ThmJump8:
  case ThmJump11:
    return 2 + addend; // the next instruction
  case ArmCall:
  case Branch24:
  case Prel31:
  case ThmJump19:
  case ThmJump24:
    return 4 + addend;
  case ThmCall:
    return 5 + addend;
  case ThmPc8:
    return 0; // A negative offset does not fit.
  default:
    return addend;
  }
}

// Returns the value of a relocation in a section with SHF_ALLOC, or nothing if the place keeps its contents.
static std::optional<u64> valueOf(Ctx &ctx, const ObjFile &file, const Sec &sec, const Rela &rel, Field field, u64 pc) {
  const RelocValue resolved = resolve(ctx, file, sec, rel, symbolVA(ctx, file, rel.sym));
  if (resolved.isUnused)
    return std::nullopt;
  const i64 addend = rel.addend;
  const u64 fromPlace = addend - pc;
  switch (ctx.arch->classOf(rel.type)) {
  case CWord:
    return resolved.hasDynRel && resolved.target.preempt ? u64(addend) : resolved.value;
  case CPc:
  case CPlt: {
    const Target &target = resolved.target;
    if (target.undef && !(target.preempt && ctx.arch->usesPlt(rel.type)))
      return offsetToUndefined(field, addend);
    return resolved.value - (alignsPlace(field) ? pc & ~3ull : pc);
  }
  case CGot:
    return gotVA(ctx, file, rel.sym, GotAddress) + fromPlace;
  case CTlsIeOnly:
    return gotVA(ctx, file, rel.sym, GotTlsIe) + fromPlace;
  case CTlsGdOnly:
    return gotVA(ctx, file, rel.sym, GotTlsGd) + fromPlace;
  case CTlsLdOnly:
    return gotEntryVA(ctx, 1) + fromPlace;
  case CTlsLe:
    return resolved.tpOffset;
  case CGotBasePc:
    return synAddr(ctx, SynGot) + fromPlace;
  case CGotBaseRel:
    return resolved.value - synAddr(ctx, SynGot);
  case CGotBaseGot:
    return gotVA(ctx, file, rel.sym, GotAddress) + addend - synAddr(ctx, SynGot);
  default:
    if (!isStaticBaseRel(rel.type))
      return resolved.value;
    const std::optional<u64> base = staticBaseOf(ctx, file, rel.sym);
    if (!base)
      diag(ctx, {pc}, "SBREL relocation to " + string(rawName(ctx, file, rel.sym)) + " without static base");
    return resolved.value - base.value_or(0);
  }
}

void ARM::relocate(Ctx &ctx, const ObjFile &file, const Sec &sec, const Rela *rel, const Rela *end, u8 *at,
                   u64 va) const {
  for (; rel != end; ++rel) {
    const Field field = relocTypeOf(rel->type).field;
    if (field == None)
      continue;
    checkEnd(ctx, sec, *rel, sizeOf(field));
    const std::optional<u64> value = valueOf(ctx, file, sec, *rel, field, va + rel->offset);
    if (value)
      ARMPlace{ctx, file, sec, *rel, at + rel->offset}.store(*this, signExtend(*value, 32));
  }
}

void ARM::store(Ctx &ctx, const ObjFile &file, const Sec &sec, const Rela &rel, u8 *loc, u64 value) const {
  checkEnd(ctx, sec, rel, sizeOf(relocTypeOf(rel.type).field));
  // As in lld, R_ARM_SBREL32 is the address of the symbol here, although it is relative to the static base.
  ARMPlace{ctx, file, sec, rel, loc}.store(*this, signExtend(value, 32));
}

// --be8

// Reverses the bytes of each instruction in [at, end), or of each halfword of Thumb code.
static void swapCode(u8 *at, u8 *end, bool isThumb) {
  const u32 width = isThumb ? 2 : 4;
  for (; at + width <= end; at += width)
    std::reverse(at, at + width);
}

// The mapping symbols $a, $t and $d tell where ARM code, Thumb code and data start. (lld: convertArmInstructionstoBE8)
void yauld::swapCode(Ctx &ctx) {
  if (!hasSwappedCode(ctx))
    return;
  struct MappingSym {
    u32 sec;
    u32 offset;
    char kind;
  };
  parallelFor(ctx, ctx.liveObjs.size, [&](size_t pos) {
    const ObjFile &file = *ctx.liveObjs[pos];
    std::vector<MappingSym> syms;
    for (u32 i = 1; i < file.firstGlobal; ++i) {
      const ElfSym &sym = file.syms[i];
      const char *name = file.strtab + sym.name;
      const u32 secIndex = file.secOf(sym);
      const bool isMapping =
          name[0] == '$' && (name[1] == 'a' || name[1] == 't' || name[1] == 'd') && (!name[2] || name[2] == '.');
      if (isMapping && secIndex >= firstSec && file.secs[secIndex].flags & SExec && hasPlace(ctx, file, secIndex))
        syms.push_back({secIndex, u32(sym.value), name[1]});
    }
    std::stable_sort(syms.begin(), syms.end(), [](const MappingSym &a, const MappingSym &b) {
      return std::pair(a.sec, a.offset) < std::pair(b.sec, b.offset);
    });
    for (size_t i = 0; i < syms.size(); ++i) {
      const auto [secIndex, offset, kind] = syms[i];
      const Sec &sec = file.secs[secIndex];
      const OutSec &out = *outOf(ctx, sec.osec);
      u32 end = sec.size;
      if (i + 1 < syms.size() && syms[i + 1].sec == secIndex)
        end = std::min(end, syms[i + 1].offset);
      u8 *contents = ctx.out.buf + out.off + file.secOff[secIndex];
      if (kind != 'd' && offset < end && !(sec.flags & SPieces) && out.type != SHT_NOBITS)
        ::swapCode(contents + offset, contents + end, /*isThumb=*/kind == 't');
    }
  });
}

// Thunks

bool yauld::hasThumbPlt(const Ctx &ctx) { return static_cast<const ARM *>(ctx.arch)->hasThumbPlt(); }

// lld: ARM::needsThunk
bool yauld::needsInterworking(const Ctx &ctx, u32 type, u64 destination, bool isFunction) {
  if (isThumbBranch(type) == bool(destination & 1))
    return false;
  const bool isCall = type == R_ARM_CALL || type == R_ARM_THM_CALL;
  // bl can become blx. Without a function, it is not known which instruction set the destination has.
  return !static_cast<const ARM *>(ctx.arch)->features.hasBlx || (!isCall && isFunction);
}

// The names tell the first architecture that has the instructions, the instruction set at the start of the thunk,
// whether the address is absolute, and for v4 whether the thunk can change the instruction set.

static constexpr ARMLongThunk armV7Abs = {
    .prefix = "__ARMv7ABSLongThunk_",
    .words = {
        0xe300c000, // movw ip, :lower16:S
        0xe340c000, // movt ip, :upper16:S
        0xe12fff1c, // bx ip
    },
    .fixups = {{0, R_ARM_MOVW_ABS_NC}, {4, R_ARM_MOVT_ABS}},
    .shortBranch = R_ARM_JUMP24,
};
static constexpr ARMLongThunk armV7Pi = {
    .prefix = "__ARMV7PILongThunk_",
    .words = {
        0xe300c000, // movw ip, :lower16:(S - (P + 16))
        0xe340c000, // movt ip, :upper16:(S - (P + 16))
        0xe08cc00f, // add ip, ip, pc
        0xe12fff1c, // bx ip
    },
    .fixups = {{0, R_ARM_MOVW_PREL_NC}, {4, R_ARM_MOVT_PREL}},
    .base = 16,
    .shortBranch = R_ARM_JUMP24,
};
static constexpr ARMLongThunk thumbV7Abs = {
    .prefix = "__Thumbv7ABSLongThunk_",
    .halfwords = {
        0xf240, 0x0c00, // movw ip, :lower16:S
        0xf2c0, 0x0c00, // movt ip, :upper16:S
        0x4760,         // bx ip
    },
    .fixups = {{0, R_ARM_THM_MOVW_ABS_NC}, {4, R_ARM_THM_MOVT_ABS}},
    .shortBranch = R_ARM_THM_JUMP24,
};
static constexpr ARMLongThunk thumbV7Pi = {
    .prefix = "__ThumbV7PILongThunk_",
    .halfwords = {
        0xf240, 0x0c00, // movw ip, :lower16:(S - (P + 12))
        0xf2c0, 0x0c00, // movt ip, :upper16:(S - (P + 12))
        0x44fc,         // add ip, pc
        0x4760,         // bx ip
    },
    .fixups = {{0, R_ARM_THM_MOVW_PREL_NC}, {4, R_ARM_THM_MOVT_PREL}},
    .base = 12,
    .shortBranch = R_ARM_THM_JUMP24,
};

// v6-M only has Thumb code, in which few instructions can use ip.
static constexpr ARMLongThunk thumbV6MAbs = {
    .prefix = "__Thumbv6MABSLongThunk_",
    .halfwords = {
        0xb403, // push {r0, r1}; r1 makes room for the address
        0x4801, // ldr r0, [pc, #4]
        0x9001, // str r0, [sp, #4]
        0xbd01, // pop {r0, pc}
    },
    .words = {0}, // S
};
static constexpr ARMLongThunk thumbV6MAbsXO = {
    .prefix = "__Thumbv6MABSXOLongThunk_",
    .halfwords = {
        0xb403, // push {r0, r1}; r1 makes room for the address
        0x2000, // movs r0, :upper8_15:S
        0x0200, // lsls r0, r0, #8
        0x3000, // adds r0, :upper0_7:S
        0x0200, // lsls r0, r0, #8
        0x3000, // adds r0, :lower8_15:S
        0x0200, // lsls r0, r0, #8
        0x3000, // adds r0, :lower0_7:S
        0x9001, // str r0, [sp, #4]
        0xbd01, // pop {r0, pc}
    },
    .fixups = {{2, R_ARM_THM_ALU_ABS_G3},
               {6, R_ARM_THM_ALU_ABS_G2_NC},
               {10, R_ARM_THM_ALU_ABS_G1_NC},
               {14, R_ARM_THM_ALU_ABS_G0_NC}},
};
static constexpr ARMLongThunk thumbV6MPi = {
    .prefix = "__Thumbv6MPILongThunk_",
    .halfwords = {
        0xb401, // push {r0}
        0x4802, // ldr r0, [pc, #8]
        0x4684, // mov ip, r0
        0xbc01, // pop {r0}
        0x44e7, // add pc, ip
        0x46c0, // nop
    },
    .words = {0}, // S - (P + 12)
    .base = 12,
};

// From v5 on, a load of pc can change the instruction set.
static constexpr ARMLongThunk armV5Abs = {
    .prefix = "__ARMv5LongLdrPcThunk_",
    .words = {
        0xe51ff004, // ldr pc, [pc, #-4]
        0,          // S
    },
    .shortBranch = R_ARM_JUMP24,
};
static constexpr ARMLongThunk armV4AbsBx = {
    .prefix = "__ARMv4ABSLongBXThunk_",
    .words = {
        0xe59fc000, // ldr ip, [pc]
        0xe12fff1c, // bx ip
        0,          // S
    },
    .shortBranch = R_ARM_JUMP24,
};
static constexpr ARMLongThunk armV4Pi = {
    .prefix = "__ARMv4PILongThunk_",
    .words = {
        0xe59fc000, // ldr ip, [pc]
        0xe08ff00c, // add pc, pc, ip
        0,          // S - (P + 12)
    },
    .base = 12,
    .shortBranch = R_ARM_JUMP24,
};
static constexpr ARMLongThunk armV4PiBx = {
    .prefix = "__ARMv4PILongBXThunk_",
    .words = {
        0xe59fc004, // ldr ip, [pc, #4]
        0xe08fc00c, // add ip, pc, ip
        0xe12fff1c, // bx ip
        0,          // S - (P + 12)
    },
    .base = 12,
    .shortBranch = R_ARM_JUMP24,
};

// These change to ARM code first. ARM recommends a branch to the bx after it.
static constexpr ARMLongThunk thumbV4Abs = {
    .prefix = "__Thumbv4ABSLongThunk_",
    .halfwords = {
        0x4778, // bx pc
        0xe7fd, // b #-6
    },
    .words = {
        0xe59fc000, // ldr ip, [pc]
        0xe12fff1c, // bx ip
        0,          // S
    },
};
static constexpr ARMLongThunk thumbV4AbsBx = {
    .prefix = "__Thumbv4ABSLongBXThunk_",
    .halfwords = {
        0x4778, // bx pc
        0xe7fd, // b #-6
    },
    .words = {
        0xe51ff004, // ldr pc, [pc, #-4]
        0,          // S
    },
};
static constexpr ARMLongThunk thumbV4Pi = {
    .prefix = "__Thumbv4PILongThunk_",
    .halfwords = {
        0x4778, // bx pc
        0xe7fd, // b #-6
    },
    .words = {
        0xe59fc004, // ldr ip, [pc, #4]
        0xe08fc00c, // add ip, pc, ip
        0xe12fff1c, // bx ip
        0,          // S - (P + 16)
    },
    .base = 16,
};
static constexpr ARMLongThunk thumbV4PiBx = {
    .prefix = "__Thumbv4PILongBXThunk_",
    .halfwords = {
        0x4778, // bx pc
        0xe7fd, // b #-6
    },
    .words = {
        0xe59fc000, // ldr ip, [pc]
        0xe08cf00f, // add pc, ip, pc
        0,          // S - (P + 16)
    },
    .base = 16,
};

// lld: addThunkArm
const ARMLongThunk &yauld::longThunkFor(Ctx &ctx, u32 type, bool toThumb, const OutSec &out, const ObjFile &file,
                                        u32 sym) {
  const Features &features = static_cast<const ARM *>(ctx.arch)->features;
  const bool isPic = ctx.arg.pic || ctx.arg.picVeneer;
  const bool fromThumb = isThumbBranch(type);
  if (features.hasMovtMovw) {
    if (fromThumb)
      return isPic ? thumbV7Pi : thumbV7Abs;
    return isPic ? armV7Pi : armV7Abs;
  }

  auto fail = [&](const char *target) {
    fatal(ctx, "relocation " + ctx.arch->relocName(type) + " to " + symbolName(ctx, file, sym) + " not supported for " +
                   target);
  };
  if (features.hasJ1J2) {
    if (!fromThumb)
      fail("Armv6-M targets");
    const bool isExecuteOnly = out.flags & SHF_ARM_PURECODE;
    // As in lld, --pic-veneer has no effect here.
    if (!ctx.arg.pic)
      return isExecuteOnly ? thumbV6MAbsXO : thumbV6MAbs;
    if (isExecuteOnly)
      fail("Armv6-M targets for position independent and execute only code");
    return thumbV6MPi;
  }

  if (fromThumb && type != R_ARM_THM_CALL)
    fail(features.hasBlx ? "Armv5 or Armv6 targets" : "Armv4 or Armv4T target");
  // blx can go to an ARM thunk.
  if (features.hasBlx)
    return isPic ? armV4PiBx : armV5Abs;
  if (fromThumb) {
    if (toThumb)
      return isPic ? thumbV4Pi : thumbV4Abs;
    return isPic ? thumbV4PiBx : thumbV4AbsBx;
  }
  if (toThumb)
    return isPic ? armV4PiBx : armV4AbsBx;
  return isPic ? armV4Pi : armV5Abs;
}

// PLT

static void writeWords(Ctx &ctx, u8 *at, std::initializer_list<u32> words) {
  writeArray(ctx, at, words.begin(), words.size());
}
static void writeHalves(Ctx &ctx, u8 *at, std::initializer_list<u16> halves) {
  writeArray(ctx, at, halves.begin(), halves.size());
}
constexpr u32 trapWord = 0xd4d4d4d4;

// Instructions that add an offset to pc in three parts reach that far.
static bool isInReach(u64 offset) { return !(offset >> 27); }

// lld: ARM::addPltHeaderSymbols, ARM::addPltSymbols
void ARM::setPltSymbols() {
  if (hasThumbPlt()) {
    pltHeaderSymbols = {{"$t", 0}, {"$d", 12}};
    pltEntrySymbols = {{"$t", 0}};
  } else {
    pltHeaderSymbols = {{"$a", 0}, {"$d", 16}};
    pltEntrySymbols = {{"$a", 0}, {"$d", 12}};
  }
}

// Writes the code that goes to the function of the dynamic linker that binds lazily, whose address is the third word of
// .got.plt. lr has the address of that word then. (lld: ARM::writePltHeader)
static void writePltHeader(Ctx &ctx, u8 *at, u64 va, u64 gotPlt, bool isThumb) {
  if (isThumb) {
    // push {lr}; ldr.w lr, [pc, #8]; add lr, pc; ldr pc, [lr, #8]!
    writeHalves(ctx, at, {0xb500, 0xf8df, 0xe008, 0x44fe, 0xf85e, 0xff08});
    writeWords(ctx, at + 12, {u32(gotPlt - va - 16), trapWord, trapWord, trapWord, trapWord});
    return;
  }
  const u64 offset = gotPlt - va - 4;
  if (isInReach(offset))
    writeWords(ctx, at, {
                            0xe52de004,                               // str lr, [sp, #-4]!
                            0xe28fe600 | u32(offset >> 20 & 0xff),    // add lr, pc, #0x0NN00000
                            0xe28eea00 | u32(offset >> 12 & 0xff),    // add lr, lr, #0x000NN000
                            0xe5bef000 | u32(offset & 0xfff),         // ldr pc, [lr, #0x00000NNN]!
                            trapWord,
                            trapWord,
                            trapWord,
                            trapWord,
                        });
  else
    writeWords(ctx, at, {
                            0xe52de004, // str lr, [sp, #-4]!
                            0xe59fe004, // ldr lr, [pc, #4]
                            0xe08fe00e, // add lr, pc, lr
                            0xe5bef008, // ldr pc, [lr, #8]!
                            u32(gotPlt - va - 16),
                            trapWord,
                            trapWord,
                            trapWord,
                        });
}

// Writes a jump to the address in the slot, whose address ip has then. (lld: ARM::writePlt)
static void writePltEntry(Ctx &ctx, u8 *at, u64 va, u64 slot, bool isThumb) {
  if (isThumb) {
    const u32 offset = slot - va - 12;
    auto halves = [](u32 opcode, u32 imm) {
      return std::pair<u16, u16>(opcode | (imm >> 1 & 0x400) | imm >> 12, 0x0c00 | (imm << 4 & 0x7000) | (imm & 0xff));
    };
    const auto [movw0, movw1] = halves(0xf240, offset & 0xffff);
    const auto [movt0, movt1] = halves(0xf2c0, offset >> 16);
    // movw ip, offset; movt ip, offset; add ip, pc; ldr.w pc, [ip]; b to the instruction before
    writeHalves(ctx, at, {movw0, movw1, movt0, movt1, 0x44fc, 0xf8dc, 0xf000, 0xe7fc});
    return;
  }
  const u64 offset = slot - va - 8;
  if (isInReach(offset))
    writeWords(ctx, at, {
                            0xe28fc600 | u32(offset >> 20 & 0xff), // add ip, pc, #0x0NN00000
                            0xe28cca00 | u32(offset >> 12 & 0xff), // add ip, ip, #0x000NN000
                            0xe5bcf000 | u32(offset & 0xfff),      // ldr pc, [ip, #0x00000NNN]!
                            trapWord,
                        });
  else
    writeWords(ctx, at, {
                            0xe59fc004, // ldr ip, [pc, #4]
                            0xe08cc00f, // add ip, ip, pc
                            0xe59cf000, // ldr pc, [ip]
                            u32(slot - va - 12),
                        });
}

void ARM::writePlt(Ctx &ctx) const {
  const bool isThumb = hasThumbPlt();
  // The code of the header or of an entry ends where the second symbol, $d, is.
  auto swapForBe8 = [&](u8 *at, u32 size, const std::vector<MappingSymbol> &symbols) {
    if (hasSwappedCode(ctx))
      ::swapCode(at, at + (symbols.size() > 1 ? symbols[1].offset : size), isThumb);
  };
  for (u32 i = 0; i < ctx.ifuncs.size; ++i) {
    const u32 slot = ctx.ifuncs[i].plt;
    u8 *at = synAt(ctx, SynIplt) + pltEntrySize * u64(i);
    writePltEntry(ctx, at, pltEntryVA(ctx, slot), gotPltEntryVA(ctx, slot), isThumb);
    swapForBe8(at, pltEntrySize, pltEntrySymbols);
  }
  u8 *header = synAt(ctx, SynPlt);
  if (!header)
    return;
  const u64 headerVA = synAddr(ctx, SynPlt);
  writePltHeader(ctx, header, headerVA, synAddr(ctx, SynGotPlt), isThumb);
  swapForBe8(header, pltHeaderSize, pltHeaderSymbols);
  for (u32 slot = 1; slot <= ctx.pltSyms.size; ++slot) {
    const u64 slotVA = gotPltEntryVA(ctx, slot);
    u8 *at = header + (pltEntryVA(ctx, slot) - headerVA);
    writePltEntry(ctx, at, pltEntryVA(ctx, slot), slotVA, isThumb);
    swapForBe8(at, pltEntrySize, pltEntrySymbols);
    write<u32>(ctx, synAt(ctx, SynGotPlt) + (slotVA - synAddr(ctx, SynGotPlt)), headerVA);
  }
}
