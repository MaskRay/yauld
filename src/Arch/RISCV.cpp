//===- RISCV.cpp - the RISC-V target --------------------------------------===//

// lld: Arch/RISCV.cpp

#include "../RISCVRelax.h"
#include "RelocValue.h"
#include "Scan.h"
#include <algorithm>

using namespace yauld;

namespace {
struct RISCV final : Arch {
  RISCV() {
    machine = EM_RISCV;
    emulations = {"elf64lriscv"};
    outputFormats = {"elf64-littleriscv"};
    classes = RISCVScan::classes.data();
    numClasses = RISCVScan::classes.size();
    relaxesGot = RISCVScan::relaxesGot;
    symbolicRel = R_RISCV_64;
    relativeRel = R_RISCV_RELATIVE;
    gotRel = R_RISCV_64;
    pltRel = R_RISCV_JUMP_SLOT;
    tlsGotRel = R_RISCV_TLS_TPREL64;
    tlsModuleRel = R_RISCV_TLS_DTPMOD64;
    tlsOffsetRel = R_RISCV_TLS_DTPREL64;
    tlsDescRel = R_RISCV_TLSDESC;
    copyRel = R_RISCV_COPY;
    irelativeRel = R_RISCV_IRELATIVE;
    abs32Rel = R_RISCV_32;
    dtpBias = 0x800;
    maxPageSize = 4096;
    commonPageSize = 4096;
    imageBase = 0x10000;
    gotHeaderEntries = 1;
    gotPltHeaderEntries = 2;
    pltHeaderSize = 32;
    pltEntrySize = 16;
    featureAnd = GNU_PROPERTY_RISCV_FEATURE_1_AND;
  }

  // As in lld, --branch-to-branch has no effect.
  bool isBranch(const Rela *rels, u32 i) const override { return false; }
  bool isJump(const u8 *loc) const override { return false; }
  bool isJumpRel(u32 type) const override { return false; }
  bool addendIsOffset(u32 type, bool isSectionSymbol) const override { return false; }
  string relocName(u32 type) const override;
  bool isDebugRel(u32 type) const override;
  u32 elfFlags(Ctx &ctx) const override;
  // The TLS segment starts at the thread pointer, after padding.
  u64 threadPointer(u64 addr, u64 size, u64 align) const override { return addr - (addr & (align - 1)); }
  void relocate(Ctx &ctx, const ObjFile &file, const Sec &sec, const Rela *rel, const Rela *end, u8 *at,
                u64 va) const override;
  void store(Ctx &ctx, const ObjFile &file, const Sec &sec, const Rela &rel, u8 *loc, u64 value) const override;
  bool readSection(ObjFile &file, u32 type, std::span<const u8> contents) const override;
  void writePlt(Ctx &ctx) const override;
  const Arch *withPltOf(const Config &config, u32 features) const override { return this; }
};
} // namespace

const Arch *yauld::getRISCV() {
  static const RISCV arch;
  return &arch;
}

string RISCV::relocName(u32 type) const {
  switch (type) {
#define RELOC(name, relClass)                                                                                          \
  case name:                                                                                                           \
    return #name;
#include "RISCV.inc"
#undef RELOC
  }
  return "Unknown (" + std::to_string(type) + ")";
}

bool RISCV::isDebugRel(u32 type) const {
  const RelClass cls = classOf(type);
  return type == R_RISCV_32 || type == R_RISCV_64 || type == R_RISCV_32_PCREL || cls == CDiff || cls == CUlebSet ||
         cls == CUlebSub;
}

// lld: RISCV::calcEFlags
u32 RISCV::elfFlags(Ctx &ctx) const {
  const ObjFile *first = nullptr;
  u32 flags = 0;
  for (const ObjFile *file : ctx.liveObjs) {
    if (!file->isObject())
      continue;
    const u32 fileFlags = ((const Ehdr *)file->data)->flags;
    if (!first) {
      first = file;
      flags = fileFlags;
    }
    flags |= fileFlags & EF_RISCV_RVC;
    if ((fileFlags ^ flags) & EF_RISCV_FLOAT_ABI)
      error(ctx, file->name() + ": cannot link object files with different floating-point ABI from " + first->name());
    if ((fileFlags ^ flags) & EF_RISCV_RVE)
      error(ctx, file->name() + ": cannot link object files with different EF_RISCV_RVE");
  }
  return flags;
}

bool RISCV::readSection(ObjFile &file, u32 type, std::span<const u8> contents) const {
  if (type == SHT_RISCV_ATTRIBUTES)
    setUnsupported(file, "a .riscv.attributes section");
  return type == SHT_RISCV_ATTRIBUTES;
}

// Instructions

enum Opcode : u32 {
  Addi = 0x13,
  Auipc = 0x17,
  Lui = 0x37,
  Jalr = 0x67,
  Ld = 0x3003,
  Srli = 0x5013,
  Sub = 0x40000033,
};
constexpr u32 nop = Addi;
enum Reg : u32 { X0 = 0, Tp = 4, T0 = 5, T1 = 6, T2 = 7, A0 = 10, T3 = 28 };

static u32 iType(Opcode op, Reg rd, Reg rs1, u32 imm) { return op | rd << 7 | rs1 << 15 | imm << 20; }
static u32 rType(Opcode op, Reg rd, Reg rs1, Reg rs2) { return op | rd << 7 | rs1 << 15 | rs2 << 20; }
static u32 uType(Opcode op, Reg rd, u32 imm) { return op | rd << 7 | imm << 12; }

// Returns the bits [last, first] of a value, shifted to `to`.
static u32 bitsAt(u64 value, u32 first, u32 last, u32 to) {
  return u32(value >> last & ((1u << (first - last + 1)) - 1)) << to;
}

// Replace the operand of auipc and lui, and of the instructions that add the lower 12 bits.
static void setHi20(u8 *loc, u64 value) { write<u32>(loc, (read<u32>(loc) & 0xfff) | ((value + 0x800) & 0xfffff000)); }
static void setLo12I(u8 *loc, u64 value) { write<u32>(loc, (read<u32>(loc) & 0xfffff) | lo12(value) << 20); }
static void setLo12S(u8 *loc, u64 value) {
  write<u32>(loc, (read<u32>(loc) & 0x1fff07f) | bitsAt(value, 11, 5, 25) | bitsAt(value, 4, 0, 7));
}

// Applying relocations

// Returns the number of bytes that a relocation of the type changes.
static u32 fieldSize(u32 type) {
  switch (type) {
  case R_RISCV_ADD8:
  case R_RISCV_SUB6:
  case R_RISCV_SUB8:
  case R_RISCV_SET6:
  case R_RISCV_SET8:
  case R_RISCV_SET_ULEB128:
  case R_RISCV_SUB_ULEB128:
    return 1;
  case R_RISCV_ADD16:
  case R_RISCV_SUB16:
  case R_RISCV_SET16:
  case R_RISCV_RVC_BRANCH:
  case R_RISCV_RVC_JUMP:
    return 2;
  case R_RISCV_64:
  case R_RISCV_ADD64:
  case R_RISCV_SUB64:
  case R_RISCV_CALL:
  case R_RISCV_CALL_PLT:
    return 8;
  default:
    return 4;
  }
}

// Stores what a relocation evaluates to. (lld: RISCV::relocate)
static void storeAt(const Place &place, u64 value) {
  u8 *loc = place.loc;
  switch (place.rel.type) {
  // Data
  case R_RISCV_32:
  case R_RISCV_SET32:
    return write<u32>(loc, value);
  case R_RISCV_64:
    return write<u64>(loc, value);
  case R_RISCV_32_PCREL:
  case R_RISCV_PLT32:
  case R_RISCV_GOT32_PCREL:
    place.checkSigned(value, 32);
    return write<u32>(loc, value);
  case R_RISCV_ADD8:
    *loc += value;
    return;
  case R_RISCV_ADD16:
    return write<u16>(loc, read<u16>(loc) + value);
  case R_RISCV_ADD32:
    return write<u32>(loc, read<u32>(loc) + value);
  case R_RISCV_ADD64:
    return write<u64>(loc, read<u64>(loc) + value);
  case R_RISCV_SUB6:
    *loc = (*loc & 0xc0) | ((*loc - value) & 0x3f);
    return;
  case R_RISCV_SUB8:
    *loc -= value;
    return;
  case R_RISCV_SUB16:
    return write<u16>(loc, read<u16>(loc) - value);
  case R_RISCV_SUB32:
    return write<u32>(loc, read<u32>(loc) - value);
  case R_RISCV_SUB64:
    return write<u64>(loc, read<u64>(loc) - value);
  case R_RISCV_SET6:
    *loc = (*loc & 0xc0) | (value & 0x3f);
    return;
  case R_RISCV_SET8:
    *loc = value;
    return;
  case R_RISCV_SET16:
    return write<u16>(loc, value);

  // Branches
  case R_RISCV_RVC_BRANCH:
    place.checkSigned(value, 9);
    place.checkAlign(value, 2);
    return write<u16>(loc, (read<u16>(loc) & 0xe383) | bitsAt(value, 8, 8, 12) | bitsAt(value, 4, 3, 10) |
                               bitsAt(value, 7, 6, 5) | bitsAt(value, 2, 1, 3) | bitsAt(value, 5, 5, 2));
  case R_RISCV_RVC_JUMP:
    place.checkSigned(value, 12);
    place.checkAlign(value, 2);
    return write<u16>(loc, (read<u16>(loc) & 0xe003) | bitsAt(value, 11, 11, 12) | bitsAt(value, 4, 4, 11) |
                               bitsAt(value, 9, 8, 9) | bitsAt(value, 10, 10, 8) | bitsAt(value, 6, 6, 7) |
                               bitsAt(value, 7, 7, 6) | bitsAt(value, 3, 1, 3) | bitsAt(value, 5, 5, 2));
  case R_RISCV_JAL:
    place.checkSigned(value, 21);
    place.checkAlign(value, 2);
    return write<u32>(loc, (read<u32>(loc) & 0xfff) | bitsAt(value, 20, 20, 31) | bitsAt(value, 10, 1, 21) |
                               bitsAt(value, 11, 11, 20) | bitsAt(value, 19, 12, 12));
  case R_RISCV_BRANCH:
    place.checkSigned(value, 13);
    place.checkAlign(value, 2);
    return write<u32>(loc, (read<u32>(loc) & 0x1fff07f) | bitsAt(value, 12, 12, 31) | bitsAt(value, 10, 5, 25) |
                               bitsAt(value, 4, 1, 8) | bitsAt(value, 11, 11, 7));
  case R_RISCV_CALL:
  case R_RISCV_CALL_PLT: {
    // auipc and jalr
    const i64 upper = i64(value + 0x800) >> 12;
    place.checkSigned(upper, 20);
    if (!fitsSigned(upper, 20))
      return;
    setHi20(loc, value);
    return setLo12I(loc + 4, value);
  }

  // Parts of an address
  case R_RISCV_HI20:
  case R_RISCV_GOT_HI20:
  case R_RISCV_PCREL_HI20:
  case R_RISCV_TPREL_HI20:
  case R_RISCV_TLS_GOT_HI20:
  case R_RISCV_TLS_GD_HI20:
  case R_RISCV_TLSDESC_HI20:
    place.checkSigned(i64(value + 0x800) >> 12, 20);
    return setHi20(loc, value);
  case R_RISCV_LO12_I:
  case R_RISCV_PCREL_LO12_I:
  case R_RISCV_TPREL_LO12_I:
  case R_RISCV_TLSDESC_LOAD_LO12:
  case R_RISCV_TLSDESC_ADD_LO12:
    return setLo12I(loc, value);
  case R_RISCV_LO12_S:
  case R_RISCV_PCREL_LO12_S:
  case R_RISCV_TPREL_LO12_S:
    return setLo12S(loc, value);
  }
}

void RISCV::store(Ctx &ctx, const ObjFile &file, const Sec &sec, const Rela &rel, u8 *loc, u64 value) const {
  checkEnd(ctx, sec, rel, fieldSize(rel.type));
  storeAt(Place{ctx, file, sec, rel, loc}, value);
}

namespace {
// Relocates a section with SHF_ALLOC. (lld: RISCV::relocateAlloc)
class Relocator {
public:
  // The relocations are sorted by offset. kinds: per relocation, or null
  Relocator(Ctx &ctx, const ObjFile &file, const Sec &sec, std::span<const Rela> rels, const Relaxation *kinds, u8 *at,
            u64 va)
      : ctx(ctx), file(file), sec(sec), rels(rels), kinds(kinds), at(at), va(va) {}
  void run();

private:
  u64 symVAOf(const Rela &rel) const {
    return rel.sym >= file.firstGlobal ? ctx.symVA[file.symId[rel.sym - file.firstGlobal]] : file.localVA[rel.sym];
  }
  u64 valueOf(const Rela &rel, u64 pc) const;
  const Rela *findHi20(const Rela &lo) const;
  void relocateTlsDesc(const Rela &rel, u8 *loc, u64 pc, bool isRelaxable);
  void relocateRelaxed(const Rela &rel, Relaxation kind, u8 *loc, u64 pc);

  Ctx &ctx;
  const ObjFile &file;
  const Sec &sec;
  const std::span<const Rela> rels;
  const Relaxation *const kinds;
  u8 *const at;
  const u64 va; // of `at`

  // The state of the last R_RISCV_TLSDESC_HI20, which the relocations after it refer to
  u64 tlsDescValue = 0;
  bool isTlsLe = false;
  bool isTlsDescRelaxed = false;
};
} // namespace

// Returns what a relocation at the address pc evaluates to. (lld: InputSectionBase::getRelocTargetVA)
u64 Relocator::valueOf(const Rela &rel, u64 pc) const {
  const RelocValue resolved = resolve(ctx, file, sec, rel, symVAOf(rel));
  const Target &target = resolved.target;
  const u64 toPlace = rel.addend - pc;
  // As in lld, the value of a symbol that is not STT_TLS is ignored.
  const u64 tpOffset = target.tls ? resolved.tpOffset : rel.addend;
  switch (ctx.arch->classOf(rel.type)) {
  case CPc:
  case CPlt:
    // An undefined symbol without a PLT entry: a branch goes to itself, the rest to address 0.
    if (target.undef && !(ctx.arch->usesPlt(rel.type) && slotsOf(ctx, file, rel.sym).plt)) {
      const bool isAddress = rel.type == R_RISCV_PCREL_HI20 || rel.type == R_RISCV_32_PCREL;
      return isAddress ? toPlace : rel.addend;
    }
    return resolved.value - pc;
  case CGot:
    return gotVA(ctx, file, rel.sym, GotAddress) + toPlace;
  case CTlsLe:
    return tpOffset;
  case CTlsIeOnly:
    return gotVA(ctx, file, rel.sym, GotTlsIe) + toPlace;
  case CTlsGdOnly:
    return gotVA(ctx, file, rel.sym, GotTlsGd) + toPlace;
  case CTlsDesc:
    if (ctx.arg.shared)
      return gotVA(ctx, file, rel.sym, GotTlsDesc) + toPlace;
    return target.preempt ? gotVA(ctx, file, rel.sym, GotTlsIe) + toPlace : tpOffset;
  default:
    return resolved.value;
  }
}

// Returns the relocation of the auipc whose label an R_RISCV_PCREL_LO12_* refers to, or reports an error and returns
// null. (lld: getPCRelHi20)
const Rela *Relocator::findHi20(const Rela &lo) const {
  auto fail = [&](const string &problem) {
    // The key makes it come after the warning.
    diag(ctx, {u64(at + lo.offset - ctx.out.buf), 1}, locationOf(ctx, file, &sec, lo.offset) + problem);
    return nullptr;
  };
  const Target label = targetOf(ctx, file, lo.sym);
  if (label.undef || (label.id && kindOf(ctx, label.id) != KDefined))
    return fail(" points to undefined symbol");
  const u32 secIndex = label.id ? 0 : file.secOf(file.syms[lo.sym]);
  const Sec *labelSec = label.id ? ctx.symSec[label.id] : secIndex >= firstSec ? &file.secs[secIndex] : nullptr;
  if (!labelSec)
    return fail(": R_RISCV_PCREL_LO12 relocation points to an absolute symbol: " + symbolName(ctx, file, lo.sym));
  // This relocation makes the PLT entry the address of an ifunc.
  if (labelSec != &sec || label.ifunc)
    return fail(": R_RISCV_PCREL_LO12 relocation points to a symbol '" + symbolName(ctx, file, lo.sym) +
                "' in a different section '" +
                (label.ifunc ? ".iplt" : str(ctx.objs[labelSec->file]->secName(labelSec))) + "'");

  const u64 labelOff = label.id ? elfSym(ctx, label.id).value : file.syms[lo.sym].value;
  if (lo.addend)
    diag(ctx, {u64(at + lo.offset - ctx.out.buf)},
         locationOf(ctx, file, &sec, lo.offset) + ": non-zero addend in R_RISCV_PCREL_LO12 relocation to " +
             placeOf(ctx, file, &sec, labelOff) + " is ignored",
         /*isWarning=*/true);
  const Rela wanted{labelOff + lo.addend, 0, 0, 0};
  const auto [first, last] = std::equal_range(rels.begin(), rels.end(), wanted, isBeforeInSection);
  const auto hi = std::find_if(first, last, [](const Rela &rel) {
    return rel.type == R_RISCV_PCREL_HI20 || rel.type == R_RISCV_GOT_HI20 || rel.type == R_RISCV_TLS_GD_HI20 ||
           rel.type == R_RISCV_TLS_GOT_HI20;
  });
  if (hi != last)
    return &*hi;
  return fail(": R_RISCV_PCREL_LO12 relocation points to " + placeOf(ctx, file, &sec, labelOff) +
              " without an associated R_RISCV_PCREL_HI20 relocation");
}

// The input is auipc tX, :tlsdesc_hi:foo; ld tY, :tlsdesc_load_lo:(tX); addi a0, tX, :tlsdesc_add_lo:; jalr t0, 0(tY).
// An executable gets nop; nop; auipc a0, :gottprel_hi:foo; ld a0, :gottprel_lo:(a0) for initial-exec, and nop; nop;
// lui a0, :tprel_hi:foo; addi a0, a0, :tprel_lo:foo for local-exec. (lld: tlsdescToIe, tlsdescToLe)
void Relocator::relocateTlsDesc(const Rela &rel, u8 *loc, u64 pc, bool isRelaxable) {
  const Place place{ctx, file, sec, rel, loc};
  const bool isHi20 = rel.type == R_RISCV_TLSDESC_HI20;
  if (isHi20) {
    tlsDescValue = valueOf(rel, pc);
    isTlsLe = !ctx.arg.shared && !targetOf(ctx, file, rel.sym).preempt;
    isTlsDescRelaxed = isRelaxable;
  }
  if (ctx.arg.shared) {
    if (rel.type != R_RISCV_TLSDESC_CALL)
      storeAt(place, tlsDescValue);
    return;
  }

  // The offset of the GOT entry is relative to the auipc, which is where the addi was.
  if (isHi20 && !isTlsLe)
    tlsDescValue += rel.offset;
  if (rel.type == R_RISCV_TLSDESC_ADD_LO12 && !isTlsLe)
    tlsDescValue -= rel.offset;
  const bool isShort = isTlsLe && fitsSigned(tlsDescValue, 12);
  const bool isAdd = rel.type == R_RISCV_TLSDESC_ADD_LO12;
  if (rel.type == R_RISCV_TLSDESC_CALL) {
    if (isTlsLe)
      write<u32>(loc, iType(Addi, A0, isShort ? X0 : A0, lo12(tlsDescValue)));
    else
      write<u32>(loc, iType(Ld, A0, A0, lo12(tlsDescValue)));
  } else if (isAdd && !isShort) {
    write<u32>(loc, uType(isTlsLe ? Lui : Auipc, A0, hi20(tlsDescValue)));
  } else if (!isTlsDescRelaxed) {
    write<u32>(loc, nop);
  }
}

// Relocates the instruction that relaxation has left.
void Relocator::relocateRelaxed(const Rela &rel, Relaxation kind, u8 *loc, u64 pc) {
  auto storeAs = [&](u32 type) {
    const Rela left{rel.offset, type, rel.sym, rel.addend};
    storeAt({ctx, file, sec, left, loc}, valueOf(rel, pc));
  };
  auto setBase = [&](Reg base) { write<u32>(loc, (read<u32>(loc) & ~(31 << 15)) | base << 15); };
  switch (kind) {
  case Relaxation::None:
  case Relaxation::Removed:
    return;
  case Relaxation::Jal:
    return storeAs(R_RISCV_JAL);
  case Relaxation::RvcJump:
    return storeAs(R_RISCV_RVC_JUMP);
  case Relaxation::FromTp:
    setBase(Tp);
    return storeAs(rel.type);
  case Relaxation::FromZero:
    setBase(X0);
    return storeAs(rel.type);
  }
}

void Relocator::run() {
  for (size_t i = 0; i < rels.size(); ++i) {
    const Rela &rel = rels[i];
    const RelClass cls = ctx.arch->classOf(rel.type);
    if (cls == CNone || cls == CHint || cls == CRelax)
      continue;
    if (kinds && kinds[i] != Relaxation::None) {
      relocateRelaxed(rel, kinds[i], at + rel.offset, va + rel.offset);
      continue;
    }
    checkEnd(ctx, sec, rel, fieldSize(rel.type));
    u8 *loc = at + rel.offset;
    const u64 pc = va + rel.offset;
    auto next = rels.begin() + i + 1;
    while (next != rels.end() && isIgnored(ctx, *next))
      ++next;
    const Place place{ctx, file, sec, rel, loc};
    switch (rel.type) {
    case R_RISCV_64: {
      const RelocValue resolved = resolve(ctx, file, sec, rel, symVAOf(rel));
      if (!resolved.isUnused)
        write<u64>(loc, resolved.hasDynRel && resolved.target.preempt ? rel.addend : resolved.value);
      break;
    }
    case R_RISCV_PCREL_LO12_I:
    case R_RISCV_PCREL_LO12_S: {
      const Rela *hi = findHi20(rel);
      storeAt(place, hi ? valueOf(*hi, addressOf(symVAOf(rel))) : 0);
      break;
    }
    case R_RISCV_TLSDESC_HI20:
    case R_RISCV_TLSDESC_LOAD_LO12:
    case R_RISCV_TLSDESC_ADD_LO12:
    case R_RISCV_TLSDESC_CALL:
      relocateTlsDesc(rel, loc, pc, next != rels.end() && next->type == R_RISCV_RELAX);
      break;
    case R_RISCV_SET_ULEB128:
      // As in lld, the rest of the section stays as it is after an error.
      if (next == rels.end() || next->type != R_RISCV_SUB_ULEB128 || next->offset != rel.offset)
        return reportUnpaired(ctx, file, sec, rel, loc);
      storeUleb128(ctx, file, sec, rel, loc, valueOf(rel, pc) - valueOf(*next, pc));
      i = next - rels.begin();
      break;
    default:
      storeAt(place, valueOf(rel, pc));
    }
  }
}

void RISCV::relocate(Ctx &ctx, const ObjFile &file, const Sec &sec, const Rela *rel, const Rela *end, u8 *at,
                     u64 va) const {
  if (const RelaxedSection *section = relaxedOf(file, sec)) {
    const std::vector<Rela> moved = copyRelaxed(ctx, *section, at);
    Relocator(ctx, file, sec, moved, section->kinds, at, va).run();
    return;
  }
  if (std::is_sorted(rel, end, isBeforeInSection)) {
    Relocator(ctx, file, sec, {rel, end}, /*kinds=*/nullptr, at, va).run();
    return;
  }
  std::vector<Rela> sorted(rel, end);
  std::stable_sort(sorted.begin(), sorted.end(), isBeforeInSection);
  Relocator(ctx, file, sec, sorted, /*kinds=*/nullptr, at, va).run();
}

// PLT

static void writeInsns(u8 *at, std::initializer_list<u32> insns) {
  for (u32 insn : insns) {
    write<u32>(at, insn);
    at += 4;
  }
}

void RISCV::writePlt(Ctx &ctx) const {
  auto writeEntry = [&](u8 *at, u32 slot) {
    const u32 offset = gotPltEntryVA(ctx, slot) - pltEntryVA(ctx, slot);
    writeInsns(at, {uType(Auipc, T3, hi20(offset)), iType(Ld, T3, T3, lo12(offset)), iType(Jalr, T1, T3, 0), nop});
  };
  for (u32 i = 0; i < ctx.ifuncs.size; ++i)
    writeEntry(synAt(ctx, SynIplt) + pltEntrySize * u64(i), ctx.ifuncs[i].plt);
  u8 *header = synAt(ctx, SynPlt);
  if (!header)
    return;

  // Passes to _dl_runtime_resolve the offset of the slot in t1, and the link map in t0.
  const u64 headerVA = synAddr(ctx, SynPlt);
  const u32 offset = synAddr(ctx, SynGotPlt) - headerVA;
  writeInsns(header, {
                         uType(Auipc, T2, hi20(offset)),
                         rType(Sub, T1, T1, T3),
                         iType(Ld, T3, T2, lo12(offset)),
                         iType(Addi, T1, T1, -pltHeaderSize - 12),
                         iType(Addi, T0, T2, lo12(offset)),
                         iType(Srli, T1, T1, 1),
                         iType(Ld, T0, T0, 8),
                         iType(Jalr, X0, T3, 0),
                     });
  for (u32 i = 0; i < ctx.pltSyms.size; ++i) {
    writeEntry(header + pltHeaderSize + pltEntrySize * u64(i), i + 1);
    write<u64>(synAt(ctx, SynGotPlt) + sizeof(u64) * (gotPltHeaderEntries + i), headerVA);
  }
}
