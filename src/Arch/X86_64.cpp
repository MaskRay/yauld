//===- X86_64.cpp - the x86-64 target -------------------------------------===//

// lld: Arch/X86_64.cpp

#include "../Layout.h"
#include "Scan.h"

using namespace yauld;

namespace {
struct X86_64 final : Arch {
  // A retpoline is an indirect jump by means of a return, which the CPU does not predict. RetpolineNow is for -z now:
  // it never binds lazily.
  enum PltKind { Jump, Retpoline, RetpolineNow } plt;

  X86_64(PltKind plt, bool hasPltSec) : plt(plt) {
    machine = EM_X86_64;
    emulations = {"elf_x86_64", "elf_amd64"};
    outputFormat = "elf64-x86-64";
    classes = X86_64Scan::classes.data();
    numClasses = X86_64Scan::classes.size();
    relaxesGot = X86_64Scan::relaxesGot;
    symbolicRel = R_X86_64_64;
    relativeRel = R_X86_64_RELATIVE;
    gotRel = R_X86_64_GLOB_DAT;
    pltRel = R_X86_64_JUMP_SLOT;
    tlsGotRel = R_X86_64_TPOFF64;
    tlsModuleRel = R_X86_64_DTPMOD64;
    tlsOffsetRel = R_X86_64_DTPOFF64;
    tlsDescRel = R_X86_64_TLSDESC;
    copyRel = R_X86_64_COPY;
    irelativeRel = R_X86_64_IRELATIVE;
    abs32Rel = R_X86_64_32;
    unwindType = SHT_X86_64_UNWIND;
    maxPageSize = commonPageSize = 4096;
    imageBase = 0x200000;
    pltSec = hasPltSec;
    switch (plt) {
    case Jump:
      pltHeaderSize = 16;
      pltEntrySize = 16;
      pltSecHeaderSize = 0;
      break;
    case Retpoline:
      pltHeaderSize = 48;
      pltEntrySize = 32;
      pltSecHeaderSize = 48;
      break;
    case RetpolineNow:
      pltHeaderSize = 32;
      pltEntrySize = 16;
      pltSecHeaderSize = 32;
      break;
    }
    // Then .plt only binds lazily.
    if (hasPltSec)
      pltHeaderSize = 16;
    featureAnd = GNU_PROPERTY_X86_FEATURE_1_AND;
    trap = 0xcc; // int3
    branchAddend = -4;
    jumpField = 1;
  }

  bool isBranch(const Rela *rels, u32 i) const override {
    if (rels[i].type != R_X86_64_PLT32)
      return false;
    // Relaxing the relocation before a call of __tls_get_addr removes the call.
    const u32 previousType = i ? rels[i - 1].type : R_X86_64_NONE;
    return previousType != R_X86_64_TLSGD && previousType != R_X86_64_TLSLD;
  }
  bool isJump(const u8 *loc) const override { return *loc == 0xe9; }
  bool isJumpRel(u32 type) const override { return type == R_X86_64_PC32 || type == R_X86_64_PLT32; }
  string relocName(u32 type) const override;
  // The TLS segment ends at the thread pointer.
  u64 threadPointer(u64 addr, u64 size, u64 align) const override {
    return addr + size + ((-addr - size) & (align - 1));
  }
  void relocate(Ctx &ctx, const ObjFile &file, const Sec &sec, const Rela *rel, const Rela *end, u8 *at,
                u64 va) const override;
  void store(Ctx &ctx, const ObjFile &file, const Sec &sec, const Rela &rel, u8 *loc, u64 value) const override;
  void writePlt(Ctx &ctx) const override;
  const Arch *withPltOf(const Config &config, u32 features) const override;
  u32 addedFeatures(const Config &config) const override {
    return config.zShstk ? GNU_PROPERTY_X86_FEATURE_1_SHSTK : 0;
  }
  u32 featuresOf(Ctx &ctx, const ObjFile &file) const override;

private:
  void writeJumps(Ctx &ctx) const;
  void writeRetpolines(Ctx &ctx) const;
};
} // namespace

const Arch *yauld::getX86_64() {
  static const X86_64 arch(X86_64::Jump, false);
  return &arch;
}

const Arch *X86_64::withPltOf(const Config &config, u32 features) const {
  PltKind plt = Jump;
  if (config.zRetpolineplt)
    plt = config.zNow ? RetpolineNow : Retpoline;
  static const X86_64 arch(plt, features & GNU_PROPERTY_X86_FEATURE_1_IBT);
  return &arch;
}

// lld: readSecurityNotes
u32 X86_64::featuresOf(Ctx &ctx, const ObjFile &file) const {
  const Config &config = ctx.arg;
  auto check = [&](u32 bit, const char *property) {
    if (file.features & bit || !config.zCetReport)
      return;
    const string msg = file.name() + ": -z cet-report: file does not have " + property + " property";
    if (config.zCetReport == Config::Error)
      error(ctx, msg);
    else
      warn(ctx, msg);
  };
  check(GNU_PROPERTY_X86_FEATURE_1_IBT, "GNU_PROPERTY_X86_FEATURE_1_IBT");
  check(GNU_PROPERTY_X86_FEATURE_1_SHSTK, "GNU_PROPERTY_X86_FEATURE_1_SHSTK");

  if (!config.zForceIbt)
    return file.features;
  if (!(file.features & GNU_PROPERTY_X86_FEATURE_1_IBT) && !config.zCetReport)
    warn(ctx, file.name() + ": -z force-ibt: file does not have GNU_PROPERTY_X86_FEATURE_1_IBT property");
  return file.features | GNU_PROPERTY_X86_FEATURE_1_IBT;
}

string X86_64::relocName(u32 type) const {
  static const char *const names[] = {"R_X86_64_NONE",
                                      "R_X86_64_64",
                                      "R_X86_64_PC32",
                                      "R_X86_64_GOT32",
                                      "R_X86_64_PLT32",
                                      "R_X86_64_COPY",
                                      "R_X86_64_GLOB_DAT",
                                      "R_X86_64_JUMP_SLOT",
                                      "R_X86_64_RELATIVE",
                                      "R_X86_64_GOTPCREL",
                                      "R_X86_64_32",
                                      "R_X86_64_32S",
                                      "R_X86_64_16",
                                      "R_X86_64_PC16",
                                      "R_X86_64_8",
                                      "R_X86_64_PC8",
                                      "R_X86_64_DTPMOD64",
                                      "R_X86_64_DTPOFF64",
                                      "R_X86_64_TPOFF64",
                                      "R_X86_64_TLSGD",
                                      "R_X86_64_TLSLD",
                                      "R_X86_64_DTPOFF32",
                                      "R_X86_64_GOTTPOFF",
                                      "R_X86_64_TPOFF32",
                                      "R_X86_64_PC64",
                                      "R_X86_64_GOTOFF64",
                                      "R_X86_64_GOTPC32",
                                      "R_X86_64_GOT64",
                                      "R_X86_64_GOTPCREL64",
                                      "R_X86_64_GOTPC64",
                                      "R_X86_64_GOTPLT64",
                                      "R_X86_64_PLTOFF64",
                                      "R_X86_64_SIZE32",
                                      "R_X86_64_SIZE64",
                                      "R_X86_64_GOTPC32_TLSDESC",
                                      "R_X86_64_TLSDESC_CALL",
                                      "R_X86_64_TLSDESC",
                                      "R_X86_64_IRELATIVE",
                                      "R_X86_64_RELATIVE64",
                                      "",
                                      "",
                                      "R_X86_64_GOTPCRELX",
                                      "R_X86_64_REX_GOTPCRELX",
                                      "R_X86_64_CODE_4_GOTPCRELX",
                                      "R_X86_64_CODE_4_GOTTPOFF",
                                      "R_X86_64_CODE_4_GOTPC32_TLSDESC",
                                      "",
                                      "",
                                      "",
                                      "",
                                      "R_X86_64_CODE_6_GOTTPOFF"};
  if (type < std::size(names) && *names[type])
    return names[type];
  return "Unknown (" + std::to_string(type) + ")";
}

// Returns the number of bytes that a relocation of the type changes.
static u32 fieldSize(u32 type) {
  switch (type) {
  case R_X86_64_NONE:
  case R_X86_64_8:
  case R_X86_64_PC8:
    return 1;
  case R_X86_64_16:
  case R_X86_64_PC16:
  case R_X86_64_TLSDESC_CALL:
    return 2;
  case R_X86_64_64:
  case R_X86_64_PC64:
  case R_X86_64_TPOFF64:
  case R_X86_64_DTPOFF64:
  case R_X86_64_SIZE64:
  case R_X86_64_GOT64:
  case R_X86_64_GOTOFF64:
  case R_X86_64_GOTPC64:
  case R_X86_64_PLTOFF64:
    return 8;
  default:
    return 4;
  }
}

static void checkEnd(Ctx &ctx, const ObjFile &file, const Sec &sec, const Rela &rel) {
  if (rel.offset + fieldSize(rel.type) > sec.size)
    unsupported(ctx, locationOf(ctx, file, &sec, rel.offset) + ": a relocation past the end of the section");
}

// Stores a value in the field of a relocation that changes nothing else.
static void storeValue(Ctx &ctx, const ObjFile &file, const Sec &sec, const Rela &rel, u8 *loc, u64 value) {
  if (fieldSize(rel.type) == 8) {
    write<u64>(loc, value);
    return;
  }
  auto put = [&]<class T>(T, i64 min, u64 max) {
    if (i64(value) < min || (i64(value) > 0 && value > max))
      rangeError(ctx, file, sec, rel, loc, value, min, max);
    write<T>(loc, T(value));
  };
  switch (rel.type) {
  case R_X86_64_PC8:
    return put(u8(), INT8_MIN, INT8_MAX);
  case R_X86_64_PC16:
    return put(u16(), INT16_MIN, INT16_MAX);
  case R_X86_64_8:
    return put(u8(), INT8_MIN, UINT8_MAX);
  case R_X86_64_16:
    return put(u16(), INT16_MIN, UINT16_MAX);
  case R_X86_64_32:
    return put(u32(), 0, UINT32_MAX);
  default:
    return put(u32(), INT32_MIN, INT32_MAX);
  }
}

void X86_64::store(Ctx &ctx, const ObjFile &file, const Sec &sec, const Rela &rel, u8 *loc, u64 value) const {
  checkEnd(ctx, file, sec, rel);
  storeValue(ctx, file, sec, rel, loc, value);
}

// Adapts a REX prefix, or the second byte of a REX2 prefix, as the register that was the ModRM.reg operand becomes the
// ModRM.rm operand.
static void moveRToB(u8 &rex, bool isRex2) {
  const u8 bitsR = isRex2 ? 0x44 : 4;
  rex = (rex & ~bitsR) | (rex & bitsR) >> 2;
}

namespace {
// A relocation that X86_64::relocate() leaves to relocateSlow().
struct SlowRelocation {
  Ctx &ctx;
  const ObjFile &file;
  const Sec &sec;
  const Rela &rel;
  u8 *loc;
  // The address of loc
  u64 pc;

  // Stores a signed 32-bit value at a place near loc.
  void put32(u8 *at, i64 value) const {
    if (value != i32(value))
      rangeError(ctx, file, sec, rel, loc, value, INT32_MIN, INT32_MAX);
    write<u32>(at, u32(value));
  }
  // Returns the distance from loc to a GOT entry of the symbol.
  i64 toGot(GotUse use) const { return gotVA(ctx, file, rel.sym, use) + rel.addend - pc; }
  // Returns the location some bytes before the relocation, where the instruction starts.
  string locationBefore(u32 distance) const { return locationOf(ctx, file, &sec, rel.offset - distance); }

  void relaxGot(u64 value) const;
  string relaxApxGotTpOff(bool isRex2) const;
  void relaxGotTpOff(i64 tpOffset) const;
  void relaxTlsDesc(bool isPreemptible, i64 tpOffset) const;
  void relaxTlsGd(bool isPreemptible, i64 tpOffset) const;
  void relaxTlsLd() const;
};
} // namespace

// Replaces a load from the GOT, for which X86_64Scan::relaxesGot() is true. value: S + A. (lld: relaxGot)
void SlowRelocation::relaxGot(u64 value) const {
  const u8 op = loc[-2];
  const u8 modRm = loc[-1];
  if (op == 0x8b) {
    // mov foo@GOTPCREL(%rip), %reg -> lea foo(%rip), %reg
    loc[-2] = 0x8d;
    put32(loc, value - pc);
  } else if (op == 0xff && modRm == 0x15) {
    // call *foo@GOTPCREL(%rip) -> addr32 call foo
    write<u16>(loc - 2, 0xe867);
    put32(loc, value - pc);
  } else if (op == 0xff && modRm == 0x25) {
    // jmp *foo@GOTPCREL(%rip) -> jmp foo; nop
    loc[-2] = 0xe9;
    loc[3] = 0x90;
    put32(loc - 1, value - pc + 1);
  } else {
    // test or a binary operation with a memory operand -> with an immediate operand
    const bool isTest = op == 0x85;
    const u8 reg = (modRm & 0x38) >> 3;
    loc[-1] = 0xc0 | reg | (isTest ? 0 : op & 0x3c);
    loc[-2] = isTest ? 0xf7 : 0x81;
    moveRToB(loc[-3], rel.type == R_X86_64_CODE_4_GOTPCRELX);
    put32(loc, value + 4);
  }
}

// foo@GOTTPOFF(%rip) -> $foo in an instruction with a REX2 or an EVEX prefix, except for the immediate operand. Returns
// an error message or an empty string.
string SlowRelocation::relaxApxGotTpOff(bool isRex2) const {
  const u8 prefix = loc[isRex2 ? -4 : -6];
  if (prefix != (isRex2 ? 0xd5 : 0x62))
    return string("invalid prefix with R_X86_64_CODE_") + (isRex2 ? "4" : "6") + "_GOTTPOFF!";

  u8 &op = loc[-2];
  if (isRex2) {
    if (op != 0x8b && op != 3)
      return "R_X86_64_CODE_4_GOTTPOFF must be used in MOVQ or ADDQ instructions only";
    moveRToB(loc[-3], /*isRex2=*/true);
    op = op == 3 ? 0x81 : 0xc7;
  } else {
    const u8 evex = loc[-5];
    if ((evex & 0x47) != 0x44 || (loc[-4] & 0x87) != 0x84 || !(loc[-3] & 0x14) || (op != 1 && op != 3) ||
        (loc[-1] & 0xc7) != 5)
      return "R_X86_64_CODE_6_GOTTPOFF must be used in ADDQ instructions with NDD/NF/NDD+NF only";
    op = 0x81;
    // The bits of the register are inverted. If both are clear, the second statement undoes the first one, as in lld.
    if (!(evex & 0x80))
      loc[-5] = (evex | 0x80) & ~0x20;
    if (!(evex & 0x10))
      loc[-5] = evex | 0x18;
  }
  loc[-1] = 0xc0 | loc[-1] >> 3;
  return "";
}

// Initial-exec to local-exec. tpOffset: S + A minus the thread pointer. (lld: relaxTlsIeToLe)
void SlowRelocation::relaxGotTpOff(i64 tpOffset) const {
  if (rel.type != R_X86_64_GOTTPOFF) {
    const bool isRex2 = rel.type == R_X86_64_CODE_4_GOTTPOFF;
    const u32 numBytesBefore = isRex2 ? 4 : 6;
    const string problem = rel.offset < numBytesBefore ? "no instruction" : relaxApxGotTpOff(isRex2);
    if (problem.empty())
      put32(loc, tpOffset + 4);
    else
      diag(ctx, {u64(loc - ctx.out.buf)}, locationBefore(numBytesBefore) + ": " + problem);
    return;
  }

  // The REX prefix and the opcode, without the bit that selects %r8 to %r15.
  const u16 rexAndOp = rel.offset >= 3 ? read<u16>(loc - 3) : 0;
  const bool isExtended = rexAndOp & 4;
  const bool isAdd = (rexAndOp & 0xfffb) == 0x0348;
  const bool isMov = (rexAndOp & 0xfffb) == 0x8b48;
  const u8 reg = loc[-1] >> 3;
  if (isAdd && loc[-1] == 0x25) {
    // add foo@GOTTPOFF(%rip), %rsp or %r12 -> add $foo, %reg. An lea would need a SIB byte.
    memcpy(loc - 3, isExtended ? "\x49\x81\xc4" : "\x48\x81\xc4", 3);
  } else if (isAdd) {
    // add foo@GOTTPOFF(%rip), %reg -> lea foo(%reg), %reg
    memcpy(loc - 3, isExtended ? "\x4d\x8d" : "\x48\x8d", 2);
    loc[-1] = 0x80 | reg << 3 | reg;
  } else if (isMov) {
    // mov foo@GOTTPOFF(%rip), %reg -> mov $foo, %reg
    memcpy(loc - 3, isExtended ? "\x49\xc7" : "\x48\xc7", 2);
    loc[-1] = 0xc0 | reg;
  } else {
    fatal(ctx, withoutRecovery(ctx, locationBefore(0) +
                                        ": R_X86_64_GOTTPOFF must be used in MOVQ or ADDQ instructions only"));
  }
  put32(loc, tpOffset + 4);
}

// TLS descriptors to initial-exec or local-exec (lld: relaxTlsGdToIe, relaxTlsGdToLe)
void SlowRelocation::relaxTlsDesc(bool isPreemptible, i64 tpOffset) const {
  if (rel.offset < 3 || (loc[-3] & 0xfb) != 0x48 || loc[-2] != 0x8d || (loc[-1] & 0xc7) != 5) {
    diag(ctx, {u64(loc - ctx.out.buf)},
         locationBefore(rel.type == R_X86_64_GOTPC32_TLSDESC ? 3 : 4) +
             ": R_X86_64_GOTPC32_TLSDESC/R_X86_64_CODE_4_GOTPC32_TLSDESC must be used in leaq x@tlsdesc(%rip), %REG");
    return;
  }
  if (isPreemptible) {
    // lea foo@TLSDESC(%rip), %reg -> mov foo@GOTTPOFF(%rip), %reg
    loc[-2] = 0x8b;
    put32(loc, toGot(GotTlsIe));
  } else {
    // lea foo@TLSDESC(%rip), %reg -> mov $foo, %reg
    moveRToB(loc[-3], rel.type == R_X86_64_CODE_4_GOTPC32_TLSDESC);
    loc[-2] = 0xc7;
    loc[-1] = 0xc0 | (loc[-1] >> 3 & 7);
    write<u32>(loc, u32(tpOffset + 4));
  }
}

// The start of movabsq $__tls_get_addr@pltoff, %rax, which the large code model has instead of a call.
constexpr u16 movabsRax = 0xb848;

// General-dynamic to initial-exec or local-exec. The input is leaq x@tlsgd(%rip), %rdi, followed by a call of
// __tls_get_addr with padding, or by: movabsq $__tls_get_addr@pltoff, %rax; addq %reg, %rax; callq *%rax.
void SlowRelocation::relaxTlsGd(bool isPreemptible, i64 tpOffset) const {
  const bool fits = rel.offset >= 4 && rel.offset + 12 <= sec.size;
  const bool isLarge = fits && read<u16>(loc + 4) == movabsRax;
  if (!fits || (isLarge && rel.offset + 19 > sec.size))
    unsupported(ctx, locationBefore(0) + ": this R_X86_64_TLSGD sequence");

  // The sequence of the large code model starts one byte later, and the rest of it becomes a nop.
  u8 *begin = loc - 4;
  if (isLarge) {
    ++begin;
    memcpy(begin + 16, "\x66\x0f\x1f\x44\0", 6);
  }
  if (isPreemptible) {
    // mov %fs:0, %rax; add foo@GOTTPOFF(%rip), %rax
    memcpy(begin, "\x64\x48\x8b\x04\x25\0\0\0\0\x48\x03\x05", 12);
    u8 *field = begin + 12;
    put32(field, toGot(GotTlsIe) - (field - loc));
  } else {
    // mov %fs:0, %rax; lea foo@TPOFF(%rax), %rax
    memcpy(begin, "\x64\x48\x8b\x04\x25\0\0\0\0\x48\x8d\x80", 12);
    put32(begin + 12, tpOffset + 4);
  }
}

// Local-dynamic to local-exec: the sequence becomes mov %fs:0, %rax with padding. (lld: relaxTlsLdToLe)
void SlowRelocation::relaxTlsLd() const {
  const bool fits = rel.offset >= 3 && rel.offset + 10 <= sec.size;
  const bool isLarge = fits && read<u16>(loc + 4) == movabsRax;
  if (!fits || (isLarge && rel.offset + 19 > sec.size))
    unsupported(ctx, locationBefore(0) + ": this R_X86_64_TLSLD sequence");
  if (isLarge) {
    memcpy(loc - 3, "\x66\x66\x66\x66\x2e\x0f\x1f\x84\0\0\0\0\0\x64\x48\x8b\x04\x25\0\0\0", 22);
    return;
  }

  // The next instruction is call __tls_get_addr@PLT, or call *__tls_get_addr@GOTPCREL(%rip), which has one more byte.
  const bool isCall = loc[4] == 0xe8;
  const bool isIndirectCall = read<u16>(loc + 4) == 0x15ff;
  if (!isCall && !isIndirectCall) {
    diag(ctx, {u64(loc - ctx.out.buf)},
         locationBefore(3) + ": expected R_X86_64_PLT32 or R_X86_64_GOTPCRELX after R_X86_64_TLSLD");
    return;
  }
  u8 *begin = loc - 3;
  if (isIndirectCall)
    *begin++ = 0x66;
  memcpy(begin, "\x66\x66\x66\x64\x48\x8b\x04\x25\0\0\0", 12);
}

// Applies relocations that relocate() leaves open. Returns whether it has handled the next relocation, too: that of a
// call of __tls_get_addr. symVA: as in Ctx::symVA.
[[gnu::noinline]] static bool relocateSlow(Ctx &ctx, const ObjFile &file, const Sec &sec, const Rela &rel, u8 *loc,
                                           u64 pc, u64 symVA) {
  if (rel.type == R_X86_64_NONE)
    return false;

  // Find out whether the word has a relocation in .rela.dyn, which stores the addend.
  const Target target = targetOf(ctx, file, rel.sym);
  const bool isSize = rel.type == R_X86_64_SIZE32 || rel.type == R_X86_64_SIZE64;
  bool hasDynRel = false;
  if (rel.type == R_X86_64_64 || (isSize && target.preempt)) {
    if (target.preempt)
      hasDynRel = mayHaveDynRel(ctx, sec) && (!target.undef || ctx.arg.pic);
    else
      hasDynRel = ctx.arg.pic && target.inImage() && !usesRelr(ctx, sec, rel.offset);
  }
  if (hasDynRel && !ctx.arg.applyDynamicRelocs)
    return false;

  // S + A. For the relocation types that are not for TLS, the value of a TLS symbol is its offset in the segment.
  u64 value = targetVA(ctx, file, rel, symVA);
  i64 tpOffset = rel.addend;
  if (!target.undef) {
    tpOffset = value - ctx.threadPointer;
    // As in lld, the value of a script's symbol that is not STT_TLS is an offset in the TLS segment.
    if (!target.tls)
      tpOffset += ctx.tlsBase;
  }
  if (target.tls && !target.undef)
    value -= ctx.tlsBase;

  const bool shared = ctx.arg.shared;
  const SlowRelocation slow{ctx, file, sec, rel, loc, pc};
  auto storeField = [&](u64 value) { storeValue(ctx, file, sec, rel, loc, value); };
  switch (rel.type) {
  case R_X86_64_PC8:
  case R_X86_64_PC16:
  case R_X86_64_PC32:
  case R_X86_64_PLT32:
  case R_X86_64_PC64:
    storeField(value - pc);
    break;
  case R_X86_64_8:
  case R_X86_64_16:
  case R_X86_64_32:
  case R_X86_64_32S:
    storeField(value);
    break;
  case R_X86_64_64:
    write<u64>(loc, hasDynRel && target.preempt ? rel.addend : value);
    break;
  case R_X86_64_SIZE32:
  case R_X86_64_SIZE64:
    storeField(rel.addend + (hasDynRel ? 0 : sizeOf(ctx, file, rel.sym)));
    break;
  // _GLOBAL_OFFSET_TABLE_ is the start of .got.plt.
  case R_X86_64_GOTPC32:
  case R_X86_64_GOTPC64:
    storeField(synAddr(ctx, SynGotPlt) + rel.addend - pc);
    break;
  case R_X86_64_GOT32:
  case R_X86_64_GOT64:
    storeField(gotVA(ctx, file, rel.sym, GotAddress) + rel.addend - synAddr(ctx, SynGotPlt));
    break;
  case R_X86_64_GOTOFF64:
  case R_X86_64_PLTOFF64:
    storeField(value - synAddr(ctx, SynGotPlt));
    break;
  case R_X86_64_GOTPCRELX:
  case R_X86_64_REX_GOTPCRELX:
  case R_X86_64_CODE_4_GOTPCRELX:
    if (target.inImage() && !target.ifunc && ctx.arg.relax && X86_64Scan::relaxesGot(ctx.arg.pic, loc, rel)) {
      slow.relaxGot(value);
      break;
    }
    [[fallthrough]];
  case R_X86_64_GOTPCREL:
    slow.put32(loc, slow.toGot(GotAddress));
    break;
  case R_X86_64_TPOFF32:
  case R_X86_64_TPOFF64:
  case R_X86_64_DTPOFF32:
  case R_X86_64_DTPOFF64:
    storeField(shared ? value : tpOffset);
    break;
  case R_X86_64_GOTTPOFF:
  case R_X86_64_CODE_4_GOTTPOFF:
  case R_X86_64_CODE_6_GOTTPOFF:
    if (target.preempt || shared)
      slow.put32(loc, slow.toGot(GotTlsIe));
    else
      slow.relaxGotTpOff(tpOffset);
    break;
  case R_X86_64_GOTPC32_TLSDESC:
  case R_X86_64_CODE_4_GOTPC32_TLSDESC:
    if (shared)
      slow.put32(loc, slow.toGot(GotTlsDesc));
    else
      slow.relaxTlsDesc(target.preempt, tpOffset);
    break;
  case R_X86_64_TLSDESC_CALL:
    // call *(%rax) -> xchg %ax, %ax
    if (!shared)
      write<u16>(loc, 0x9066);
    break;
  case R_X86_64_TLSGD:
    if (shared) {
      slow.put32(loc, slow.toGot(GotTlsGd));
      break;
    }
    slow.relaxTlsGd(target.preempt, tpOffset);
    return true;
  case R_X86_64_TLSLD:
    if (shared) {
      // The first entry of .got is for the module.
      slow.put32(loc, gotEntryVA(ctx, 1) + rel.addend - pc);
      break;
    }
    slow.relaxTlsLd();
    return true;
  }
  return false;
}

// Applies the most frequent relocations at once, and leaves the others to relocateSlow().
void X86_64::relocate(Ctx &ctx, const ObjFile &file, const Sec &sec, const Rela *rel, const Rela *end, u8 *at,
                      u64 va) const {
  const bool pic = ctx.arg.pic;
  // Whether the loop stores words: not those with a relocation in .rela.dyn.
  const bool storesWords = !pic || usesRelr(ctx, sec, 0);
  for (; rel < end; ++rel) {
    u8 *loc = at + rel->offset;
    const u64 pc = va + rel->offset;
    const u64 symVA =
        rel->sym >= file.firstGlobal ? ctx.symVA[file.symId[rel->sym - file.firstGlobal]] : file.localVA[rel->sym];
    if ((rel->type == R_X86_64_PC32 || rel->type == R_X86_64_PLT32) &&
        likely(!(symVA & slowVA) && rel->offset + 4 <= sec.size)) {
      const i64 value = addressOf(symVA) + rel->addend - pc;
      if (unlikely(value != i32(value)))
        rangeError(ctx, file, sec, *rel, loc, value, INT32_MIN, INT32_MAX);
      write<u32>(loc, u32(value));
    } else if (rel->type == R_X86_64_64 &&
               likely(!(symVA >> 62) && rel->offset + 8 <= sec.size && storesWords && !(pic && rel->offset & 1))) {
      write<u64>(loc, symVA + rel->addend);
    } else {
      checkEnd(ctx, file, sec, *rel);
      rel += relocateSlow(ctx, file, sec, *rel, loc, pc, symVA);
    }
  }
}

// PLT entries. Each pc-relative field is the target minus the address of the next instruction.

// The number of words of .got.plt before those of the entries
constexpr u64 gotPltHeaderEntries = 3;

// -z retpolineplt (lld: Retpoline, RetpolineZNow)
void X86_64::writeRetpolines(Ctx &ctx) const {
  // As in lld, .plt remains empty next to .plt.sec.
  const Synthetic syn = pltSec ? SynPltSec : SynPlt;
  u8 *header = synAt(ctx, syn);
  if (!header)
    return;
  const u64 headerVA = synAddr(ctx, syn);
  if (plt == Retpoline) {
    //   pushq GOTPLT+8(%rip); mov GOTPLT+16(%rip), %r11; call next
    // loop: pause; lfence; jmp loop; .balign 16, 0xcc
    // next: mov %r11, (%rsp); ret
    memcpy(header,
           "\xff\x35\0\0\0\0\x4c\x8b\x1d\0\0\0\0\xe8\x0e\0\0\0\xf3\x90\x0f\xae\xe8\xeb\xf9\xcc\xcc\xcc\xcc\xcc\xcc\xcc"
           "\x4c\x89\x1c\x24\xc3\xcc\xcc\xcc\xcc\xcc\xcc\xcc\xcc\xcc\xcc\xcc",
           48);
    const u64 gotPlt = synAddr(ctx, SynGotPlt);
    write<u32>(header + 2, u32(gotPlt + 8 - (headerVA + 6)));
    write<u32>(header + 9, u32(gotPlt + 16 - (headerVA + 13)));
  } else {
    // The same from the call on
    memcpy(header,
           "\xe8\x0b\0\0\0\xf3\x90\x0f\xae\xe8\xeb\xf9\xcc\xcc\xcc\xcc"
           "\x4c\x89\x1c\x24\xc3\xcc\xcc\xcc\xcc\xcc\xcc\xcc\xcc\xcc\xcc\xcc",
           32);
  }

  // Offsets in the header of its labels
  constexpr u64 loopOffset = 18, nextOffset = 32;
  auto writeEntry = [&](u8 *entry, u32 slot, u32 index) {
    const u64 entryVA = pltEntryVA(ctx, slot);
    // mov foo@GOTPLT(%rip), %r11
    memcpy(entry, "\x4c\x8b\x1d", 3);
    write<u32>(entry + 3, u32(gotPltEntryVA(ctx, slot) - (entryVA + 7)));
    if (plt == RetpolineNow) {
      // jmp header
      memcpy(entry + 7, "\xe9\0\0\0\0\xcc\xcc\xcc\xcc", 9);
      write<u32>(entry + 8, u32(headerVA - (entryVA + 12)));
      return;
    }
    // call next; jmp loop; pushq index; jmp header
    memcpy(entry + 7, "\xe8\0\0\0\0\xe9\0\0\0\0\x68\0\0\0\0\xe9\0\0\0\0\xcc\xcc\xcc\xcc\xcc", 25);
    write<u32>(entry + 8, u32(headerVA + nextOffset - (entryVA + 12)));
    write<u32>(entry + 13, u32(headerVA + loopOffset - (entryVA + 17)));
    write<u32>(entry + 18, index);
    write<u32>(entry + 23, u32(headerVA - (entryVA + 27)));
  };
  for (u32 i = 0; i < ctx.ifuncs.size; ++i)
    writeEntry(synAt(ctx, SynIplt) + pltEntrySize * u64(i), ctx.ifuncs[i].plt, i);
  for (u32 i = 0; i < ctx.pltSyms.size; ++i) {
    writeEntry(header + pltSecHeaderSize + pltEntrySize * u64(i), i + 1, i);
    // Lazy binding starts at the pushq.
    if (plt == Retpoline)
      write<u64>(synAt(ctx, SynGotPlt) + 8 * (gotPltHeaderEntries + i), pltEntryVA(ctx, i + 1) + 17);
  }
}

// PLT entries that jump through a slot of .got.plt, with IBT also those of .plt that .plt.sec needs (lld:
// X86_64::writePlt, IntelIBT)
void X86_64::writeJumps(Ctx &ctx) const {
  constexpr u32 size = 16; // of an entry and of the header
  const u64 pltVA = synAddr(ctx, SynPlt), gotPlt = synAddr(ctx, SynGotPlt);
  auto writeEntry = [&](u8 *entry, u32 slot, u32 index) {
    const u64 entryVA = pltEntryVA(ctx, slot), target = gotPltEntryVA(ctx, slot);
    if (pltSec) {
      // endbr64; jmpq *foo@GOTPLT(%rip); nopw
      memcpy(entry, "\xf3\x0f\x1e\xfa\xff\x25\0\0\0\0\x66\x0f\x1f\x44\0", size);
      write<u32>(entry + 6, u32(target - (entryVA + 10)));
    } else {
      // jmpq *foo@GOTPLT(%rip); pushq index; jmpq .plt
      memcpy(entry, "\xff\x25\0\0\0\0\x68\0\0\0\0\xe9\0\0\0", size);
      write<u32>(entry + 2, u32(target - (entryVA + 6)));
      write<u32>(entry + 7, index);
      write<u32>(entry + 12, u32(pltVA - (entryVA + 16)));
    }
  };
  for (u32 i = 0; i < ctx.ifuncs.size; ++i)
    writeEntry(synAt(ctx, SynIplt) + size * u64(i), ctx.ifuncs[i].plt, i);
  if (!ctx.pltSyms.size)
    return;

  // pushq GOTPLT+8(%rip); jmp *GOTPLT+16(%rip); nop
  u8 *header = synAt(ctx, SynPlt);
  memcpy(header, "\xff\x35\0\0\0\0\xff\x25\0\0\0\0\x0f\x1f\x40", size);
  write<u32>(header + 2, u32(gotPlt + 8 - (pltVA + 6)));
  write<u32>(header + 8, u32(gotPlt + 16 - (pltVA + 12)));

  for (u32 i = 0; i < ctx.pltSyms.size; ++i) {
    const u64 offset = size + size * u64(i);
    // Lazy binding starts at the pushq.
    u64 lazyVA = pltVA + offset + 6;
    if (pltSec) {
      // endbr64; pushq index; jmpq .plt; nop
      u8 *entry = header + offset;
      lazyVA = pltVA + offset;
      memcpy(entry, "\xf3\x0f\x1e\xfa\x68\0\0\0\0\xe9\0\0\0\0\x66\x90", size);
      write<u32>(entry + 5, i);
      write<u32>(entry + 10, u32(pltVA - (lazyVA + 14)));
      writeEntry(synAt(ctx, SynPltSec) + size * u64(i), i + 1, i);
    } else {
      writeEntry(header + offset, i + 1, i);
    }
    write<u64>(synAt(ctx, SynGotPlt) + 8 * (gotPltHeaderEntries + i), lazyVA);
  }
}

void X86_64::writePlt(Ctx &ctx) const {
  if (ctx.numGotPlt)
    write<u64>(synAt(ctx, SynGotPlt), synAddr(ctx, SynDynamic));
  if (plt == Jump)
    writeJumps(ctx);
  else
    writeRetpolines(ctx);
}
