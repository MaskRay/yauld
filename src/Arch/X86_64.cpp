// The x86-64 target.
#include "../Layout.h"
#include "Scan.h"

using namespace yauld;

namespace {
struct X86_64 final : Arch {
  // Retpolines are indirect jumps by means of a return, which is not predicted. With -z now they never bind lazily.
  enum PltKind { Jump, Retpoline, RetpolineNow } plt;
  X86_64(PltKind plt, bool sec) : plt(plt) {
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
    pltSec = sec;
    pltHeaderSize = sec || plt == Jump ? 16 : plt == Retpoline ? 48 : 32;
    pltEntrySize = plt == Retpoline ? 32 : 16;
    pltSecHeaderSize = plt == Jump ? 0 : plt == Retpoline ? 48 : 32;
    featureAnd = GNU_PROPERTY_X86_FEATURE_1_AND;
    trap = 0xcc; // int3
    branchAddend = -4;
    jumpField = 1;
  }
  bool isBranch(const Rela *rels, u32 i) const override {
    // Relaxing the relocation before a call of __tls_get_addr removes the call.
    return rels[i].type == R_X86_64_PLT32 &&
           !(i && (rels[i - 1].type == R_X86_64_TLSGD || rels[i - 1].type == R_X86_64_TLSLD));
  }
  bool isJump(const u8 *loc) const override { return *loc == 0xe9; }
  bool isJumpRel(u32 type) const override { return type == R_X86_64_PC32 || type == R_X86_64_PLT32; }
  string relocName(u32 type) const override;
  // The TLS segment ends at the thread pointer.
  u64 threadPointer(u64 addr, u64 size, u64 align) const override {
    return addr + size + ((-addr - size) & (align - 1));
  }
  void relocate(Ctx &ctx, const ObjFile &f, const Sec &s, const Rela *r, const Rela *end, u8 *at,
                u64 va) const override;
  void store(Ctx &ctx, const ObjFile &f, const Sec &s, const Rela &r, u8 *loc, u64 v) const override;
  void writePlt(Ctx &ctx) const override;
  void writeRetpolines(Ctx &ctx) const;
  const Arch *withPltOf(const Config &c, u32 features) const override;
  u32 addedFeatures(const Config &c) const override { return c.zShstk ? GNU_PROPERTY_X86_FEATURE_1_SHSTK : 0; }
  u32 featuresOf(Ctx &ctx, const ObjFile &f) const override;
};
} // namespace

const Arch *yauld::getX86_64() {
  static const X86_64 arch(X86_64::Jump, false);
  return &arch;
}

const Arch *X86_64::withPltOf(const Config &c, u32 features) const {
  static const X86_64 arch(!c.zRetpolineplt ? Jump
                           : c.zNow         ? RetpolineNow
                                            : Retpoline,
                           features & GNU_PROPERTY_X86_FEATURE_1_IBT);
  return &arch;
}

u32 X86_64::featuresOf(Ctx &ctx, const ObjFile &f) const {
  const Config &c = ctx.arg;
  auto check = [&](u32 bit, const char *property) {
    if (!(f.features & bit) && c.zCetReport) {
      string message = f.name() + ": -z cet-report: file does not have " + property + " property";
      c.zCetReport == Config::Error ? error(ctx, message) : warn(ctx, message);
    }
  };
  check(GNU_PROPERTY_X86_FEATURE_1_IBT, "GNU_PROPERTY_X86_FEATURE_1_IBT");
  check(GNU_PROPERTY_X86_FEATURE_1_SHSTK, "GNU_PROPERTY_X86_FEATURE_1_SHSTK");
  if (c.zForceIbt && !(f.features & GNU_PROPERTY_X86_FEATURE_1_IBT) && !c.zCetReport)
    warn(ctx, f.name() + ": -z force-ibt: file does not have GNU_PROPERTY_X86_FEATURE_1_IBT property");
  return f.features | (c.zForceIbt ? GNU_PROPERTY_X86_FEATURE_1_IBT : 0);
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
  return type < std::size(names) && *names[type] ? names[type] : "Unknown (" + std::to_string(type) + ")";
}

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

static void checkEnd(Ctx &ctx, const ObjFile &f, const Sec &s, const Rela &r) {
  if (r.offset + fieldSize(r.type) > s.size)
    unsupported(ctx, locationOf(ctx, f, &s, r.offset) + ": a relocation past the end of the section");
}

// Stores v in the field of a relocation that changes nothing else.
static void storeValue(Ctx &ctx, const ObjFile &f, const Sec &s, const Rela &r, u8 *loc, u64 v) {
  if (fieldSize(r.type) == 8)
    return write<u64>(loc, v);
  auto put = [&]<class T>(T, i64 min, u64 max) {
    if (i64(v) < min || (i64(v) > 0 && v > max))
      rangeError(ctx, f, s, r, loc, v, min, max);
    write<T>(loc, T(v));
  };
  switch (r.type) {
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

void X86_64::store(Ctx &ctx, const ObjFile &f, const Sec &s, const Rela &r, u8 *loc, u64 v) const {
  checkEnd(ctx, f, s, r);
  storeValue(ctx, f, s, r, loc, v);
}

// The register that was the ModRM.reg operand becomes the ModRM.rm operand.
static void moveRToB(u8 &rex, bool isRex2) {
  u8 r = isRex2 ? 0x44 : 4;
  rex = (rex & ~r) | (rex & r) >> 2;
}

// foo@GOTTPOFF(%rip) -> $foo in an instruction with a REX2 or an EVEX prefix. Returns an error message.
static string relaxApxGotTpOff(u8 *loc, bool isRex2) {
  if (loc[isRex2 ? -4 : -6] != (isRex2 ? 0xd5 : 0x62))
    return string("invalid prefix with R_X86_64_CODE_") + (isRex2 ? "4" : "6") + "_GOTTPOFF!";
  u8 &op = loc[-2];
  if (isRex2) {
    if (op != 0x8b && op != 3)
      return "R_X86_64_CODE_4_GOTTPOFF must be used in MOVQ or ADDQ instructions only";
    moveRToB(loc[-3], true);
    op = op == 3 ? 0x81 : 0xc7;
  } else {
    u8 evex = loc[-5];
    if ((evex & 0x47) != 0x44 || (loc[-4] & 0x87) != 0x84 || !(loc[-3] & 0x14) || (op != 1 && op != 3) ||
        (loc[-1] & 0xc7) != 5)
      return "R_X86_64_CODE_6_GOTTPOFF must be used in ADDQ instructions with NDD/NF/NDD+NF only";
    op = 0x81;
    // The inverted bits of the register, as lld for a register with both
    if (!(evex & 0x80))
      loc[-5] = (evex | 0x80) & ~0x20;
    if (!(evex & 0x10))
      loc[-5] = evex | 0x18;
  }
  loc[-1] = 0xc0 | loc[-1] >> 3;
  return "";
}

// Everything that relocate() leaves open. Returns whether it has handled the next relocation, too.
[[gnu::noinline]] static bool relocateSlow(Ctx &ctx, const ObjFile &f, const Sec &s, const Rela &r, u8 *loc, u64 p,
                                           u64 sva) {
  if (r.type == R_X86_64_NONE)
    return false;
  Target t = targetOf(ctx, f, r.sym);
  // Has the word a relocation in .rela.dyn, which stores the addend?
  const bool isSize = r.type == R_X86_64_SIZE32 || r.type == R_X86_64_SIZE64;
  bool hasDynRel = (r.type == R_X86_64_64 || (isSize && t.preempt)) &&
                   (t.preempt ? mayHaveDynRel(ctx, s) && (!t.undef || ctx.arg.pic)
                              : ctx.arg.pic && t.inImage() && !usesRelr(ctx, s, r.offset));
  if (hasDynRel && !ctx.arg.applyDynamicRelocs)
    return false;
  u64 sa = targetVA(ctx, f, r, sva);
  auto put32 = [&](u8 *at, i64 v) {
    if (v != i32(v))
      rangeError(ctx, f, s, r, loc, v, INT32_MIN, INT32_MAX);
    write<u32>(at, u32(v));
  };
  const bool shared = ctx.arg.shared;
  // As in lld, the value of a script's symbol that is not STT_TLS is an offset in the TLS segment.
  u64 tp = t.undef ? r.addend : sa - ctx.threadPointer + (t.tls ? 0 : ctx.tlsBase);
  if (t.tls && !t.undef)
    sa -= ctx.tlsBase; // for relocation types that are not for TLS
  switch (r.type) {
  case R_X86_64_PC8:
  case R_X86_64_PC16:
  case R_X86_64_PC32:
  case R_X86_64_PLT32:
  case R_X86_64_PC64:
    storeValue(ctx, f, s, r, loc, sa - p);
    break;
  case R_X86_64_8:
  case R_X86_64_16:
  case R_X86_64_32:
  case R_X86_64_32S:
    storeValue(ctx, f, s, r, loc, sa);
    break;
  case R_X86_64_64:
    write<u64>(loc, hasDynRel && t.preempt ? r.addend : sa);
    break;
  case R_X86_64_SIZE32:
  case R_X86_64_SIZE64:
    storeValue(ctx, f, s, r, loc, r.addend + (hasDynRel ? 0 : sizeOf(ctx, f, r.sym)));
    break;
  case R_X86_64_GOTPC32:
  case R_X86_64_GOTPC64:
    storeValue(ctx, f, s, r, loc, synAddr(ctx, SynGotPlt) + r.addend - p);
    break;
  case R_X86_64_GOT32:
  case R_X86_64_GOT64:
    storeValue(ctx, f, s, r, loc, gotVA(ctx, f, r.sym, GotAddress) + r.addend - synAddr(ctx, SynGotPlt));
    break;
  case R_X86_64_GOTOFF64:
  case R_X86_64_PLTOFF64:
    storeValue(ctx, f, s, r, loc, sa - synAddr(ctx, SynGotPlt));
    break;
  case R_X86_64_GOTPCRELX:
  case R_X86_64_REX_GOTPCRELX:
  case R_X86_64_CODE_4_GOTPCRELX:
    if (t.inImage() && !t.ifunc && ctx.arg.relax && X86_64Scan::relaxesGot(ctx.arg.pic, loc, r)) {
      u8 op = loc[-2], modRm = loc[-1];
      if (op == 0x8b) { // mov foo@GOTPCREL(%rip), %reg -> lea foo(%rip), %reg
        loc[-2] = 0x8d;
        put32(loc, sa - p);
      } else if (op == 0xff && modRm == 0x15) { // call *foo@GOTPCREL(%rip) -> addr32 call foo
        write<u16>(loc - 2, 0xe867);
        put32(loc, sa - p);
      } else if (op == 0xff && modRm == 0x25) { // jmp *foo@GOTPCREL(%rip) -> jmp foo; nop
        loc[-2] = 0xe9;
        loc[3] = 0x90;
        put32(loc - 1, sa - p + 1);
      } else { // test or a binary operation -> with an immediate operand
        u8 reg = (modRm & 0x38) >> 3;
        loc[-1] = 0xc0 | reg | (op == 0x85 ? 0 : op & 0x3c);
        loc[-2] = op == 0x85 ? 0xf7 : 0x81;
        moveRToB(loc[-3], r.type == R_X86_64_CODE_4_GOTPCRELX);
        put32(loc, sa + 4);
      }
      break;
    }
    [[fallthrough]];
  case R_X86_64_GOTPCREL:
    put32(loc, gotVA(ctx, f, r.sym, GotAddress) + r.addend - p);
    break;
  case R_X86_64_TPOFF32:
  case R_X86_64_TPOFF64:
  case R_X86_64_DTPOFF32:
  case R_X86_64_DTPOFF64:
    storeValue(ctx, f, s, r, loc, shared ? sa : tp);
    break;
  case R_X86_64_GOTTPOFF:
  case R_X86_64_CODE_4_GOTTPOFF:
  case R_X86_64_CODE_6_GOTTPOFF: {
    if (t.preempt || shared) {
      put32(loc, gotVA(ctx, f, r.sym, GotTlsIe) + r.addend - p);
      break;
    }
    if (r.type != R_X86_64_GOTTPOFF) {
      bool isRex2 = r.type == R_X86_64_CODE_4_GOTTPOFF;
      u32 before = isRex2 ? 4 : 6;
      if (string problem = r.offset < before ? "no instruction" : relaxApxGotTpOff(loc, isRex2); !problem.empty())
        diag(ctx, {u64(loc - ctx.out.buf)}, locationOf(ctx, f, &s, r.offset - before) + ": " + problem);
      else
        put32(loc, tp + 4);
      break;
    }
    u16 op = r.offset >= 3 ? read<u16>(loc - 3) : 0;
    u8 reg = loc[-1] >> 3;
    bool rsp = loc[-1] == 0x25, r8 = op & 4;
    if ((op & 0xfffb) == 0x0348 && rsp) // add foo@GOTTPOFF(%rip), %rsp or %r12 -> add $foo, %reg
      memcpy(loc - 3, r8 ? "\x49\x81\xc4" : "\x48\x81\xc4", 3);
    else if ((op & 0xfffb) == 0x0348) { // add foo@GOTTPOFF(%rip), %reg -> lea foo(%reg), %reg
      memcpy(loc - 3, r8 ? "\x4d\x8d" : "\x48\x8d", 2);
      loc[-1] = 0x80 | reg << 3 | reg;
    } else if ((op & 0xfffb) == 0x8b48) { // mov foo@GOTTPOFF(%rip), %reg -> mov $foo, %reg
      memcpy(loc - 3, r8 ? "\x49\xc7" : "\x48\xc7", 2);
      loc[-1] = 0xc0 | reg;
    } else
      fatal(ctx, withoutRecovery(ctx, locationOf(ctx, f, &s, r.offset) +
                                          ": R_X86_64_GOTTPOFF must be used in MOVQ or ADDQ instructions only"));
    put32(loc, tp + 4);
    break;
  }
  case R_X86_64_GOTPC32_TLSDESC:
  case R_X86_64_CODE_4_GOTPC32_TLSDESC:
    if (shared) {
      put32(loc, gotVA(ctx, f, r.sym, GotTlsDesc) + r.addend - p);
      break;
    }
    if (r.offset < 3 || (loc[-3] & 0xfb) != 0x48 || loc[-2] != 0x8d || (loc[-1] & 0xc7) != 5) {
      diag(ctx, {u64(loc - ctx.out.buf)},
           locationOf(ctx, f, &s, r.offset - (r.type == R_X86_64_GOTPC32_TLSDESC ? 3 : 4)) +
               ": R_X86_64_GOTPC32_TLSDESC/R_X86_64_CODE_4_GOTPC32_TLSDESC must be " +
               "used in leaq x@tlsdesc(%rip), %REG");
      break;
    }
    if (t.preempt) { // lea foo@TLSDESC(%rip), %reg -> mov foo@GOTTPOFF(%rip), %reg
      loc[-2] = 0x8b;
      put32(loc, gotVA(ctx, f, r.sym, GotTlsIe) + r.addend - p);
    } else { // -> mov $foo, %reg
      moveRToB(loc[-3], r.type == R_X86_64_CODE_4_GOTPC32_TLSDESC);
      loc[-2] = 0xc7;
      loc[-1] = 0xc0 | (loc[-1] >> 3 & 7);
      write<u32>(loc, u32(tp + 4));
    }
    break;
  case R_X86_64_TLSDESC_CALL: // call *(%rax) -> xchg %ax, %ax
    if (!shared)
      write<u16>(loc, 0x9066);
    break;
  case R_X86_64_TLSGD: {
    if (shared) {
      put32(loc, gotVA(ctx, f, r.sym, GotTlsGd) + r.addend - p);
      break;
    }
    // leaq x@tlsgd(%rip), %rdi; then with padding: call __tls_get_addr, or: movabsq $__tls_get_addr@pltoff, %rax;
    // addq %reg, %rax; callq *%rax
    if (r.offset < 4 || r.offset + 12 > s.size || (read<u16>(loc + 4) == 0xb848 && r.offset + 19 > s.size))
      unsupported(ctx, locationOf(ctx, f, &s, r.offset) + ": this R_X86_64_TLSGD sequence");
    u8 *field = loc;
    if (read<u16>(loc + 4) == 0xb848)
      memcpy(++loc + 12, "\x66\x0f\x1f\x44\0", 6);
    if (t.preempt) { // -> mov %fs:0, %rax; add foo@GOTTPOFF(%rip), %rax
      memcpy(loc - 4, "\x64\x48\x8b\x04\x25\0\0\0\0\x48\x03\x05", 12);
      put32(loc + 8, gotVA(ctx, f, r.sym, GotTlsIe) + r.addend - (p + (loc - field) + 8));
    } else { // -> mov %fs:0, %rax; lea foo@TPOFF(%rax), %rax
      memcpy(loc - 4, "\x64\x48\x8b\x04\x25\0\0\0\0\x48\x8d\x80", 12);
      put32(loc + 8, tp + 4);
    }
    return true;
  }
  case R_X86_64_TLSLD:
    if (shared) {
      put32(loc, gotEntryVA(ctx, 1) + r.addend - p);
      break;
    }
    // -> mov %fs:0, %rax with padding
    if (r.offset < 3 || r.offset + 10 > s.size || (read<u16>(loc + 4) == 0xb848 && r.offset + 19 > s.size))
      unsupported(ctx, locationOf(ctx, f, &s, r.offset) + ": this R_X86_64_TLSLD sequence");
    if (read<u16>(loc + 4) == 0xb848) {
      memcpy(loc - 3, "\x66\x66\x66\x66\x2e\x0f\x1f\x84\0\0\0\0\0\x64\x48\x8b\x04\x25\0\0\0", 22);
      return true;
    }
    if (loc[4] != 0xe8 && read<u16>(loc + 4) != 0x15ff) {
      diag(ctx, {u64(loc - ctx.out.buf)},
           locationOf(ctx, f, &s, r.offset - 3) +
               ": expected R_X86_64_PLT32 or R_X86_64_GOTPCRELX after R_X86_64_TLSLD");
      return true;
    }
    if (loc[4] == 0xff)
      *(loc++ - 3) = 0x66;
    memcpy(loc - 3, "\x66\x66\x66\x64\x48\x8b\x04\x25\0\0\0", 12);
    return true;
  }
  return false;
}

void X86_64::relocate(Ctx &ctx, const ObjFile &f, const Sec &s, const Rela *r, const Rela *end, u8 *at, u64 va) const {
  // The words that the loop writes: those without a relocation in .rela.dyn.
  const bool pic = ctx.arg.pic, writesWords = !pic || usesRelr(ctx, s, 0);
  for (; r < end; ++r) {
    u8 *loc = at + r->offset;
    u64 p = va + r->offset;
    u64 sva = r->sym >= f.firstGlobal ? ctx.symVA[f.symId[r->sym - f.firstGlobal]] : f.localVA[r->sym];
    if ((r->type == R_X86_64_PC32 || r->type == R_X86_64_PLT32) && likely(!(sva & slowVA) && r->offset + 4 <= s.size)) {
      i64 v = addressOf(sva) + r->addend - p;
      if (unlikely(v != i32(v)))
        rangeError(ctx, f, s, *r, loc, v, INT32_MIN, INT32_MAX);
      write<u32>(loc, u32(v));
    } else if (r->type == R_X86_64_64 &&
               likely(!(sva >> 62) && r->offset + 8 <= s.size && writesWords && !(pic && r->offset & 1))) {
      write<u64>(loc, sva + r->addend);
    } else {
      checkEnd(ctx, f, s, *r);
      r += relocateSlow(ctx, f, s, *r, loc, p, sva);
    }
  }
}

void X86_64::writeRetpolines(Ctx &ctx) const {
  const Synthetic syn = pltSec ? SynPltSec : SynPlt; // As in lld, .plt remains empty next to .plt.sec.
  u8 *header = synAt(ctx, syn);
  if (!header)
    return;
  const u64 start = synAddr(ctx, syn);
  if (plt == Retpoline) {
    // pushq GOTPLT+8(%rip); mov GOTPLT+16(%rip), %r11; call next; loop: pause; lfence; jmp loop; .balign 16, 0xcc;
    // next: mov %r11, (%rsp); ret
    memcpy(header,
           "\xff\x35\0\0\0\0\x4c\x8b\x1d\0\0\0\0\xe8\x0e\0\0\0\xf3\x90\x0f\xae\xe8\xeb\xf9\xcc\xcc\xcc\xcc\xcc\xcc\xcc"
           "\x4c\x89\x1c\x24\xc3\xcc\xcc\xcc\xcc\xcc\xcc\xcc\xcc\xcc\xcc\xcc",
           48);
    const u64 gp = synAddr(ctx, SynGotPlt);
    write<u32>(header + 2, u32(gp - start + 2));
    write<u32>(header + 9, u32(gp - start + 3));
  } else // The same from the call on
    memcpy(header,
           "\xe8\x0b\0\0\0\xf3\x90\x0f\xae\xe8\xeb\xf9\xcc\xcc\xcc\xcc"
           "\x4c\x89\x1c\x24\xc3\xcc\xcc\xcc\xcc\xcc\xcc\xcc\xcc\xcc\xcc\xcc",
           32);
  auto writeEntry = [&](u8 *p, u32 slot, u32 index) {
    const u64 entry = pltEntryVA(ctx, slot), off = entry - start;
    memcpy(p, "\x4c\x8b\x1d", 3); // mov foo@GOTPLT(%rip), %r11
    write<u32>(p + 3, u32(gotPltEntryVA(ctx, slot) - entry - 7));
    if (plt == RetpolineNow) { // jmp header
      memcpy(p + 7, "\xe9\0\0\0\0\xcc\xcc\xcc\xcc", 9);
      write<u32>(p + 8, u32(-off - 12));
      return;
    }
    // call next; jmp loop; pushq index; jmp header
    memcpy(p + 7, "\xe8\0\0\0\0\xe9\0\0\0\0\x68\0\0\0\0\xe9\0\0\0\0\xcc\xcc\xcc\xcc\xcc", 25);
    write<u32>(p + 8, u32(-off - 12 + 32));
    write<u32>(p + 13, u32(-off - 17 + 18));
    write<u32>(p + 18, index);
    write<u32>(p + 23, u32(-off - 27));
  };
  for (u32 i = 0; i < ctx.ifuncs.n; ++i)
    writeEntry(synAt(ctx, SynIplt) + pltEntrySize * u64(i), ctx.ifuncs[i].plt, i);
  for (u32 i = 0; i < ctx.pltSyms.n; ++i) {
    writeEntry(header + pltSecHeaderSize + pltEntrySize * u64(i), i + 1, i);
    if (plt == Retpoline)
      write<u64>(synAt(ctx, SynGotPlt) + 8 * (3 + u64(i)), pltEntryVA(ctx, i + 1) + 17);
  }
}

void X86_64::writePlt(Ctx &ctx) const {
  if (ctx.numGotPlt)
    write<u64>(synAt(ctx, SynGotPlt), synAddr(ctx, SynDynamic));
  if (plt != Jump)
    return writeRetpolines(ctx);
  u64 lazy = synAddr(ctx, SynPlt), gp = synAddr(ctx, SynGotPlt);
  u8 *header = synAt(ctx, SynPlt);
  // Jumps through a slot of .got.plt.
  auto writeJump = [&](u8 *p, u32 slot, u32 index) {
    u64 entry = pltEntryVA(ctx, slot), got = gotPltEntryVA(ctx, slot);
    if (pltSec) {
      memcpy(p, "\xf3\x0f\x1e\xfa\xff\x25\0\0\0\0\x66\x0f\x1f\x44\0", 16);
      write<u32>(p + 6, u32(got - entry - 10));
    } else {
      memcpy(p, "\xff\x25\0\0\0\0\x68\0\0\0\0\xe9\0\0\0", 16);
      write<u32>(p + 2, u32(got - entry - 6));
      write<u32>(p + 7, index);
      write<u32>(p + 12, u32(lazy - entry - 16));
    }
  };
  for (u32 i = 0; i < ctx.ifuncs.n; ++i)
    writeJump(synAt(ctx, SynIplt) + 16 * u64(i), ctx.ifuncs[i].plt, i);
  if (!ctx.pltSyms.n)
    return;
  memcpy(header, "\xff\x35\0\0\0\0\xff\x25\0\0\0\0\x0f\x1f\x40", 16);
  write<u32>(header + 2, u32(gp - lazy + 2));
  write<u32>(header + 8, u32(gp - lazy + 4));
  for (u32 i = 0; i < ctx.pltSyms.n; ++i) {
    u64 lazyEntry = lazy + 16 + 16 * u64(i);
    u8 *p = header + 16 + 16 * u64(i);
    if (pltSec) {
      memcpy(p, "\xf3\x0f\x1e\xfa\x68\0\0\0\0\xe9\0\0\0\0\x66\x90", 16);
      write<u32>(p + 5, i);
      write<u32>(p + 10, u32(lazy - lazyEntry - 14));
      p = synAt(ctx, SynPltSec) + 16 * u64(i);
    }
    writeJump(p, i + 1, i);
    write<u64>(synAt(ctx, SynGotPlt) + 8 * (3 + u64(i)), lazyEntry + (pltSec ? 0 : 6));
  }
}
