//===- RISCVRelax.cpp - Linker relaxation for RISC-V ----------------------===//

// The assembler leaves more instructions or nops than are needed, with relocations that allow the linker to remove
// some: R_RISCV_ALIGN for the nops of an alignment, and R_RISCV_RELAX after another relocation.
//
// As in lld, a pass visits the sections in the order of the output, and finds the symbols of those before at their new
// offsets, but all sections at the addresses of the last pass. The result depends on that.

#include "RISCVRelax.h"
#include "Arch.h"
#include "Arch/RelocValue.h"
#include "LinkerScript.h"
#include "Thunks.h"
#include <algorithm>
#include <bit>

using namespace yauld;

bool yauld::isIgnored(Ctx &ctx, const Rela &rel) {
  const RelClass cls = ctx.arch->classOf(rel.type);
  return cls == CNone || (!ctx.arg.relax && (rel.type == R_RISCV_RELAX || rel.type == R_RISCV_TPREL_ADD));
}

// Whether an R_RISCV_RELAX follows a relocation
static bool isRelaxable(Ctx &ctx, std::span<const Rela> rels, u32 i) {
  while (++i < rels.size())
    if (!isIgnored(ctx, rels[i]))
      return rels[i].type == R_RISCV_RELAX;
  return false;
}

// Finding the sections

// Returns null if nothing in the section can be relaxed.
static RelaxedSection *createRelaxed(Ctx &ctx, ObjFile &file, u32 secIndex) {
  Sec &sec = file.secs[secIndex];
  if (sec.flags & (SPieces | SNobits) || !file.shdrs)
    return nullptr;
  std::span<const Rela> rels(file.rels(&sec), sec.numRel);
  const bool canChange = std::any_of(rels.begin(), rels.end(), [&](const Rela &rel) {
    return rel.type == R_RISCV_ALIGN || (rel.type == R_RISCV_RELAX && ctx.arg.relax);
  });
  if (!canChange)
    return nullptr;
  if (ctx.arg.copyRelocs)
    unsupported(ctx, "--emit-relocs for code that can be relaxed");
  if (sec.flags & SCompressed)
    unsupported(ctx, file.place(&sec) + ": relaxation of a compressed section");
  if (!std::is_sorted(rels.begin(), rels.end(), isBeforeInSection)) {
    Rela *sorted = alloc<Rela>(rels.size());
    std::copy(rels.begin(), rels.end(), sorted);
    std::stable_sort(sorted, sorted + rels.size(), isBeforeInSection);
    rels = {sorted, rels.size()};
  }
  const bool hasRvc = read<Ehdr>(file.data).flags & EF_RISCV_RVC;
  return new RelaxedSection{
      &file, &sec, sec.size, hasRvc, rels, alloc<u32>(rels.size()), alloc<Relaxation>(rels.size()), {}};
}

// lld: initSymbolAnchors
void RISCVRelaxer::addAnchors(ObjFile &user) {
  auto add = [&](ObjFile &file, u32 symIndex, u32 id) {
    const ElfSym &sym = file.syms[symIndex];
    const u32 secIndex = file.secOf(sym);
    if (secIndex < firstSec || !(file.secs[secIndex].flags & SExec))
      return;
    // The symbols of a folded section are in the one that is left.
    const Sec *sec = keptOf(ctx, &file.secs[secIndex]);
    if (const RelaxedSection *section = relaxedOf(*ctx.objs[sec->file], *sec)) {
      std::vector<SymbolAnchor> &anchors = const_cast<RelaxedSection *>(section)->anchors;
      anchors.push_back({sym.value, &file, symIndex, id, /*isEnd=*/false});
      anchors.push_back({sym.value + sym.size, &file, symIndex, id, /*isEnd=*/true});
    }
  };

  for (u32 i = 1; i < user.firstGlobal; ++i)
    add(user, i, 0);
  for (u32 i = user.firstGlobal; i < user.numSyms; ++i) {
    const u32 id = user.symId[i - user.firstGlobal];
    if (kindOf(ctx, id) != KDefined)
      continue;
    // As in lld, the symbol of --wrap only moves if a file refers to it as __real_.
    const bool isWrapped = std::any_of(ctx.wrapped.begin(), ctx.wrapped.end(),
                                       [=](const Ctx::Wrapped &wrapped) { return wrapped.sym == id; });
    const SymDef &def = ctx.symDef[id];
    if (def.file && (def.file == user.id || isWrapped))
      add(*ctx.objs[def.file], def.sym, id);
  }
}

void RISCVRelaxer::findSections() {
  for (OutSec &out : ctx.outs) {
    if (!(out.flags & SHF_EXECINSTR))
      continue;
    forEachOf<InputDesc>(out.desc->commands, [&](InputDesc &in) {
      for (RunRef &run : std::span(ctx.classRuns[out.cls].begin() + in.first, in.num))
        forEachSection(ctx, out, run, [&](u32 secIndex) {
          ObjFile &file = *run.file;
          RelaxedSection *section = createRelaxed(ctx, file, secIndex);
          if (!section)
            return;
          sections.push_back(section);
          if (!file.relaxedSecs)
            file.relaxedSecs = alloc<RelaxedSection *>(file.numSecs);
          file.relaxedSecs[secIndex] = section;
          run.summary = nullptr;
          out.isMoved = true;
        });
    });
  }
  if (sections.empty())
    return;

  for (ObjFile *file : ctx.liveObjs)
    if (file->shdrs)
      addAnchors(*file);
  // Symbols change in a copy.
  std::vector<bool> isCopied(ctx.objs.size());
  for (const RelaxedSection *section : sections)
    for (const SymbolAnchor &anchor : section->anchors) {
      ObjFile &file = *anchor.file;
      if (isCopied[file.id])
        continue;
      isCopied[file.id] = true;
      ElfSym *copy = alloc<ElfSym>(file.numSyms);
      std::copy(file.syms, file.syms + file.numSyms, copy);
      file.syms = copy;
    }
  parallelFor(ctx, sections.size(), [&](size_t i) {
    std::sort(sections[i]->anchors.begin(), sections[i]->anchors.end(),
              [](const auto &a, const auto &b) { return std::pair(a.offset, a.isEnd) < std::pair(b.offset, b.isEnd); });
  });
}

// Deciding what to remove

// Moves the start or end of a symbol to an offset in the shrunk section.
void RISCVRelaxer::move(const SymbolAnchor &anchor, u64 offset) {
  ElfSym &sym = const_cast<ElfSym &>(anchor.file->syms[anchor.sym]);
  if (anchor.isEnd) {
    sym.size = offset - sym.value;
    return;
  }
  const u64 distance = offset - sym.value;
  if (!distance)
    return;
  sym.value = offset;
  // The address of an ifunc is that of its PLT entry.
  if (sym.type() == STT_GNU_IFUNC)
    return;
  u64 &va = anchor.id ? ctx.symVA[anchor.id] : anchor.file->localVA[anchor.sym];
  va = (va & ~vaMask) | ((va + distance) & vaMask);
}

// Returns S + A, which is an offset in the TLS segment for an STT_TLS symbol. (lld: Symbol::getVA)
u64 RISCVRelaxer::valueOf(const RelaxedSection &section, const Rela &rel) const {
  const ObjFile &file = *section.file;
  const bool isLocal = rel.sym < file.firstGlobal;
  const u64 symVA = isLocal ? file.localVA[rel.sym] : ctx.symVA[file.symId[rel.sym - file.firstGlobal]];
  return resolve(ctx, file, *section.sec, rel, symVA).value;
}

// Returns how many of the nops at an R_RISCV_ALIGN are not needed. va: the address of the first one
u32 RISCVRelaxer::bytesToAlign(const RelaxedSection &section, const Rela &rel, u64 va) {
  const u64 align = std::bit_ceil(u64(rel.addend) + 2);
  const i32 numUnneeded = va + rel.addend - alignTo(va, align);
  if (numUnneeded >= 0)
    return numUnneeded;
  errorOrWarn(ctx, "insufficient padding bytes for R_RISCV_ALIGN: " + std::to_string(rel.addend) +
                       " bytes available for requested alignment of " + std::to_string(align) + " bytes");
  return 0;
}

// Returns the number of bytes to remove. (lld: relaxCall)
u32 RISCVRelaxer::relaxCall(RelaxedSection &section, u32 i, u64 va, u32 maxRemoved) {
  const Rela &rel = section.rels[i];
  const ObjFile &file = *section.file;
  const bool isLocal = rel.sym < file.firstGlobal;
  const u64 symVA = isLocal ? file.localVA[rel.sym] : ctx.symVA[file.symId[rel.sym - file.firstGlobal]];
  const i64 distance = targetVA(ctx, file, rel, symVA) - va;
  if (rel.offset + 8 > section.originalSize)
    unsupported(ctx, file.place(section.sec) + ": relaxation of a malformed section");
  const u32 jalr = read<u32>(file.data + section.sec->off + rel.offset + 4);
  const bool isLinked = jalr >> 7 & 31;
  if (maxRemoved >= 6 && section.hasRvc && !isLinked && fitsSigned(distance, 12)) {
    section.kinds[i] = Relaxation::RvcJump;
    return 6;
  }
  if (maxRemoved >= 4 && fitsSigned(distance, 21)) {
    section.kinds[i] = Relaxation::Jal;
    return 4;
  }
  return 0;
}

// Returns whether the section has changed. (lld: relax)
bool RISCVRelaxer::relax(RelaxedSection &section) {
  const ObjFile &file = *section.file;
  const u64 start = ctx.outs[ctx.outOfClass[section.sec->osec]].addr + offsetOf(ctx, *section.sec);
  const std::span<const Rela> rels = section.rels;
  auto anchor = section.anchors.begin();
  bool hasChanged = false;
  u32 removed = 0; // before the relocation
  // What the last R_RISCV_TLSDESC_HI20 says about the relocations after it
  bool isTlsDescRelaxed = false;
  bool isTlsDescShort = false;

  for (u32 i = 0; i < rels.size(); ++i) {
    const Rela &rel = rels[i];
    const u64 va = start + rel.offset - removed;
    Relaxation &kind = section.kinds[i];
    kind = Relaxation::None;
    u32 numRemoved = 0;
    auto removeIf = [&](bool condition) {
      if (condition)
        numRemoved = 4;
    };
    switch (rel.type) {
    case R_RISCV_ALIGN:
      numRemoved = bytesToAlign(section, rel, va);
      break;
    case R_RISCV_CALL:
    case R_RISCV_CALL_PLT:
      // From some pass on, nothing shrinks further, so that the passes come to an end.
      if (isRelaxable(ctx, rels, i))
        numRemoved = relaxCall(section, i, va, pass < 4 ? 6 : section.removed[i] - removed);
      break;
    case R_RISCV_TPREL_HI20:
    case R_RISCV_TPREL_ADD:
    case R_RISCV_TPREL_LO12_I:
    case R_RISCV_TPREL_LO12_S:
      if (!isRelaxable(ctx, rels, i) || hi20(valueOf(section, rel)))
        break;
      kind = rel.type == R_RISCV_TPREL_HI20 || rel.type == R_RISCV_TPREL_ADD ? Relaxation::Removed : Relaxation::FromTp;
      removeIf(kind == Relaxation::Removed);
      break;
    case R_RISCV_HI20:
    case R_RISCV_LO12_I:
    case R_RISCV_LO12_S:
      if (!isRelaxable(ctx, rels, i) || !fitsSigned(valueOf(section, rel), 12))
        break;
      kind = rel.type == R_RISCV_HI20 ? Relaxation::Removed : Relaxation::FromZero;
      removeIf(kind == Relaxation::Removed);
      break;
    case R_RISCV_TLSDESC_HI20:
      isTlsDescRelaxed = !ctx.arg.shared && isRelaxable(ctx, rels, i);
      isTlsDescShort = isTlsDescRelaxed && !targetOf(ctx, file, rel.sym).preempt && !hi20(valueOf(section, rel));
      [[fallthrough]];
    case R_RISCV_TLSDESC_LOAD_LO12:
      removeIf(isTlsDescRelaxed);
      break;
    case R_RISCV_TLSDESC_ADD_LO12:
      removeIf(isTlsDescShort);
      break;
    }

    for (; anchor != section.anchors.end() && anchor->offset <= rel.offset; ++anchor)
      move(*anchor, anchor->offset - removed);
    removed += numRemoved;
    hasChanged |= section.removed[i] != removed;
    section.removed[i] = removed;
  }

  for (; anchor != section.anchors.end(); ++anchor)
    move(*anchor, anchor->offset - removed);
  if (removed > section.originalSize)
    unsupported(ctx, file.place(section.sec) + ": relaxation of a malformed section");
  section.sec->size = section.originalSize - removed;
  return hasChanged;
}

bool RISCVRelaxer::run() {
  if (!pass)
    findSections();
  if (sections.empty())
    return false;
  assignValues(ctx);
  bool hasChanged = false;
  for (RelaxedSection *section : sections)
    hasChanged |= relax(*section);
  if (hasChanged)
    for (OutSec &out : ctx.outs)
      out.placedSize.reset();
  ++pass;
  return hasChanged;
}

// Writing

// Writes the bytes of some nops.
static void writeNops(u8 *at, u32 size) {
  u32 off = 0;
  for (; off + 4 <= size; off += 4)
    write<u32>(at + off, 0x00000013); // nop
  if (off != size)
    write<u16>(at + off, 0x0001); // c.nop
}

// lld: RISCV::finalizeRelax
std::vector<Rela> yauld::copyRelaxed(Ctx &ctx, const RelaxedSection &section, u8 *at) {
  const u8 *in = section.file->data + section.sec->off;
  const std::span<const Rela> rels = section.rels;
  u64 pos = 0; // what has been copied of the input
  auto copyUntil = [&](u64 end) {
    if (end < pos || end > section.originalSize)
      unsupported(ctx, section.file->place(section.sec) + ": relaxation of a malformed section");
    memcpy(at, in + pos, end - pos);
    at += end - pos;
  };

  u32 removed = 0;
  for (u32 i = 0; i < rels.size(); ++i) {
    const Rela &rel = rels[i];
    const u32 numRemoved = section.removed[i] - removed;
    removed = section.removed[i];
    if (!numRemoved)
      continue;
    copyUntil(rel.offset);
    u32 numWritten = 0;
    if (rel.type == R_RISCV_ALIGN) {
      // Unless whole nops go, the rest is in the middle of one.
      if (numRemoved % 4 || rel.addend % 4) {
        numWritten = rel.addend - numRemoved;
        writeNops(at, numWritten);
      }
    } else if (section.kinds[i] == Relaxation::Jal) {
      numWritten = 4;
      const u32 jalr = read<u32>(in + rel.offset + 4);
      write<u32>(at, 0x6f | (jalr & 31 << 7));
    } else if (section.kinds[i] == Relaxation::RvcJump) {
      numWritten = 2;
      write<u16>(at, 0xa001);
    }
    at += numWritten;
    pos = rel.offset + numWritten + numRemoved;
  }
  copyUntil(section.originalSize);

  // All relocations at one offset move by what is removed before it.
  std::vector<Rela> moved(rels.begin(), rels.end());
  removed = 0;
  for (u32 i = 0; i < moved.size(); ++i) {
    if (i && rels[i].offset != rels[i - 1].offset)
      removed = section.removed[i - 1];
    moved[i].offset -= removed;
  }
  return moved;
}
