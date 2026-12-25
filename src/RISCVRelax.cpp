//===- RISCVRelax.cpp - Linker relaxation for RISC-V ----------------------===//

// The assembler leaves more instructions or nops than are needed, with relocations that allow the linker to remove
// some: R_RISCV_ALIGN for the nops of an alignment, and R_RISCV_RELAX after another relocation.
//
// In lld, a pass visits the sections in the order of the output, and finds the symbols of those before at their new
// offsets, but all sections at the addresses of the last pass. The result depends on that. Here, a pass looks at the
// sections in parallel. Where the new offset of a symbol may matter, it waits for the section before that defines it.

#include "RISCVRelax.h"
#include "Arch/RelocValue.h"
#include "LinkerScript.h"
#include "MarkLive.h"
#include "OutputSections.h"
#include "Relocations.h"
#include "Thunks.h"
#include <algorithm>
#include <bit>

using namespace yauld;

std::span<const Rela> yauld::sortedRels(std::span<const Rela> rels) {
  if (std::is_sorted(rels.begin(), rels.end(), isBeforeInSection))
    return rels;
  Rela *sorted = alloc<Rela>(rels.size());
  std::copy(rels.begin(), rels.end(), sorted);
  std::stable_sort(sorted, sorted + rels.size(), isBeforeInSection);
  return {sorted, rels.size()};
}

u32 yauld::nextOf(Ctx &ctx, std::span<const Rela> rels, u32 i) {
  auto isIgnored = [&](const Rela &rel) {
    const bool isHint = rel.type == R_RISCV_RELAX || rel.type == R_RISCV_TPREL_ADD;
    return ctx.arch->classOf(rel.type) == CNone || (isHint && !ctx.arg.relax);
  };
  do
    ++i;
  while (i < rels.size() && isIgnored(rels[i]));
  return i;
}

bool yauld::isRelaxable(Ctx &ctx, std::span<const Rela> rels, u32 i) {
  const u32 next = nextOf(ctx, rels, i);
  return next < rels.size() && rels[next].type == R_RISCV_RELAX;
}

u64 RelaxedSection::offsetAfter(u64 offset) const {
  const auto it = std::partition_point(rels.begin(), rels.end(), [=](const Rela &rel) { return rel.offset < offset; });
  return it == rels.begin() ? offset : offset - removed[it - rels.begin() - 1];
}

// Finding the sections

// Returns null if nothing in the section can be relaxed.
static RelaxedSection *createRelaxed(Ctx &ctx, ObjFile &file, u32 secIndex) {
  Sec &sec = file.secs[secIndex];
  if (sec.flags & (SPieces | SNobits) || !file.shdrs)
    return nullptr;
  std::span<const Rela> rels(file.rels(&sec), sec.numRel);
  constexpr u32 maxPerRelocation = 6; // except for R_RISCV_ALIGN
  bool canChange = false;
  u64 maxRemovable = maxPerRelocation * rels.size();
  for (const Rela &rel : rels) {
    canChange |= rel.type == R_RISCV_ALIGN || (rel.type == R_RISCV_RELAX && ctx.arg.relax);
    if (rel.type == R_RISCV_ALIGN)
      maxRemovable += rel.addend;
  }
  if (!canChange)
    return nullptr;
  if (ctx.arg.copyRelocs)
    unsupported(ctx, "--emit-relocs for code that can be relaxed");
  if (sec.flags & SCompressed)
    unsupported(ctx, file.place(&sec) + ": relaxation of a compressed section");
  return new RelaxedSection{
      &file, &sec, sec.size, maxRemovable, sortedRels(rels), alloc<u32>(rels.size()), alloc<Relaxation>(rels.size())};
}

void RISCVRelaxer::findSections() {
  struct Task {
    OutSec *out;
    RunRef *run;
    std::vector<RelaxedSection *> found;
  };
  std::vector<Task> tasks;
  for (OutSec &out : ctx.outs)
    if (out.flags & SHF_EXECINSTR)
      forEachOf<InputDesc>(out.desc->commands, [&](InputDesc &in) {
        for (RunRef &run : std::span(ctx.classRuns[out.cls].begin() + in.first, in.num))
          tasks.push_back({&out, &run, {}});
      });
  parallelFor(ctx, tasks.size(), [&](size_t i) {
    Task &task = tasks[i];
    forEachSection(ctx, *task.out, *task.run, [&](u32 secIndex) {
      if (RelaxedSection *section = createRelaxed(ctx, *task.run->file, secIndex))
        task.found.push_back(section);
    });
  });

  for (Task &task : tasks) {
    if (task.found.empty())
      continue;
    ObjFile &file = *task.run->file;
    if (!file.relaxedSecs)
      file.relaxedSecs = alloc<RelaxedSection *>(file.numSecs);
    for (RelaxedSection *section : task.found) {
      section->index = sections.size();
      sections.push_back(section);
      file.relaxedSecs[file.indexOf(section->sec)] = section;
      maxRemovable = std::max(maxRemovable, section->maxRemovable);
    }
    task.run->summary = nullptr;
    task.out->isMoved = true;
  }
  if (sections.empty())
    return;

  // Symbols move in a copy. No section with R_RISCV_RELAX is folded into one of another file, because its symbol 0 is
  // another symbol.
  originalSymbols.resize(ctx.liveObjs.size);
  parallelFor(ctx, ctx.liveObjs.size, [&](size_t pos) {
    ObjFile &file = *ctx.liveObjs[pos];
    originalSymbols[pos] = file.syms;
    if (!file.relaxedSecs)
      return;
    ElfSym *copy = alloc<ElfSym>(file.numSyms);
    std::copy(file.syms, file.syms + file.numSyms, copy);
    file.syms = copy;
  });
  // As in lld, the symbol of --wrap only moves if a file refers to it as __real_.
  for (const Ctx::Wrapped &wrapped : ctx.wrapped) {
    const bool isReferred = std::any_of(ctx.liveObjs.begin(), ctx.liveObjs.end(), [&](const ObjFile *file) {
      if (!file->shdrs)
        return false;
      const std::span<const u32> ids(file->symId, file->numSyms - file->firstGlobal);
      return std::find(ids.begin(), ids.end(), wrapped.sym) != ids.end();
    });
    if (isReferred)
      referredWrapped.push_back(wrapped.sym);
  }
}

// Deciding what to remove

// Returns the value that lld finds, which visits the relocations of all sections one by one.
u64 RISCVRelaxer::currentVA(const RelaxedSection &section, u32 i) const {
  const u64 va = symbolVA(ctx, *section.file, section.rels[i].sym);
  const Target target = targetOf(ctx, *section.file, section.rels[i].sym);
  // The address of an ifunc is that of its PLT entry.
  if (target.preempt || target.absolute || target.ifunc)
    return va;
  const ObjFile *file = section.file;
  u32 symIndex = section.rels[i].sym;
  if (target.id) {
    if (!ctx.symDef[target.id].file)
      return va;
    file = ctx.objs[ctx.symDef[target.id].file];
    symIndex = ctx.symDef[target.id].sym;
  }
  const u32 secIndex = file->secOf(file->syms[symIndex]);
  if (secIndex < firstSec || !(file->secs[secIndex].flags & SExec))
    return va;
  const Sec *sec = keptOf(ctx, &file->secs[secIndex]);
  const RelaxedSection *definer = relaxedOf(*ctx.objs[sec->file], *sec);
  if (!definer || definer->index > section.index)
    return va;

  const u64 offset = originalSymbols[file->pos][symIndex].value;
  if (definer != &section)
    spinUntil([&] { return definer->lastPass.load(acquire) == pass; });
  else if (!i || section.rels[i - 1].offset < offset)
    return va;
  const u64 distance = definer->offsetAfter(offset) - file->syms[symIndex].value;
  return (va & ~vaMask) | ((va + distance) & vaMask);
}

// Returns S + A, which is an offset in the TLS segment for an STT_TLS symbol. (lld: Symbol::getVA)
u64 RISCVRelaxer::valueOf(const RelaxedSection &section, u32 i) const {
  return resolve(ctx, *section.file, *section.sec, section.rels[i], currentVA(section, i)).value;
}

// Returns how many of the nops at an R_RISCV_ALIGN are not needed. va: the address of the first one
u32 RISCVRelaxer::bytesToAlign(const RelaxedSection &section, u32 i, u64 va) {
  const Rela &rel = section.rels[i];
  const u64 align = std::bit_ceil(u64(rel.addend) + 2);
  const i32 numUnneeded = va + rel.addend - alignTo(va, align);
  if (numUnneeded >= 0)
    return numUnneeded;
  diag(ctx, {section.index, i},
       "insufficient padding bytes for R_RISCV_ALIGN: " + std::to_string(rel.addend) +
           " bytes available for requested alignment of " + std::to_string(align) + " bytes");
  return 0;
}

// Returns the number of bytes to remove. (lld: relaxCall)
u32 RISCVRelaxer::relaxCall(RelaxedSection &section, u32 i, u64 va, u32 maxRemoved) {
  const Rela &rel = section.rels[i];
  const ObjFile &file = *section.file;
  if (rel.offset + 8 > section.originalSize)
    unsupported(ctx, file.place(section.sec) + ": relaxation of a malformed section");
  const u32 jalr = read<u32>(file.data + section.sec->off + rel.offset + 4);
  const bool isLinked = jalr >> 7 & 31;
  const bool hasRvc = read<Ehdr>(file.data).flags & EF_RISCV_RVC;
  const bool canCompress = maxRemoved >= 6 && hasRvc && !isLinked;

  // The value after the last pass will do unless it is close to a limit.
  i64 distance = targetVA(ctx, file, rel, symbolVA(ctx, file, rel.sym)) - va;
  auto isClose = [&](u32 bits) {
    const u64 limit = 1ull << (bits - 1);
    return u64(std::abs(distance)) + maxRemovable >= limit && u64(std::abs(distance)) <= limit + maxRemovable;
  };
  if (isClose(21) || (canCompress && isClose(12)))
    distance = targetVA(ctx, file, rel, currentVA(section, i)) - va;
  if (canCompress && fitsSigned(distance, 12)) {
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
    switch (rel.type) {
    case R_RISCV_ALIGN:
      numRemoved = bytesToAlign(section, i, va);
      break;
    case R_RISCV_CALL:
    case R_RISCV_CALL_PLT:
      // From some pass on, nothing shrinks further, so that the passes come to an end.
      if (isRelaxable(ctx, rels, i))
        numRemoved = relaxCall(section, i, va, pass <= 4 ? 6 : section.removed[i] - removed);
      break;
    case R_RISCV_TPREL_HI20:
    case R_RISCV_TPREL_ADD:
    case R_RISCV_TPREL_LO12_I:
    case R_RISCV_TPREL_LO12_S:
      if (!isRelaxable(ctx, rels, i) || hi20(valueOf(section, i)))
        break;
      kind = rel.type == R_RISCV_TPREL_HI20 || rel.type == R_RISCV_TPREL_ADD ? Relaxation::Removed : Relaxation::FromTp;
      numRemoved = kind == Relaxation::Removed ? 4 : 0;
      break;
    case R_RISCV_HI20:
    case R_RISCV_LO12_I:
    case R_RISCV_LO12_S:
      if (!isRelaxable(ctx, rels, i) || !fitsSigned(valueOf(section, i), 12))
        break;
      kind = rel.type == R_RISCV_HI20 ? Relaxation::Removed : Relaxation::FromZero;
      numRemoved = kind == Relaxation::Removed ? 4 : 0;
      break;
    case R_RISCV_TLSDESC_HI20:
      isTlsDescRelaxed = !ctx.arg.shared && isRelaxable(ctx, rels, i);
      isTlsDescShort = isTlsDescRelaxed && !targetOf(ctx, file, rel.sym).preempt && !hi20(valueOf(section, i));
      [[fallthrough]];
    case R_RISCV_TLSDESC_LOAD_LO12:
      numRemoved = isTlsDescRelaxed ? 4 : 0;
      break;
    case R_RISCV_TLSDESC_ADD_LO12:
      numRemoved = isTlsDescShort ? 4 : 0;
      break;
    }

    removed += numRemoved;
    hasChanged |= section.removed[i] != removed;
    section.removed[i] = removed;
  }

  if (removed > section.originalSize)
    unsupported(ctx, file.place(section.sec) + ": relaxation of a malformed section");
  section.sec->size = section.originalSize - removed;
  return hasChanged;
}

// Moves the symbols that a file defines to where the last pass has put them.
void RISCVRelaxer::moveSymbols(u32 filePos) {
  ObjFile &file = *ctx.liveObjs[filePos];
  if (file.syms == originalSymbols[filePos])
    return;
  auto move = [&](u32 symIndex) {
    ElfSym &sym = const_cast<ElfSym &>(file.syms[symIndex]);
    const u32 secIndex = file.secOf(sym);
    if (secIndex < firstSec || !(file.secs[secIndex].flags & SExec))
      return;
    // The symbols of a folded section are in the one that is left.
    const Sec *sec = keptOf(ctx, &file.secs[secIndex]);
    const RelaxedSection *section = relaxedOf(*ctx.objs[sec->file], *sec);
    if (!section || !section->hasChanged)
      return;
    const ElfSym &original = originalSymbols[filePos][symIndex];
    sym.value = section->offsetAfter(original.value);
    if (original.size)
      sym.size = section->offsetAfter(original.value + original.size) - sym.value;
  };

  for (u32 i = 1; i < file.firstGlobal; ++i)
    move(i);
  auto moveIfDefined = [&](u32 id, u32 symIndex) {
    const SymDef &def = ctx.symDef[id];
    if (def.file == file.id && def.sym == symIndex && kindOf(ctx, id) == KDefined)
      move(symIndex);
  };
  for (u32 i = file.firstGlobal; i < file.numSyms; ++i)
    if (file.symInfo[i - file.firstGlobal] & IDefined)
      moveIfDefined(file.symId[i - file.firstGlobal], i);
  for (u32 id : referredWrapped)
    moveIfDefined(id, ctx.symDef[id].sym);
}

bool RISCVRelaxer::run() {
  if (!pass)
    findSections();
  ++pass;
  if (sections.empty())
    return false;
  assignValues(ctx);
  atomic<bool> hasChanged{false};
  constexpr size_t grain = 16;
  parallelFor(
      ctx, sections.size(),
      [&](size_t i) {
        RelaxedSection &section = *sections[i];
        section.hasChanged = relax(section);
        section.lastPass.store(pass, release);
        if (section.hasChanged)
          setFlag(hasChanged);
      },
      grain);
  reportDiags(ctx);
  if (!hasChanged)
    return false;
  parallelFor(ctx, ctx.liveObjs.size, [&](size_t filePos) { moveSymbols(filePos); });
  for (OutSec &out : ctx.outs)
    out.placedSize.reset();
  return true;
}

// Relocatable output

// Makes room for the relocations of a section.
void AlignSynthesizer::resizeRelocs(const Sec &base, u32 numRel) {
  ObjFile &file = *ctx.objs[base.file];
  for (const Dependent &dependent : dependentsOf(file, file.indexOf(&base))) {
    Sec &relocs = file.secs[dependent.sec];
    if (!relocs.isRelocs())
      continue;
    // As in lld, also the size of an SHT_CREL section in the map file, although it is encoded later.
    relocs.size = checkedSize(ctx, u64(numRel) * sizeof(Rela), file.secName(&relocs));
  }
}

void AlignSynthesizer::run() {
  const bool hasRvc = ctx.elfFlags & EF_RISCV_RVC;
  const std::array<u8, 4> nops = hasRvc ? std::array<u8, 4>{0x01, 0, 0x01, 0} : std::array<u8, 4>{0x13, 0, 0, 0};
  for (OutSec &out : ctx.outs) {
    if (!(out.flags & SHF_EXECINSTR))
      continue;
    if (!out.desc->filler)
      out.desc->filler = nops;
    if (!ctx.arg.relax)
      continue;

    // The first section with relaxation gets the relocations for the ones after it.
    const Sec *base = nullptr;
    u32 numRel = 0; // of the base, with the new ones
    auto visit = [&](RunRef &run) {
      const Sec &sec = run.file->secs[run.first];
      const std::span<const Rela> rels(run.file->rels(&sec), sec.numRel);
      if (!base) {
        if (std::any_of(rels.begin(), rels.end(), [](const Rela &rel) { return rel.type == R_RISCV_RELAX; })) {
          base = &sec;
          numRel = sec.numRel;
        }
        return;
      }
      const u32 align = 1u << sec.p2align;
      if (align < 4)
        return;
      const u32 numNops = align - 2;
      const bool isAligned = std::any_of(rels.begin(), rels.end(), [&](const Rela &rel) {
        return !rel.offset && rel.type == R_RISCV_ALIGN && u64(rel.addend) >= numNops;
      });
      if (isAligned)
        return;
      run.nopsBefore = numNops;
      aligns.push_back({base, &run});
      ++numRel;
    };
    forEachOf<InputDesc>(out.desc->commands, [&](InputDesc &in) {
      for (RunRef &run : std::span(ctx.classRuns[out.cls].begin() + in.first, in.num))
        visit(run);
    });
    if (base)
      resizeRelocs(*base, numRel);
  }
}

void AlignSynthesizer::addRelocations() {
  for (const auto &[base, aligned] : aligns) {
    const ObjFile &file = *ctx.objs[base->file];
    std::vector<Rela> &rels = ctx.extendedRels[base];
    if (rels.empty())
      rels.assign(file.rels(base), file.rels(base) + base->numRel);
    Rela rel{};
    rel.offset = aligned->file->secOff[aligned->first] - aligned->nopsBefore - offsetOf(ctx, *base);
    rel.type = R_RISCV_ALIGN;
    rel.addend = aligned->nopsBefore;
    rels.push_back(rel);
  }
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

  std::vector<Rela> moved(rels.begin(), rels.end());
  u32 removed = 0;
  u32 distance = 0; // by which all relocations at an offset move: what goes before it
  for (u32 i = 0; i < rels.size(); ++i) {
    const Rela &rel = rels[i];
    if (i && rel.offset != rels[i - 1].offset)
      distance = removed;
    moved[i].offset -= distance;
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
  return moved;
}
