//===- RISCVRelax.cpp - Linker relaxation for RISC-V ----------------------===//

// The assembler leaves more instructions or nops than are needed, with relocations that allow the linker to remove
// some: R_RISCV_ALIGN for the nops of an alignment, and R_RISCV_RELAX after another relocation.
//
// In lld, a pass visits the sections in the order of the output, and finds the symbols of those before at their new
// offsets, but all sections at the addresses of the last pass. The result depends on that. Here, a pass looks at the
// sections in parallel. Where the new offset of a symbol may matter, it waits for the section before that defines it.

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

u32 RelaxedSection::removedBefore(u64 offset) const {
  const auto it = std::partition_point(rels.begin(), rels.end(), [=](const Rela &rel) { return rel.offset < offset; });
  return it == rels.begin() ? 0 : removed[it - rels.begin() - 1];
}

// Finding the sections

// As in lld, the symbol of --wrap only moves if a file refers to it as __real_.
static bool isWrapped(Ctx &ctx, u32 id) {
  return std::any_of(ctx.wrapped.begin(), ctx.wrapped.end(),
                     [=](const Ctx::Wrapped &wrapped) { return wrapped.sym == id; });
}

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
  if (!std::is_sorted(rels.begin(), rels.end(), isBeforeInSection)) {
    Rela *sorted = alloc<Rela>(rels.size());
    std::copy(rels.begin(), rels.end(), sorted);
    std::stable_sort(sorted, sorted + rels.size(), isBeforeInSection);
    rels = {sorted, rels.size()};
  }
  const bool hasRvc = read<Ehdr>(file.data).flags & EF_RISCV_RVC;
  return new RelaxedSection{
      &file, &sec, sec.size, hasRvc, maxRemovable, rels, alloc<u32>(rels.size()), alloc<Relaxation>(rels.size())};
}

// Finds the symbols in the sections, and copies the symbol tables that change. (lld: initSymbolAnchors)
void RISCVRelaxer::addAnchors() {
  struct ForeignAnchor {
    RelaxedSection *section;
    SymbolAnchor anchor;
  };
  PerThread<std::vector<ForeignAnchor>> foreignAnchors;
  std::vector<atomic<bool>> changes(ctx.liveObjs.size);

  auto add = [&](const ObjFile &user, ObjFile &file, u32 symIndex) {
    const ElfSym &sym = file.syms[symIndex];
    const u32 secIndex = file.secOf(sym);
    if (secIndex < firstSec || !(file.secs[secIndex].flags & SExec))
      return;
    // The symbols of a folded section are in the one that is left.
    const Sec *sec = keptOf(ctx, &file.secs[secIndex]);
    RelaxedSection *section = relaxedOf(*ctx.objs[sec->file], *sec);
    if (!section)
      return;
    setFlag(changes[file.pos]);
    for (const bool isEnd : {false, true}) {
      const SymbolAnchor anchor{sym.value + (isEnd ? sym.size : 0), &file, symIndex, isEnd};
      if (sec->file == user.id)
        section->anchors.push_back(anchor);
      else
        (*foreignAnchors).push_back({section, anchor});
    }
  };

  parallelFor(ctx, ctx.liveObjs.size, [&](size_t pos) {
    ObjFile &user = *ctx.liveObjs[pos];
    if (!user.shdrs)
      return;
    for (u32 i = 1; i < user.firstGlobal; ++i)
      add(user, user, i);
    for (u32 i = user.firstGlobal; i < user.numSyms; ++i) {
      const u32 id = user.symId[i - user.firstGlobal];
      const SymDef &def = ctx.symDef[id];
      if (kindOf(ctx, id) == KDefined && def.file && (def.file == user.id || isWrapped(ctx, id)))
        add(user, *ctx.objs[def.file], def.sym);
    }
  });
  foreignAnchors.each([](std::vector<ForeignAnchor> &list) {
    for (const ForeignAnchor &foreign : list)
      foreign.section->anchors.push_back(foreign.anchor);
  });

  originalSymbols.resize(ctx.liveObjs.size);
  parallelFor(ctx, ctx.liveObjs.size, [&](size_t pos) {
    ObjFile &file = *ctx.liveObjs[pos];
    originalSymbols[pos] = file.syms;
    if (!changes[pos])
      return;
    ElfSym *copy = alloc<ElfSym>(file.numSyms);
    std::copy(file.syms, file.syms + file.numSyms, copy);
    file.syms = copy;
  });
  parallelFor(ctx, sections.size(), [&](size_t i) {
    std::sort(sections[i]->anchors.begin(), sections[i]->anchors.end(),
              [](const auto &a, const auto &b) { return std::pair(a.offset, a.isEnd) < std::pair(b.offset, b.isEnd); });
  });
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
  if (!sections.empty())
    addAnchors();
}

// Deciding what to remove

// Returns the value of the symbol of a relocation after the last pass.
u64 RISCVRelaxer::lastVA(const RelaxedSection &section, u32 i) const {
  const ObjFile &file = *section.file;
  const u32 sym = section.rels[i].sym;
  return sym < file.firstGlobal ? file.localVA[sym] : ctx.symVA[file.symId[sym - file.firstGlobal]];
}

// Returns the value that lld finds, which visits the relocations of all sections one by one.
u64 RISCVRelaxer::currentVA(const RelaxedSection &section, u32 i) const {
  const u64 va = lastVA(section, i);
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
  const u64 distance = offset - definer->removedBefore(offset) - file->syms[symIndex].value;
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
  const bool canCompress = maxRemoved >= 6 && section.hasRvc && !isLinked;

  // The value after the last pass will do unless it is close to a limit.
  i64 distance = targetVA(ctx, file, rel, lastVA(section, i)) - va;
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
    auto removeIf = [&](bool condition) {
      if (condition)
        numRemoved = 4;
    };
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
      removeIf(kind == Relaxation::Removed);
      break;
    case R_RISCV_HI20:
    case R_RISCV_LO12_I:
    case R_RISCV_LO12_S:
      if (!isRelaxable(ctx, rels, i) || !fitsSigned(valueOf(section, i), 12))
        break;
      kind = rel.type == R_RISCV_HI20 ? Relaxation::Removed : Relaxation::FromZero;
      removeIf(kind == Relaxation::Removed);
      break;
    case R_RISCV_TLSDESC_HI20:
      isTlsDescRelaxed = !ctx.arg.shared && isRelaxable(ctx, rels, i);
      isTlsDescShort = isTlsDescRelaxed && !targetOf(ctx, file, rel.sym).preempt && !hi20(valueOf(section, i));
      [[fallthrough]];
    case R_RISCV_TLSDESC_LOAD_LO12:
      removeIf(isTlsDescRelaxed);
      break;
    case R_RISCV_TLSDESC_ADD_LO12:
      removeIf(isTlsDescShort);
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

// Moves the symbols of a section to where the last pass has put them.
static void moveSymbols(RelaxedSection &section) {
  for (const SymbolAnchor &anchor : section.anchors) {
    ElfSym &sym = const_cast<ElfSym &>(anchor.file->syms[anchor.sym]);
    const u64 offset = anchor.offset - section.removedBefore(anchor.offset);
    if (anchor.isEnd)
      sym.size = offset - sym.value;
    else
      sym.value = offset;
  }
}

bool RISCVRelaxer::run() {
  if (!pass)
    findSections();
  ++pass;
  if (sections.empty())
    return false;
  assignValues(ctx);
  atomic<bool> hasChanged{false};
  std::vector<u8> isMoved(sections.size());
  parallelFor(ctx, sections.size(), [&](size_t i) {
    isMoved[i] = relax(*sections[i]);
    sections[i]->lastPass.store(pass, release);
    if (isMoved[i])
      setFlag(hasChanged);
  });
  reportDiags(ctx);
  if (!hasChanged)
    return false;
  parallelFor(ctx, sections.size(), [&](size_t i) {
    if (isMoved[i])
      moveSymbols(*sections[i]);
  });
  for (OutSec &out : ctx.outs)
    out.placedSize.reset();
  return true;
}

// Relocatable output

// Makes room for the relocations of a section.
void AlignSynthesizer::resizeRelocs(const ObjFile &file, const Sec &base, u32 numRel) {
  for (const Dependent &dependent : file.dependents) {
    Sec &relocs = file.secs[dependent.sec];
    if (dependent.on != file.indexOf(&base) || !relocs.isRelocs())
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
    const ObjFile *baseFile = nullptr;
    const Sec *base = nullptr;
    u32 numRel = 0; // of the base, with the new ones
    auto visit = [&](const ObjFile &file, const Sec &sec) {
      const std::span<const Rela> rels(file.rels(&sec), sec.numRel);
      if (!base) {
        if (std::any_of(rels.begin(), rels.end(), [](const Rela &rel) { return rel.type == R_RISCV_RELAX; })) {
          baseFile = &file;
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
      ctx.nopsBefore[&sec] = numNops;
      aligns.push_back({baseFile, base, &sec});
      ++numRel;
    };
    forEachOf<InputDesc>(out.desc->commands, [&](InputDesc &in) {
      for (const RunRef &run : std::span(ctx.classRuns[out.cls].begin() + in.first, in.num))
        visit(*run.file, run.file->secs[run.first]);
    });
    if (base)
      resizeRelocs(*baseFile, *base, numRel);
  }
}

void AlignSynthesizer::addRelocations() {
  for (const auto &[file, base, aligned] : aligns) {
    std::vector<Rela> &rels = ctx.extendedRels[base];
    if (rels.empty())
      rels.assign(file->rels(base), file->rels(base) + base->numRel);
    const u32 numNops = ctx.nopsBefore[aligned];
    Rela rel{};
    rel.offset = offsetOf(ctx, *aligned) - numNops - offsetOf(ctx, *base);
    rel.type = R_RISCV_ALIGN;
    rel.addend = numNops;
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
