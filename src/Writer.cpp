//===- Writer.cpp - Write the output file ---------------------------------===//

// writeOutput() splits the contents of the output file into tasks that run in parallel: parts of output sections,
// shards of merged sections, .eh_frame, the symbol table and dynamic relocations. One task, writeSmall(), writes the
// headers and all small sections of the linker. A task writes only bytes that belong to it, and the gaps between them.

#include "Writer.h"
#include "Arch.h"
#include "Arch/ARM.h"
#include "ArmExidx.h"
#include "BuildId.h"
#include "Compress.h"
#include "DebugNames.h"
#include "DynRelocs.h"
#include "DynamicSections.h"
#include "EhFrame.h"
#include "GdbIndex.h"
#include "Layout.h"
#include "LinkerScript.h"
#include "Memtag.h"
#include "Relocatable.h"
#include "Relocations.h"
#include "SymbolTables.h"
#include "Thunks.h"
#include "TimeTrace.h"
#include <algorithm>
#include <cerrno>
#include <span>
#include <sys/mman.h>

using namespace yauld;

// Writes a section that is not just copied and relocated.
[[gnu::noinline]] static void writeUnusual(Ctx &ctx, const ObjFile &file, const Sec &sec, u8 *at, u64 va) {
  if (sec.flags & SNobits) {
    memset(at, 0, placedSize(ctx, file, sec));
    return;
  }
  if (&sec == ctx.attributes) {
    memcpy(at, ctx.attributeContents.data(), sec.size);
    return;
  }
  if (sec.type == SHT_RELA) {
    copyRelocs(ctx, file, sec, at);
    return;
  }
  if (sec.type == SHT_GROUP) {
    write<u32>(ctx, at, read<u32>(file.data + sec.off)); // GRP_COMDAT
    for (u32 member : membersInOutput(ctx, file, sec)) {
      at += 4;
      write<u32>(ctx, at, member);
    }
    return;
  }

  if (!(sec.flags & SCompressed)) {
    memcpy(at, file.data + sec.off, sec.size);
  } else if (const char *problem = decompress(file, file.headerOf(&sec), at)) {
    // Decompress it again over zeros, so that no old contents of the output file stay.
    memset(at, 0, sec.size);
    decompress(file, file.headerOf(&sec), at);
    diag(ctx, {u64(at - ctx.out.buf)}, file.place(&sec) + ": decompress failed: " + problem);
  }

  if (!(sec.flags & SAlloc)) {
    relocateNonAlloc(ctx, file, sec, at);
  } else if (ctx.arg.relocatable) {
    return;
  } else if (sec.flags & SRedirected) {
    ctx.arch->relocateRedirected(ctx, file, sec, at, va);
  } else {
    const Rela *rels = file.rels(&sec);
    ctx.arch->relocate(ctx, file, sec, rels, rels + sec.numRel, at, va);
  }
}

// unusualFlags: SAlloc and the flags that need writeUnusual()
static void writeSection(Ctx &ctx, const ObjFile &file, const Sec &sec, u16 unusualFlags, u8 *at, u64 va) {
  if (unlikely((sec.flags & unusualFlags) != SAlloc)) {
    writeUnusual(ctx, file, sec, at, va);
    return;
  }
  memcpy(at, file.data + sec.off, sec.size);
  const Rela *rels = file.rels(&sec);
  ctx.arch->relocate(ctx, file, sec, rels, rels + sec.numRel, at, va);
}

// Fills [begin, end) of the output file with the pattern of a =fillexp.
static void fillWith(Ctx &ctx, u64 begin, u64 end, const std::array<u8, 4> &filler) {
  if (begin >= end)
    return;
  ctx.out.prepare(begin, end - begin);
  for (u64 i = begin; i < end; ++i)
    ctx.out.buf[i] = filler[(i - begin) % 4];
}

// Writes the input sections that start in [begin, end) of an output section, and the gaps after them. Other tasks write
// merged sections and those of the linker.
static void writeRange(Ctx &ctx, const OutSec &out, u64 begin, u64 end) {
  const int trap = out.flags & SHF_EXECINSTR ? ctx.arch->trap : 0;
  auto fillGap = [&](u64 from, u64 to) {
    if (out.desc->filler)
      fillWith(ctx, out.off + from, out.off + to, *out.desc->filler);
    else
      ctx.out.fillGap(out.off + from, out.off + to, trap);
  };

  // With -r, every section takes the slow way.
  const u16 unusualFlags = ctx.arg.relocatable ? 0 : SAlloc | SNobits | SCompressed | SRedirected;
  Vec<RunRef> &runs = ctx.classRuns[out.cls];
  // Sections of the run before may be empty and start where it ends.
  const RunRef *run =
      std::partition_point(runs.begin(), runs.end(), [&](const RunRef &run) { return run.end < begin; });
  // The gap before the first section belongs to the task before.
  bool isStarted = begin == 0;
  // The end of the last section
  u64 pos = 0;
  for (; run != runs.end(); ++run) {
    const ObjFile &file = *run->file;
    for (u32 i = run->first; i <= run->last; ++i) {
      const Sec &sec = file.secs[i];
      if (sec.osec != out.cls || !hasPlace(ctx, file, i))
        continue;
      const u64 offset = file.secOff[i];
      if (offset < begin)
        continue;
      if (isStarted)
        fillGap(pos, offset);
      if (offset >= end)
        return;
      isStarted = true;
      if (!(sec.flags & SPieces) && &file != ctx.synFile) {
        ctx.out.prepare(out.off + offset, sec.size);
        writeSection(ctx, file, sec, unusualFlags, ctx.out.buf + out.off + offset, out.addr + offset);
      }
      pos = offset + placedSize(ctx, file, sec);
    }
  }
  if (isStarted)
    fillGap(pos, out.size);
}

// Writes the pieces of a shard of a merged section and the gaps after them.
static void writeShard(Ctx &ctx, const Merged &merged, const Shard &shard) {
  const u64 shardOff = fileOffset(ctx, merged) + shard.off;
  const u64 nextShard = std::min(alignTo(shard.off + shard.size, 1ull << merged.p2align), merged.size);
  ctx.out.prepare(shardOff, shard.size);
  u8 *at = ctx.out.buf + shardOff;
  u64 pos = 0;
  for (const Shard::Piece &piece : shard.pieces) {
    ctx.out.fillGap(shardOff + pos, shardOff + piece.off);
    memcpy(at + piece.off, piece.data, piece.len);
    pos = piece.off + piece.len;
  }
  ctx.out.fillGap(shardOff + pos, fileOffset(ctx, merged) + nextShard);
}

// Headers

// Writes an entry of a table of the output. Entry32: its type in 32-bit files
template <class Entry32, class Entry> static void writeEntry(Ctx &ctx, u8 *table, u64 index, const Entry &entry) {
  if (ctx.arch->elf.elfClass == ELFCLASS64)
    write<Entry>(ctx, table + index * sizeof(Entry), entry);
  else
    write<Entry32>(ctx, table + index * sizeof(Entry32), entry);
}

static void writeElfHeader(Ctx &ctx) {
  const ElfFormat &elf = ctx.arch->elf;
  // OutputFile::close() writes the magic number.
  const u8 ident[16] = {0, 0, 0, 0, elf.elfClass, u8(elf.isBigEndian ? ELFDATA2MSB : ELFDATA2LSB), EV_CURRENT};
  Ehdr header{};
  memcpy(header.ident, ident, sizeof ident);
  header.ident[EI_OSABI] = ctx.osabi;
  header.type = ctx.arg.pic ? ET_DYN : ET_EXEC;
  header.machine = ctx.arch->machine;
  header.version = EV_CURRENT;
  header.flags = ctx.elfFlags;
  header.entry = ctx.entryVA;
  header.ehsize = elf.ehdr;
  header.phnum = ctx.phdrs.size();
  header.shentsize = elf.shdr;
  if (ctx.arg.relocatable) {
    header.type = ET_REL;
  } else {
    header.phoff = elf.ehdr;
    header.phentsize = elf.phdr;
  }
  if (ctx.arg.sectionHeader) {
    header.shoff = ctx.shdrOff;
    // The first section header has what is too large for these.
    Shdr first{};
    const u32 shnum = ctx.outs.size() + 1;
    const u32 shstrndx = ctx.syn[SynShstrtab].out + 1;
    if (shnum < SHN_LORESERVE)
      header.shnum = shnum;
    else
      first.size = shnum;
    if (shstrndx < SHN_LORESERVE) {
      header.shstrndx = shstrndx;
    } else {
      header.shstrndx = SHN_XINDEX;
      first.link = shstrndx;
    }
    writeEntry<Shdr32>(ctx, ctx.out.buf + ctx.shdrOff, 0, first);
  }
  writeEntry<Ehdr32>(ctx, ctx.out.buf, 0, header);
}

// Computes the offsets, addresses and sizes of a segment. headerLoad: the index of the PT_LOAD with the headers, or -1
static Phdr programHeader(Ctx &ctx, const OutPhdr &out, int headerLoad) {
  Phdr phdr{out.type, out.flags, 0, 0, 0, 0, 0, out.align};
  const bool isEmpty = out.first == OutPhdr::Empty;
  if (!isEmpty) {
    if (out.first >= 0) {
      phdr.offset = ctx.outs[out.first].off;
      phdr.vaddr = ctx.outs[out.first].addr;
    } else {
      phdr.offset = out.first == OutPhdr::FileHeader ? 0 : ctx.arch->elf.ehdr;
      phdr.vaddr = ctx.imageBase + phdr.offset;
    }
    if (out.last >= 0) {
      const OutSec &last = ctx.outs[out.last];
      phdr.filesz = last.off - phdr.offset + (last.type == SHT_NOBITS ? 0 : last.size);
      phdr.memsz = last.addr + last.size - phdr.vaddr;
    } else {
      phdr.filesz = (out.last == OutPhdr::FileHeader ? ctx.arch->elf.ehdr : ctx.headerSize) - phdr.offset;
      phdr.memsz = phdr.filesz;
    }
  }
  // An output section may have more than the table.
  if (out.type == PT_ARM_EXIDX && synOut(ctx, SynArmExidx)) {
    phdr.offset = ctx.syn[SynArmExidx].off;
    phdr.vaddr = synAddr(ctx, SynArmExidx);
    phdr.filesz = phdr.memsz = synSec(ctx, SynArmExidx).size;
    phdr.align = ctx.arch->elf.word;
  }
  if (out.type == PT_GNU_STACK && ctx.script->phdrs.empty())
    phdr.memsz = ctx.arg.stackSize;

  // The load address follows from that of the PT_LOAD that the segment is in.
  int load = headerLoad;
  if (out.type == PT_LOAD)
    load = &out - ctx.phdrs.data();
  else if (out.first >= 0)
    load = ctx.outs[out.first].load;
  const u64 lmaOffset = load < 0 || isEmpty ? 0 : ctx.phdrs[load].lmaOffset;
  phdr.paddr = out.lma.value_or(phdr.vaddr + lmaOffset);
  return phdr;
}

// Writes the ELF header, the program headers and the section headers.
static void writeHeaders(Ctx &ctx) {
  writeElfHeader(ctx);

  int headerLoad = -1;
  for (const OutPhdr &out : ctx.phdrs)
    if (out.type == PT_LOAD && (out.first == OutPhdr::FileHeader || out.first == OutPhdr::ProgramHeaders))
      headerLoad = &out - ctx.phdrs.data();
  std::vector<Phdr> phdrs;
  int lastLoad = -1;
  for (const OutPhdr &out : ctx.phdrs) {
    if (out.type == PT_LOAD)
      lastLoad = phdrs.size();
    phdrs.push_back(programHeader(ctx, out, headerLoad));
  }
  // Include the trap instructions after the last segment, so that strip and other tools keep them.
  if (ctx.arg.separate != Config::NoSeparate && lastLoad >= 0 && phdrs[lastLoad].flags & PF_X) {
    Phdr &phdr = phdrs[lastLoad];
    phdr.filesz = alignTo(phdr.filesz, ctx.maxPageSize);
    phdr.memsz = std::max(phdr.memsz, phdr.filesz);
  }
  const ElfFormat &elf = ctx.arch->elf;
  for (size_t i = 0; i < phdrs.size(); ++i)
    writeEntry<Phdr32>(ctx, ctx.out.buf + elf.ehdr, i, phdrs[i]);
  ctx.out.fillGap(elf.ehdr + phdrs.size() * elf.phdr, ctx.headerSize);

  if (!ctx.arg.sectionHeader)
    return;
  for (size_t i = 0; i < ctx.outs.size(); ++i) {
    const OutSec &out = ctx.outs[i];
    const Shdr shdr{out.shName, out.type, out.flags, out.addr,  out.off,
                    out.size,   out.link, out.info,  out.align, out.entsize};
    writeEntry<Shdr32>(ctx, ctx.out.buf + ctx.shdrOff, i + 1, shdr);
  }
}

// Gaps and small sections

// Returns the ranges of the file that get trap instructions: those between the sections of an executable segment, and
// after it up to the next page. (lld: Writer::writeTrapInstr)
static std::vector<std::pair<u64, u64>> trapRanges(Ctx &ctx) {
  std::vector<std::pair<u64, u64>> ranges;
  if (ctx.arg.separate == Config::NoSeparate)
    return ranges;
  // lld writes whole instructions of 4 bytes.
  auto add = [&](u64 begin, u64 end) { ranges.push_back({begin & ~3ull, end - (end & 3)}); };

  const OutSec *prev = nullptr;
  for (const OutSec &out : ctx.outs) {
    if (out.load < 0 || !(ctx.phdrs[out.load].flags & PF_X))
      continue;
    if (prev && prev->load == out.load)
      add(prev->off + prev->size, out.off);
    prev = &out;
  }
  for (const OutPhdr &phdr : ctx.phdrs) {
    if (phdr.type != PT_LOAD || !(phdr.flags & PF_X) || phdr.last < 0)
      continue;
    const OutSec &last = ctx.outs[phdr.last];
    const u64 end = last.off + (last.type == SHT_NOBITS ? 0 : last.size);
    add(end, alignTo(end, ctx.maxPageSize));
  }
  return ranges;
}

// Fills the space between output sections, and clears the sections of the linker that writeSmall() writes.
static void fillGaps(Ctx &ctx) {
  const std::vector<std::pair<u64, u64>> traps = trapRanges(ctx);
  auto fillGap = [&](u64 begin, u64 end) {
    ctx.out.fillGap(begin, end);
    for (const auto &[trapBegin, trapEnd] : traps)
      ctx.out.fillGap(std::max(trapBegin, begin), std::min(trapEnd, end), ctx.arch->trap);
  };

  std::vector<const OutSec *> outs;
  for (const OutSec &out : ctx.outs)
    if (out.type != SHT_NOBITS)
      outs.push_back(&out);
  // With SECTIONS, there may be others between sections without SHF_ALLOC.
  std::stable_sort(outs.begin(), outs.end(), [](const OutSec *a, const OutSec *b) { return a->off < b->off; });
  u64 pos = ctx.headerSize;
  for (const OutSec *out : outs) {
    fillGap(pos, out->off);
    pos = std::max(pos, out->off + out->size);
  }
  const bool hasShdrs = ctx.arg.sectionHeader && !ctx.arg.oformatBinary;
  fillGap(pos, hasShdrs ? ctx.shdrOff + ctx.arch->elf.shdr : ctx.fileSize);

  for (int i = 0; i < numSynthetics; ++i) {
    if (ctx.syn[i].out < 0)
      continue;
    const OutSec &out = ctx.outs[ctx.syn[i].out];
    if (out.type == SHT_NOBITS || !out.encoded.empty())
      continue;
    const u64 off = ctx.syn[i].off;
    const u64 size = synSec(ctx, Synthetic(i)).size;
    switch (i) {
    case SynSymtab:
      // The null symbol
      ctx.out.fillGap(off, off + ctx.arch->elf.sym);
      break;
    case SynStrtab:
      // The empty name
      ctx.out.fillGap(off, off + 1);
      break;
    case SynDynsym:
      ctx.out.fillGap(off, off + ctx.arch->elf.sym);
      break;
    case SynVersym:
      ctx.out.fillGap(off, off + sizeof(u16));
      break;
    case SynEhFrame:
      // The terminator
      ctx.out.fillGap(off + size - 4, off + size);
      break;
    case SynDynstr:
    case SynEhFrameHdr:
    case SynArmExidx:
    case SynRelaDyn:
    case SynDebugNames:
    case SynGdbIndex:
      // Other tasks prepare and write all of it.
      break;
    default:
      ctx.out.prepare(off, size);
      ctx.out.fillGap(off, off + size);
    }
  }
}

static void writeNote(Ctx &ctx, Synthetic synthetic, u32 type, const char (&name)[4], string_view desc) {
  u8 *at = synAt(ctx, synthetic);
  if (!at)
    return;
  const u32 header[] = {sizeof name, u32(desc.size()), type};
  static_assert(sizeof header + sizeof name == buildIdOffset);
  writeArray(ctx, at, header, std::size(header));
  memcpy(at + sizeof header, name, sizeof name);
  memcpy(at + buildIdOffset, desc.data(), desc.size());
}

static void writeNotes(Ctx &ctx) {
  if (u8 *at = synAt(ctx, SynMemtagNote)) {
    const Config &config = ctx.arg;
    const u32 value =
        config.memtagMode | (config.memtagHeap ? NT_MEMTAG_HEAP : 0) | (config.memtagStack ? NT_MEMTAG_STACK : 0);
    constexpr char name[] = "Android";
    const u32 header[] = {sizeof name, sizeof value, NT_ANDROID_TYPE_MEMTAG};
    static_assert(sizeof header + sizeof name + sizeof value == memtagNoteSize);
    writeArray(ctx, at, header, std::size(header));
    memcpy(at + sizeof header, name, sizeof name);
    write<u32>(ctx, at + sizeof header + sizeof name, value);
  }
  constexpr u32 FDO_PACKAGING_METADATA = 0xcafe1a7e;
  const string &package = ctx.arg.packageMetadata;
  const u32 property[] = {ctx.arch->featureAnd, 4, ctx.features, 0};
  u8 propertyDesc[sizeof property];
  writeArray(ctx, propertyDesc, property, std::size(property));
  writeNote(ctx, SynBuildId, NT_GNU_BUILD_ID, "GNU", ctx.arg.buildId.value_or(""));
  writeNote(ctx, SynPackageNote, FDO_PACKAGING_METADATA, "FDO", {package.c_str(), package.size() + 1});
  writeNote(ctx, SynGnuProperty, NT_GNU_PROPERTY_TYPE_0, "GNU", {(const char *)propertyDesc, sizeof propertyDesc});
}

// Writes .dynstr except for the names of the symbols.
static void writeDynstr(Ctx &ctx) {
  if (!synOut(ctx, SynDynstr))
    return;
  const StringTable &table = ctx.dynstr;
  auto copy = [&](u64 from, u64 to, u64 size) {
    ctx.out.prepare(ctx.syn[SynDynstr].off + to, size);
    memcpy(synAt(ctx, SynDynstr) + to, table.data.data() + from, size);
  };
  copy(0, 0, table.gapPos);
  copy(table.gapPos, table.gapPos + table.gapSize, table.data.size() - table.gapPos);
}

// Writes the headers and all that is too small for tasks of its own.
static void writeSmall(Ctx &ctx) {
  if (ctx.arg.oformatBinary) {
    fillGaps(ctx);
  } else {
    ctx.out.prepare(0, ctx.headerSize);
    ctx.out.prepare(ctx.shdrOff, ctx.fileSize - ctx.shdrOff);
    fillGaps(ctx);
    writeHeaders(ctx);
  }

  auto copy = [&](Synthetic synthetic, const void *data, size_t size) {
    if (size && synOut(ctx, synthetic))
      memcpy(synAt(ctx, synthetic), data, size);
  };
  copy(SynInterp, ctx.arg.interp.c_str(), ctx.arg.interp.size() + 1);
  writeNotes(ctx);
  writeDynstr(ctx);
  if (const OutSec *shstrtab = synOut(ctx, SynShstrtab); shstrtab && shstrtab->encoded.empty())
    copy(SynShstrtab, ctx.shstrtab.data.data(), ctx.shstrtab.data.size());
  copy(SynVerdef, ctx.verdef.data, ctx.verdef.size);
  copy(SynVerneed, ctx.verneed.data, ctx.verneed.size);
  if (u8 *at = synAt(ctx, SynGnuHash))
    writeGnuHash(ctx, at);
  if (u8 *at = synAt(ctx, SynHash))
    writeArray(ctx, at, ctx.sysvHash.data, ctx.sysvHash.size);
  auto copyWords = [&](Synthetic synthetic, const u64 *words, size_t numWords) {
    if (u8 *at = synAt(ctx, synthetic))
      for (size_t i = 0; i < numWords; ++i)
        writeWord(ctx, at + ctx.arch->elf.word * i, words[i]);
  };
  copyWords(SynRelrDyn, ctx.relr.data, ctx.relr.size);
  copyWords(SynDynamic, (const u64 *)ctx.dynamicEntries.data, 2 * ctx.dynamicEntries.size);
  writeSpecialSymbols(ctx);
  writeGot(ctx);
  writePltSymbols(ctx);
  // On ARM, the words have the addresses of the resolvers even with -z rela, as in lld.
  if (ctx.arg.applyDynamicRelocs || ctx.arch->usesRel)
    for (const Ifunc &ifunc : ctx.ifuncs) {
      const u64 offset = gotPltEntryVA(ctx, ifunc.plt) - synAddr(ctx, SynIgotPlt);
      writeWord(ctx, synAt(ctx, SynIgotPlt) + offset, ifunc.resolver);
    }

  ctx.arch->writePlt(ctx);
  writeRelaPlt(ctx);
}

// Tasks

namespace {
struct Task {
  enum Kind {
    // Input sections of ctx.outs[index] in [begin, end)
    Range,
    // The shards [begin, end) of ctx.mergedSecs[index]
    Shards,
    // Part `begin` of OutSec::encoded of ctx.outs[index]
    Encoded,
    // .eh_frame of the files [begin, end) of ctx.liveObjs
    Eh,
    // [begin, end) of ctx.exidxEntries
    Exidx,
    // The local symbols of the files [begin, end) of ctx.liveObjs
    Locals,
    // ctx.symChunks[index]
    Globals,
    // [begin, end) of ctx.dynSyms
    DynSyms,
    // ctx.dynNames[index]
    DynNames,
    // [begin, end) of ctx.relativeWords
    Relative,
    // Task `index` of the section
    GdbIndex,
    DebugNames
  };
  // About where in the file it writes: the tasks run in this order.
  u64 off;
  Kind kind;
  u32 index;
  u64 begin;
  u64 end;
};
} // namespace

// Whether the output section consists of one section of the linker, for which there are other tasks.
static bool isSynthetic(Ctx &ctx, const OutSec &out) {
  const Vec<RunRef> &runs = ctx.classRuns[out.cls];
  if (runs.size != 1 || runs[0].file != ctx.synFile)
    return false;
  return placedSize(ctx, *ctx.synFile, ctx.synFile->secs[runs[0].first]) == out.size;
}

// Adds the tasks for output sections with input sections or with an index of the linker. only: null for all sections,
// or the one to write
static void addSectionTasks(Ctx &ctx, Vec<Task> &tasks, const OutSec *only) {
  auto isSkipped = [&](const OutSec &out) { return out.type == SHT_NOBITS || (only && only != &out); };
  for (u32 i = 0; i < ctx.outs.size(); ++i) {
    const OutSec &out = ctx.outs[i];
    if (isSkipped(out) || (out.encoded.empty() && isSynthetic(ctx, out)))
      continue;
    if (!out.encoded.empty()) {
      u64 off = out.off;
      for (u32 part = 0; part < out.encoded.size(); ++part) {
        tasks.push({off, Task::Encoded, i, part, 0});
        off += out.encoded[part].size();
      }
      continue;
    }
    // Ranges end at the blocks of the file, which only one thread prepares. An empty section may have a filler.
    u64 begin = 0;
    do {
      const u64 end = alignTo(out.off + begin + 1, blockSize) - out.off;
      const bool isLast = end >= out.size;
      tasks.push({out.off + begin, Task::Range, i, begin, isLast ? ~0ull : end});
      begin = end;
    } while (begin < out.size);
  }

  for (u32 i = 0; i < ctx.mergedSecs.size; ++i) {
    const Merged &merged = *ctx.mergedSecs[i];
    // With -z nosectionheader, it is SHT_NOBITS if it is not allocated.
    const OutSec &out = ctx.outs[ctx.outOfClass[merged.leader->osec]];
    if (isSkipped(out) || !out.encoded.empty())
      continue;
    // Threads wait for each other if they write to the same block for the first time.
    const u32 numShards = std::size(merged.shards);
    u32 end;
    for (u32 begin = 0; begin < numShards; begin = end) {
      u64 size = 0;
      for (end = begin; end < numShards && (end == begin || size + merged.shards[end].size <= blockSize); ++end)
        size += merged.shards[end].size;
      if (size)
        tasks.push({fileOffset(ctx, merged) + merged.shards[begin].off, Task::Shards, i, begin, end});
    }
  }

  // SECTIONS may have placed an index among other sections.
  auto addIndexTasks = [&](Synthetic index, Task::Kind kind, u32 numTasks) {
    const OutSec &out = *synOut(ctx, index);
    if (isSkipped(out) || !out.encoded.empty())
      return;
    const u64 off = out.off + offsetOf(ctx, synSec(ctx, index));
    for (u32 task = 0; task < numTasks; ++task)
      tasks.push({off, kind, task, 0, 0});
  };
  if (synOut(ctx, SynDebugNames))
    addIndexTasks(SynDebugNames, Task::DebugNames, numDebugNamesTasks());
  if (synOut(ctx, SynGdbIndex))
    addIndexTasks(SynGdbIndex, Task::GdbIndex, numGdbIndexTasks(ctx));
}

// Adds a task for each group of files whose sizes add up to the limit. sizeOf: what a file writes to the section at off
static void addFileTasks(Ctx &ctx, Vec<Task> &tasks, Task::Kind kind, u64 off, u64 limit, auto sizeOf) {
  u64 size = 0;
  u32 first = 0;
  for (u32 pos = 0; pos < ctx.liveObjs.size; ++pos) {
    size += sizeOf(*ctx.liveObjs[pos]);
    if (size < limit && pos + 1 < ctx.liveObjs.size)
      continue;
    tasks.push({off, kind, 0, first, pos + 1});
    first = pos + 1;
    off += size;
    size = 0;
  }
}

// Divides what is to be written into tasks, in the order of the file.
constexpr u64 smallTask = 64 << 10;

// Adds the tasks for .symtab and .strtab.
static void addSymtabTasks(Ctx &ctx, Vec<Task> &tasks) {
  if (!synOut(ctx, SynSymtab))
    return;
  const u64 symtabOff = ctx.syn[SynSymtab].off;
  addFileTasks(ctx, tasks, Task::Locals, symtabOff, smallTask,
               [&](const ObjFile &file) { return u64(file.numLocals) * ctx.arch->elf.sym; });
  for (u32 i = 0; i < ctx.symChunks.size; ++i)
    tasks.push({symtabOff + u64(ctx.symChunks[i].global) * ctx.arch->elf.sym, Task::Globals, i, 0, 0});
}

static Vec<Task> makeTasks(Ctx &ctx) {
  Vec<Task> tasks;
  addSectionTasks(ctx, tasks, /*only=*/nullptr);

  if (ctx.syn[SynEhFrame].out >= 0)
    addFileTasks(ctx, tasks, Task::Eh, ctx.syn[SynEhFrame].off, 4 * smallTask, [](const ObjFile &file) {
      u64 size = 0;
      for (const EhSec &eh : file.ehs)
        size += eh.sec->size;
      return size;
    });
  constexpr u32 numExidxEntries = smallTask / 8; // of a task
  for (u32 begin = 0; begin < ctx.exidxEntries.size(); begin += numExidxEntries)
    tasks.push({ctx.syn[SynArmExidx].off + ctx.exidxEntries[begin].off, Task::Exidx, 0, begin,
                std::min<u64>(ctx.exidxEntries.size(), begin + numExidxEntries)});
  addSymtabTasks(ctx, tasks);
  for (u32 begin = 0; begin < ctx.dynSyms.size; begin += symChunkSize)
    tasks.push({ctx.syn[SynDynsym].off + u64(begin) * ctx.arch->elf.sym, Task::DynSyms, 0, begin,
                std::min(ctx.dynSyms.size, begin + symChunkSize)});
  for (u32 i = 0; i < ctx.dynNames.size; ++i)
    if (ctx.dynNames[i].ids.size && synOut(ctx, SynDynstr))
      tasks.push({ctx.syn[SynDynstr].off + ctx.dynNames[i].off, Task::DynNames, i, 0, 0});

  // Without --pack-dyn-relocs=relr, all relative relocations are in .rela.dyn.
  u32 first = 0;
  while (first < ctx.relativeWords.size && ctx.numRelative && !ctx.arg.androidPack) {
    u32 end = first;
    u32 numRelocs = 0;
    while (end < ctx.relativeWords.size && numRelocs < smallTask / sizeof(Rela))
      numRelocs += ctx.relativeWords[end++].rela.size;
    if (numRelocs)
      tasks.push({ctx.syn[SynRelaDyn].off, Task::Relative, 0, first, end});
    first = end;
  }
  std::sort(tasks.begin(), tasks.end(), [](const Task &a, const Task &b) { return a.off < b.off; });
  return tasks;
}

// Writes the BYTE and similar commands of an output section over the gaps that they are in.
static void writeData(Ctx &ctx, const OutSec &out) {
  if (out.type == SHT_NOBITS || !out.encoded.empty())
    return;
  // An expression may add commands.
  for (size_t i = 0; i < out.desc->commands.size(); ++i) {
    const auto *data = getAs<DataCommand>(out.desc->commands[i]);
    if (!data)
      continue;
    ctx.script->dotBase = absoluteBase; // As in lld, `.` has no value here.
    const u64 value = valueOf(ctx, data->expr());
    writeSized(ctx.out.buf + out.off + data->offset, value, data->size, ctx.arch->elf.isBigEndian);
  }
}

// Runs a task of addSectionTasks(), except for those of OutSec::encoded, or of addSymtabTasks().
static void writeContents(Ctx &ctx, const Task &task) {
  switch (task.kind) {
  case Task::Range:
    writeRange(ctx, ctx.outs[task.index], task.begin, task.end);
    break;
  case Task::Shards: {
    const Merged &merged = *ctx.mergedSecs[task.index];
    for (u64 shard = task.begin; shard < task.end; ++shard)
      if (merged.shards[shard].size)
        writeShard(ctx, merged, merged.shards[shard]);
    break;
  }
  case Task::GdbIndex:
    writeGdbIndex(ctx, ctx.out.buf + task.off, task.index);
    break;
  case Task::DebugNames:
    writeDebugNames(ctx, ctx.out.buf + task.off, task.index);
    break;
  case Task::Locals:
    for (u32 pos = task.begin; pos < task.end; ++pos)
      writeLocals(ctx, *ctx.liveObjs[pos]);
    break;
  case Task::Globals:
    writeGlobals(ctx, task.index);
    break;
  default:
    __builtin_unreachable();
  }
}

// --compress-debug-sections and --compress-sections (lld: OutputSection::maybeCompress)

static Compression compressionOf(Ctx &ctx, const OutSec &out) {
  Compression compression{};
  if (!(out.flags & SHF_ALLOC) && out.name.starts_with(".debug_"))
    compression = ctx.arg.debugCompression;
  // The last one that matches wins.
  for (const auto &[glob, value] : ctx.arg.compressSections)
    if (glob.match(out.name))
      compression = value;
  return compression;
}

// Lets what follows write to a zeroed buffer instead of the output file.
static void useBuffer(Ctx &ctx, u64 size) {
  ctx.out.buf = (u8 *)mmap(nullptr, size + 1, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (ctx.out.buf == MAP_FAILED)
    fatal(ctx, "cannot allocate memory to compress sections");
}

// Writes .symtab and .strtab to OutSec::encoded. Each task writes to both.
static void encodeSymtab(Ctx &ctx) {
  OutSec &symtab = *synOut(ctx, SynSymtab);
  OutSec &strtab = *synOut(ctx, SynStrtab);
  if (synOut(ctx, SynSymtabShndx) || !isSynthetic(ctx, symtab) || !isSynthetic(ctx, strtab)) {
    unsupported(ctx, "--compress-sections for " + str(symtab.name));
    return;
  }
  useBuffer(ctx, symtab.size + strtab.size);
  ctx.syn[SynSymtab].off = 0;
  ctx.syn[SynStrtab].off = symtab.size;
  Vec<Task> tasks;
  addSymtabTasks(ctx, tasks);
  parallelFor(ctx, tasks.size, [&](size_t i) { writeContents(ctx, tasks[i]); });
  writeSpecialSymbols(ctx);
  writePltSymbols(ctx);
  reorderLocals(ctx);
  swapSymbols(ctx, SynSymtab);
  symtab.encoded = {{(char *)ctx.out.buf, symtab.size}};
  strtab.encoded = {{(char *)ctx.out.buf + symtab.size, strtab.size}};
  // writeOutput() has nothing more to write to them.
  ctx.syn[SynSymtab].out = -1;
  ctx.syn[SynStrtab].out = -1;
}

// Writes a section without SHF_ALLOC to a buffer at Ctx::out.
static void writeToBuffer(Ctx &ctx, OutSec &out) {
  // addSectionTasks() has no tasks for the other sections of the linker. After an error, the contents do not matter.
  for (int i = 0; i < numSynthetics; ++i)
    if (synOut(ctx, Synthetic(i)) == &out && i != SynDebugNames && i != SynGdbIndex && !ctx.e.count)
      unsupported(ctx, "--compress-sections for " + str(out.name));
  useBuffer(ctx, out.size);
  out.off = 0;
  Vec<Task> tasks;
  addSectionTasks(ctx, tasks, &out);
  parallelFor(ctx, tasks.size, [&](size_t i) { writeContents(ctx, tasks[i]); });
  writeData(ctx, out);
}

void yauld::compressSections(Ctx &ctx) {
  for (OutSec &out : ctx.outs) {
    const Compression compression = compressionOf(ctx, out);
    if (!compression.type)
      continue;
    if (out.flags & SHF_ALLOC) {
      errorOrWarn(ctx,
                  "--compress-sections: section '" + str(out.name) + "' with the SHF_ALLOC flag cannot be compressed");
      continue;
    }
    // lld writes the uncompressed contents over the compressed ones, and past their end.
    if (out.type == SHT_CREL)
      unsupported(ctx, "--compress-sections for " + str(out.name));
    if (&out == synOut(ctx, SynSymtab) || &out == synOut(ctx, SynStrtab))
      encodeSymtab(ctx);
    else if (&out == synOut(ctx, SynShstrtab) && isSynthetic(ctx, out))
      out.encoded = {ctx.shstrtab.data};

    out.align = 1;
    std::vector<string_view> compressed;
    if (out.encoded.empty()) {
      writeToBuffer(ctx, out);
      compressed = compress(ctx, {(char *)ctx.out.buf, out.size}, compression);
      munmap(ctx.out.buf, out.size + 1);
    } else {
      compressed = compress(ctx, out.encoded[0], compression);
    }
    // It stays as it is if compression does not make it smaller.
    if (compressed.empty())
      continue;
    out.encoded = std::move(compressed);
    out.size = 0;
    for (string_view part : out.encoded)
      out.size += part.size();
    out.flags |= SHF_COMPRESSED;
    // The symbol at the end moves.
    if (std::any_of(ctx.linkerSyms.begin(), ctx.linkerSyms.end(),
                    [&](const LinkerSym &sym) { return sym.end && sym.cls == out.cls; }))
      assignValues(ctx);
  }
  reportDiags(ctx);
  phase(ctx, "compress");
}

// If SECTIONS moves the location counter back, a size may be below zero.
static void checkFileSize(Ctx &ctx) {
  auto isTooLarge = [&](const OutSec &out) { return out.type != SHT_NOBITS && out.size > ctx.fileSize; };
  const u64 maxSize = ctx.arch->elf.word == 8 ? INT64_MAX : UINT32_MAX;
  if (ctx.fileSize <= maxSize && std::none_of(ctx.outs.begin(), ctx.outs.end(), isTooLarge))
    return;
  string msg = "output file too large: " + std::to_string(ctx.fileSize) + " bytes\nsection sizes:\n";
  for (const OutSec &out : ctx.outs)
    msg += str(out.name) + " " + std::to_string(out.size) + "\n";
  fatal(ctx, msg);
}

void yauld::writeOutput(Ctx &ctx) {
  checkFileSize(ctx);
  ctx.out.open(ctx, ctx.fileSize);
  if (ctx.thunkFile)
    ctx.thunks->writeContents();
  if (synOut(ctx, SynSymtabShndx))
    ctx.symtabShndx.resize(ctx.numSymtab);
  const Vec<Task> tasks = makeTasks(ctx);
  ctx.fdeEntries = alloc<FdeEntry>(ctx.numFdes);

  // The last one of the tasks for .eh_frame writes .eh_frame_hdr. The first task counts, too: there may be no others.
  atomic<u32> numEhLeft{1};
  for (const Task &task : tasks)
    if (task.kind == Task::Eh)
      numEhLeft.fetch_add(1, relaxed);
  auto finishEhTask = [&] {
    if (numEhLeft.fetch_sub(1) == 1 && synOut(ctx, SynEhFrameHdr))
      writeEhFrameHdr(ctx);
  };

  parallelFor(ctx, tasks.size + 2, [&](size_t i) {
    if (i == 0) {
      finishEhTask();
      writeSmall(ctx);
      return;
    }
    if (i == 1) {
      writeDynRelocs(ctx);
      return;
    }
    const Task &task = tasks[i - 2];
    switch (task.kind) {
    case Task::Range:
    case Task::Shards:
    case Task::GdbIndex:
    case Task::DebugNames:
    case Task::Locals:
    case Task::Globals:
      writeContents(ctx, task);
      break;
    case Task::Encoded: {
      const string_view part = ctx.outs[task.index].encoded[task.begin];
      ctx.out.prepare(task.off, part.size());
      std::copy_n(part.data(), part.size(), ctx.out.buf + task.off); // The part is null after an invalid level.
      break;
    }
    case Task::DynSyms:
      writeDynamicSymbols(ctx, task.begin, task.end);
      break;
    case Task::DynNames:
      writeDynamicNames(ctx, task.index);
      break;
    case Task::Eh:
      for (u32 pos = task.begin; pos < task.end; ++pos)
        writeEhFrame(ctx, pos);
      finishEhTask();
      break;
    case Task::Exidx:
      writeArmExidx(ctx, task.begin, task.end);
      break;
    case Task::Relative:
      for (u32 k = task.begin; k < task.end; ++k)
        writeRelative(ctx, ctx.relativeWords[k]);
      break;
    }
  });

  swapCode(ctx);
  for (const OutSec &out : ctx.outs)
    writeData(ctx, out);
  writeTaggedGlobals(ctx);
  checkErrors(ctx);
  reorderLocals(ctx);
  swapSymbols(ctx, SynSymtab);
  swapSymbols(ctx, SynDynsym);
  if (!ctx.symtabShndx.empty())
    writeArray(ctx, synAt(ctx, SynSymtabShndx), ctx.symtabShndx.data(), ctx.symtabShndx.size());
  phase(ctx, "write");
  if (ctx.arg.buildIdHash) {
    writeBuildId(ctx);
    phase(ctx, "build ID");
  }
  ctx.out.close(ctx);
  phase(ctx, "close");
}
