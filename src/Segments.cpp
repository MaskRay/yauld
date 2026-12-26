//===- Segments.cpp - Segments and file offsets ---------------------------===//

// The order of the output sections, the program headers without PHDRS, and where everything is in the file.

#include "Segments.h"
#include "Arch.h"
#include "Layout.h"
#include "LinkerScript.h"
#include <algorithm>

using namespace yauld;

namespace {
// Bits of OutSec::rank. A section with a higher rank follows. (lld: RankFlags)
enum : u32 {
  RankNoStart = 1 << 27, // without --section-start
  RankNotAlloc = 1 << 26,
  RankLargeExecWrite = 1 << 16,
  RankLargeAlt = 1 << 15,
  RankWrite = 1 << 14,
  RankExecWrite = 1 << 13,
  RankExec = 1 << 12,
  RankRodata = 1 << 11,
  RankLargeExec = 1 << 10,
  RankLarge = 1 << 9,
  RankNotRelro = 1 << 8,
  RankNotTls = 1 << 7,
  RankBss = 1 << 6
};
} // namespace

static bool isAlloc(const OutSec &out) { return out.flags & SHF_ALLOC; }

// Whether the section takes no space in a PT_LOAD segment: .tbss
static bool isTbss(const OutSec &out) { return out.flags & SHF_TLS && out.type == SHT_NOBITS; }

const u64 *yauld::startOption(Ctx &ctx, string_view name) {
  // The last one counts.
  const u64 *start = nullptr;
  for (const auto &[section, va] : ctx.arg.sectionStarts)
    if (section == name)
      start = &va;
  return start;
}

// lld: isRelroSection
bool yauld::isRelro(Ctx &ctx, const OutSec &out) {
  static constexpr string_view names[] = {
      ".data.rel.ro", ".bss.rel.ro",    ".jcr", ".eh_frame", ".fini_array",
      ".init_array",  ".preinit_array", ".toc", ".ctors",    ".dtors",
  };
  if (!ctx.arg.zRelro)
    return false;
  if (out.relro)
    return true;
  if (!isAlloc(out) || !(out.flags & SHF_WRITE))
    return false;
  if (out.flags & SHF_TLS)
    return true;
  if (out.type == SHT_INIT_ARRAY || out.type == SHT_FINI_ARRAY || out.type == SHT_PREINIT_ARRAY)
    return true;

  auto has = [&](Synthetic syn) { return synSec(ctx, syn).type && synSec(ctx, syn).osec == out.cls; };
  if (has(SynGot) || has(SynDynamic) || has(SynRelroPadding))
    return true;
  // With lazy binding, .got.plt is written later.
  if (has(SynGotPlt) && ctx.arg.zNow)
    return true;
  if (std::find(std::begin(names), std::end(names), out.name) != std::end(names))
    return true;
  if (ctx.osabi == ELFOSABI_OPENBSD && out.name == ".openbsd.randomdata")
    return true;
  return ctx.arg.zKeepDataPrefix && (out.name == ".data.rel.ro.hot" || out.name == ".data.rel.ro.unlikely");
}

// lld: getSectionRank. Large sections are away from the small ones, after .bss by default.
u32 yauld::rankOf(Ctx &ctx, OutSec &out) {
  if (out.startVA)
    return 0;
  if (!isAlloc(out))
    return RankNoStart | RankNotAlloc;

  const bool isExec = out.flags & SHF_EXECINSTR;
  const bool isWritable = out.flags & SHF_WRITE;
  const bool isLarge = out.flags & SHF_X86_64_LARGE;
  const bool largeAfterBss = ctx.arg.zLrodataAfterBss;
  u32 rank = RankNoStart;
  if (isExec) {
    if (isLarge) {
      rank |= isWritable ? RankLargeExecWrite : RankLargeExec;
      if (largeAfterBss)
        rank |= RankLargeAlt;
    } else {
      rank |= isWritable ? RankExecWrite : RankExec;
    }
  } else if (isWritable) {
    rank |= RankWrite;
    if (!(out.flags & SHF_TLS))
      rank |= RankNotTls;
    if (isRelro(ctx, out))
      out.relro = true;
    else
      rank |= RankNotRelro;
    if (isLarge)
      rank |= largeAfterBss ? RankLargeAlt : RankLarge;
  } else {
    // Sections that the loader reads come first.
    if (out.name == ".interp")
      rank |= 1;
    else if (out.type == SHT_NOTE)
      rank |= 2;
    else if (out.type != SHT_PROGBITS)
      rank |= 3;
    else
      rank |= RankRodata;
    if (isLarge && largeAfterBss)
      rank |= RankLargeAlt;
    else if (!isLarge && !largeAfterBss)
      rank |= RankLarge;
  }
  if (out.type == SHT_NOBITS)
    rank |= RankBss;
  // .sdata and .sbss are next to each other, so that more of them is near the global pointer.
  if (ctx.arch->machine == EM_RISCV && (out.name == ".sdata" || (out.type == SHT_NOBITS && out.name != ".sbss")))
    rank |= 1;
  return rank;
}

bool yauld::precedes(const OutSec &a, const OutSec &b) {
  if (a.rank != b.rank)
    return a.rank < b.rank;
  return a.startVA && *a.startVA < *b.startVA;
}

// Program headers

u32 yauld::phdrFlags(const OutSec &out) {
  u32 flags = out.flags & SHF_AARCH64_PURECODE ? 0 : PF_R;
  if (out.flags & SHF_WRITE)
    flags |= PF_W;
  if (out.flags & SHF_EXECINSTR)
    flags |= PF_X;
  return flags;
}

void yauld::extend(Ctx &ctx, OutPhdr &phdr, int out) {
  if (phdr.first == OutPhdr::Empty)
    phdr.first = out;
  phdr.last = out;
  phdr.align = std::max<u64>(phdr.align, ctx.outs[out].align);
}

namespace {
// lld: Writer::createPhdrs
class PhdrCreator {
public:
  PhdrCreator(Ctx &ctx) : ctx(ctx), config(ctx.arg), numOuts(ctx.outs.size()) {}
  void run();

private:
  // first: also the last section, if it is not one of the headers
  OutPhdr &add(u32 type, u32 flags, int first = OutPhdr::Empty) {
    return ctx.phdrs.emplace_back(OutPhdr{type, flags, type == PT_LOAD ? ctx.maxPageSize : 1, first, first});
  }
  // Adds a segment that consists of one output section. out: its index, or -1
  void addSingle(u32 type, int out) {
    if (out >= 0)
      extend(ctx, add(type, phdrFlags(ctx.outs[out])), out);
  }
  void addNamed(u32 type, string_view name) {
    const auto it = std::find_if(ctx.outs.begin(), ctx.outs.end(), [&](auto &out) { return out.name == name; });
    addSingle(type, it == ctx.outs.end() ? -1 : it - ctx.outs.begin());
  }
  u32 loadFlags(const OutSec &out) const {
    if (config.omagic)
      return PF_R | PF_W | PF_X;
    const u32 flags = phdrFlags(out);
    return config.executeOnly && flags & PF_X ? flags & ~PF_R : flags;
  }
  static bool needsLoad(const OutSec &out) { return isAlloc(out) && !isTbss(out); }
  void addHeaders();
  void findRelros();
  bool startsLoad(int out, u32 flags) const;
  void addLoads();
  void addTls();
  void addNotes();

  Ctx &ctx;
  const Config &config;
  const int numOuts;
  int load = -1;     // index of the last PT_LOAD segment
  u32 loadPerms = 0; // PF_* of its first section
  std::vector<OutPhdr> relros;
  std::vector<bool> followsRelro; // by output section
};
} // namespace

void PhdrCreator::addHeaders() {
  add(PT_PHDR, PF_R, OutPhdr::ProgramHeaders).align = ctx.arch->elf.word;
  // .interp may come from an input section, as in libc.so.6.
  int interp = numOuts - 1;
  while (interp >= 0 && ctx.outs[interp].name != ".interp")
    --interp;
  addSingle(PT_INTERP, interp);

  load = ctx.phdrs.size();
  loadPerms = PF_R;
  add(PT_LOAD, loadPerms, OutPhdr::FileHeader).last = OutPhdr::ProgramHeaders;
}

// There is one segment for each run of RELRO sections.
void PhdrCreator::findRelros() {
  followsRelro.resize(numOuts);
  bool inRelro = false;
  for (int i = 0; i < numOuts; ++i) {
    if (!needsLoad(ctx.outs[i]))
      continue;
    if (!isRelro(ctx, ctx.outs[i])) {
      followsRelro[i] = inRelro;
      inRelro = false;
      continue;
    }
    if (!inRelro)
      relros.push_back({PT_GNU_RELRO, PF_R, 1, i, i});
    relros.back().last = i;
    inRelro = true;
  }
}

// Returns whether the section cannot be in the last PT_LOAD segment.
bool PhdrCreator::startsLoad(int out, u32 flags) const {
  if (load < 0 || followsRelro[out])
    return true;
  u32 incompatible = flags ^ loadPerms;
  // Without the segment for read-only data, it may be executable. By default, code that is not readable has no segment.
  if (!(flags & PF_W)) {
    if (!config.roSegment)
      incompatible &= ~PF_X;
    if (!config.xoSegment)
      incompatible &= ~PF_R;
  }
  if (incompatible)
    return true;

  const OutPhdr &phdr = ctx.phdrs[load];
  const OutSec &sec = ctx.outs[out];
  // SECTIONS has no space for the alignment of another segment after SHT_NOBITS.
  if (!ctx.script->hasSections && phdr.last >= 0 && ctx.outs[phdr.last].type == SHT_NOBITS && sec.type != SHT_NOBITS)
    return true;

  // The distance between the load address and the address is the same in the whole segment.
  const OutputDesc *first = phdr.first >= 0 ? ctx.outs[phdr.first].desc : nullptr;
  const MemoryRegion *region = first ? first->region : nullptr;
  const MemoryRegion *lmaRegion = first ? first->lmaRegion : nullptr;
  if (sec.desc->region != region)
    return true;
  return phdr.last >= 0 && (sec.desc->lma || sec.desc->lmaRegion != lmaRegion);
}

// Creates the PT_LOAD segments. Each has consecutive output sections.
void PhdrCreator::addLoads() {
  for (int i = 0; i < numOuts; ++i) {
    OutSec &out = ctx.outs[i];
    if (!needsLoad(out))
      continue;
    const u32 flags = loadFlags(out);
    if (startsLoad(i, flags)) {
      load = ctx.phdrs.size();
      loadPerms = flags;
      add(PT_LOAD, flags);
    }
    ctx.phdrs[load].flags |= flags;
    extend(ctx, ctx.phdrs[load], i);
    out.load = load;
  }
}

void PhdrCreator::addTls() {
  OutPhdr tls{PT_TLS, PF_R, 1, OutPhdr::Empty, OutPhdr::Empty};
  for (int i = 0; i < numOuts; ++i)
    if (ctx.outs[i].flags & SHF_TLS)
      extend(ctx, tls, i);
  if (tls.first != OutPhdr::Empty)
    ctx.phdrs.push_back(tls);
}

// Consecutive SHT_NOTE sections are in one segment if they have the same alignment.
void PhdrCreator::addNotes() {
  int note = -1; // index of the segment of the previous section
  for (int i = 0; i < numOuts; ++i) {
    const OutSec &out = ctx.outs[i];
    if (out.type != SHT_NOTE || !isAlloc(out)) {
      note = -1;
      continue;
    }
    if (note < 0 || ctx.outs[ctx.phdrs[note].last].align != out.align || out.desc->lma) {
      note = ctx.phdrs.size();
      add(PT_NOTE, PF_R);
    }
    extend(ctx, ctx.phdrs[note], i);
  }
}

void PhdrCreator::run() {
  if (!config.nmagic && !config.omagic)
    addHeaders();
  findRelros();
  addLoads();
  addTls();
  addSingle(PT_DYNAMIC, ctx.syn[SynDynamic].out);
  ctx.phdrs.insert(ctx.phdrs.end(), relros.begin(), relros.end());
  addSingle(PT_GNU_EH_FRAME, ctx.syn[SynEhFrameHdr].out);
  if (ctx.osabi == ELFOSABI_OPENBSD) {
    addNamed(PT_OPENBSD_MUTABLE, ".openbsd.mutable");
    addNamed(PT_OPENBSD_RANDOMIZE, ".openbsd.randomdata");
    addNamed(PT_OPENBSD_SYSCALLS, ".openbsd.syscalls");
  }
  if (config.gnuStack != Config::NoGnuStack) {
    const u32 exec = config.gnuStack == Config::ExecStack ? PF_X : 0;
    add(PT_GNU_STACK, PF_R | PF_W | exec).align = 0;
  }
  if (config.zNoBtCfi)
    add(PT_OPENBSD_NOBTCFI, PF_X).align = 0;
  if (config.zWxneeded)
    add(PT_OPENBSD_WXNEEDED, PF_X).align = 0;
  addNamed(PT_GNU_PROPERTY, ".note.gnu.property");
  addNotes();
}

void yauld::createPhdrs(Ctx &ctx) { PhdrCreator(ctx).run(); }

// lld: Writer::addPhdrForSection
void yauld::addPhdrForType(Ctx &ctx, u32 sectionType, u32 type) {
  const auto it =
      std::find_if(ctx.outs.begin(), ctx.outs.end(), [&](const OutSec &out) { return out.type == sectionType; });
  if (it == ctx.outs.end())
    return;
  OutPhdr &phdr = ctx.phdrs.emplace_back(OutPhdr{type, PF_R, 1, OutPhdr::Empty, OutPhdr::Empty});
  extend(ctx, phdr, it - ctx.outs.begin());
}

// lld: Writer::fixSectionAlignments. Where the segments may share a page of the file, the address skips a page instead
// of the file having a hole.
u64 yauld::loadStart(Ctx &ctx, const OutPhdr &load, u64 dot) {
  const OutPhdr *previous = nullptr;
  const OutPhdr *tls = nullptr;
  for (const OutPhdr &phdr : ctx.phdrs) {
    if (phdr.type == PT_TLS)
      tls = &phdr;
    else if (phdr.type == PT_LOAD && &phdr < &load && phdr.first != OutPhdr::Empty)
      previous = &phdr;
  }

  const u64 page = ctx.maxPageSize;
  const u64 nextPage = alignTo(dot, page);
  if (ctx.arg.separate == Config::SeparateLoadable)
    return nextPage;
  const bool changesExec = previous && (previous->flags ^ load.flags) & PF_X;
  if (ctx.arg.separate == Config::SeparateCode && changesExec)
    return nextPage;
  u64 offInPage = dot % page;
  if (tls && tls->first == load.first)
    offInPage = alignTo(offInPage, tls->align);
  return nextPage + offInPage;
}

void yauld::removeEmptyLoads(Ctx &ctx) {
  auto isEmpty = [&](const OutPhdr &phdr) {
    if (phdr.first == OutPhdr::Removed)
      return true;
    if (phdr.type != PT_LOAD)
      return false;
    if (phdr.first < 0)
      return phdr.first == OutPhdr::Empty;
    const OutSec &last = ctx.outs[phdr.last];
    return last.addr + last.size == ctx.outs[phdr.first].addr;
  };

  std::vector<int> newIndex; // by old index
  int numKept = 0;
  for (const OutPhdr &phdr : ctx.phdrs) {
    if (isEmpty(phdr)) {
      newIndex.push_back(-1);
      continue;
    }
    newIndex.push_back(numKept);
    ctx.phdrs[numKept++] = phdr;
  }
  ctx.phdrs.resize(numKept);
  for (OutSec &out : ctx.outs)
    if (out.load >= 0)
      out.load = newIndex[out.load];
}

// File offsets

static string rangeToString(u64 start, u64 size) {
  char buf[60];
  snprintf(buf, sizeof buf, "[0x%lX, 0x%lX]", start, start + size - 1);
  return buf;
}

// Returns the end of the sections with SHF_ALLOC. (lld: computeFileOffset)
static u64 placeAllocSections(Ctx &ctx) {
  int firstTls = -1;
  int lastExec = -1; // the last section of the last executable segment
  for (const OutPhdr &phdr : ctx.phdrs) {
    if (phdr.type == PT_TLS)
      firstTls = phdr.first;
    else if (phdr.type == PT_LOAD && phdr.flags & PF_X)
      lastExec = phdr.last;
  }

  u64 off = ctx.headerSize;
  int nobitsLoad = -1; // the last segment with an SHT_NOBITS section
  for (int i = 0; i < int(ctx.outs.size()); ++i) {
    OutSec &out = ctx.outs[i];
    if (!isAlloc(out))
      continue;
    const bool isNobits = out.type == SHT_NOBITS;
    const OutPhdr *load = out.load >= 0 ? &ctx.phdrs[out.load] : nullptr;
    if (load && load->first == i) {
      // The offset is congruent to the address modulo the page size.
      off += (out.addr - off) & (load->align - 1);
    } else if (isNobits && i != firstTls) {
      // It stays where the previous section ends.
    } else if (!load) {
      off = alignTo(off, out.align);
    } else if (out.size == 0 && out.load == nobitsLoad) {
      // The same
    } else if (load->first < 0) {
      off = out.addr - ctx.imageBase;
    } else {
      const OutSec &first = ctx.outs[load->first];
      off = first.off + out.addr - first.addr;
    }

    out.off = off;
    if (!isNobits)
      off += out.size;
    else if (load)
      nobitsLoad = out.load;
    // What follows is not to be mapped with the code.
    if (ctx.arg.separate != Config::NoSeparate && i == lastExec)
      off = alignTo(off, ctx.maxPageSize);
  }
  return off;
}

// Places the sections by their load addresses, for --oformat=binary. (lld: Writer::assignFileOffsetsBinary)
static void assignBinaryOffsets(Ctx &ctx) {
  auto isPlaced = [](const OutSec &out) { return isAlloc(out) && out.type != SHT_NOBITS && out.size; };
  u64 start = UINT64_MAX;
  for (const OutSec &out : ctx.outs)
    if (isPlaced(out))
      start = std::min(start, loadAddress(ctx, out));
  ctx.fileSize = 0;
  for (OutSec &out : ctx.outs) {
    if (!isPlaced(out))
      continue;
    out.off = loadAddress(ctx, out) - start;
    ctx.fileSize = std::max(ctx.fileSize, out.off + out.size);
  }
}

static void assignElfOffsets(Ctx &ctx) {
  u64 off = placeAllocSections(ctx);
  u32 numHeaders = 1;
  for (OutSec &out : ctx.outs) {
    if (isAlloc(out)) {
      ++numHeaders;
    } else if (ctx.arg.sectionHeader) {
      ++numHeaders;
      out.off = alignTo(off, out.align);
      off = out.off + out.size;
    }
  }
  // As in lld, there is space for the section headers even with -z nosectionheader.
  ctx.shdrOff = alignTo(off, ctx.arch->elf.word);
  ctx.fileSize = ctx.shdrOff + u64(numHeaders) * ctx.arch->elf.shdr;

  // The location counter of SECTIONS may have gone back.
  for (const OutSec &out : ctx.outs) {
    if (out.type == SHT_NOBITS)
      continue;
    if (out.off > ctx.fileSize || out.off + out.size > ctx.fileSize)
      error(ctx, "unable to place section " + str(out.name) + " at file offset " + rangeToString(out.off, out.size) +
                     "; check your linker script for overflows");
  }
}

void yauld::assignFileOffsets(Ctx &ctx) {
  if (ctx.arg.oformatBinary)
    assignBinaryOffsets(ctx);
  else
    assignElfOffsets(ctx);
  for (int i = 0; i < numSynthetics; ++i) {
    SynPlace &place = ctx.syn[i];
    if (place.out >= 0)
      place.off = ctx.outs[place.out].off + ctx.synFile->secOff[firstSec + i];
  }
}

void yauld::dropUnallocated(Ctx &ctx) {
  for (SynPlace &place : ctx.syn)
    if (place.out >= 0 && !isAlloc(ctx.outs[place.out]))
      place.out = -1;
  for (OutSec &out : ctx.outs)
    if (!isAlloc(out))
      out.type = SHT_NOBITS;
}

// Checks of the result

namespace {
// The start of an output section in the file or in memory
struct SectionStart {
  u64 start;
  const OutSec *out;
};
} // namespace

// Reports neighbors that overlap, and returns whether there are any. what: which kind of address `sections` has (lld:
// checkOverlap)
static bool checkOverlap(Ctx &ctx, const char *what, std::vector<SectionStart> &sections, bool isVirtual) {
  std::sort(sections.begin(), sections.end(),
            [](const SectionStart &a, const SectionStart &b) { return a.start < b.start; });
  bool isFound = false;
  for (size_t i = 1; i < sections.size(); ++i) {
    const auto [start, a] = sections[i - 1];
    const auto [nextStart, b] = sections[i];
    if (nextStart >= start + a->size)
      continue;
    // The sections of an OVERLAY have the same address.
    if (isVirtual && a->desc->inOverlay && b->desc->inOverlay)
      continue;
    isFound = true;
    if (!ctx.arg.checkSections)
      break;
    const string aName = str(a->name);
    const string bName = str(b->name);
    errorOrWarn(ctx, "section " + aName + " " + what + " range overlaps with " + bName + "\n>>> " + aName +
                         " range is " + rangeToString(start, a->size) + "\n>>> " + bName + " range is " +
                         rangeToString(nextStart, b->size));
  }
  return isFound;
}

// lld: Writer::checkSections
void yauld::checkSections(Ctx &ctx) {
  const bool is64 = ctx.arch->elf.word == 8;
  auto exceeds = [&](const OutSec &out) {
    const u64 end = out.addr + out.size;
    return end < out.addr || (!is64 && end > 1ull << 32);
  };
  for (const OutSec &out : ctx.outs)
    if (ctx.arg.checkSections && isAlloc(out) && exceeds(out))
      errorOrWarn(ctx, "section " + str(out.name) + " at " + hex(out.addr) + " of size " + hex(out.size) +
                           " exceeds available address space");

  std::vector<SectionStart> files;
  std::vector<SectionStart> addresses;
  std::vector<SectionStart> loadAddresses;
  for (const OutSec &out : ctx.outs) {
    if (!out.size)
      continue;
    const bool isNobits = out.type == SHT_NOBITS;
    if (!isNobits && (isAlloc(out) || !ctx.arg.oformatBinary))
      files.push_back({out.off, &out});
    if (!isAlloc(out) || out.flags & SHF_TLS)
      continue;
    addresses.push_back({out.addr, &out});
    if (!isNobits)
      loadAddresses.push_back({loadAddress(ctx, out), &out});
  }
  const bool overlapsInFile = checkOverlap(ctx, "file", files, /*isVirtual=*/false);
  if (ctx.arg.checkSections && !ctx.arg.relocatable) {
    checkOverlap(ctx, "virtual address", addresses, /*isVirtual=*/true);
    checkOverlap(ctx, "load address", loadAddresses, /*isVirtual=*/false);
  }
  // The contents would depend on the order in which ld.lld writes the sections.
  if (overlapsInFile && !ctx.e.count)
    unsupported(ctx, "writing output sections that overlap in the file");
}

void yauld::checkSupported(Ctx &ctx) {
  for (const OutSec &out : ctx.outs) {
    if (!isAlloc(out))
      continue;
    const u64 outEnd = out.addr + out.size;
    if (addressOf(out.addr) != out.addr || addressOf(outEnd) != outEnd || outEnd < out.addr)
      unsupported(ctx, "the address " + hex(out.addr) + " of " + str(out.name));
  }
}
