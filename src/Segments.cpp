//===- Segments.cpp - Segments and file offsets -------------------------===//

// The order of output sections, program headers without PHDRS, and where everything is in the file.

#include "Layout.h"
#include "LinkerScript.h"
#include <algorithm>
#include <utility>

using namespace yauld;

namespace {
enum : u32 {
  RankNoStart = 1 << 27,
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

const u64 *yauld::startOption(Ctx &ctx, string_view name) {
  const u64 *start = nullptr; // the last one wins
  for (auto &[section, va] : ctx.arg.sectionStarts)
    if (section == name)
      start = &va;
  return start;
}

bool yauld::isRelro(Ctx &ctx, const OutSec &o) {
  if (!ctx.arg.zRelro)
    return false;
  if (o.relro)
    return true;
  if ((o.flags & (SHF_ALLOC | SHF_WRITE)) != (SHF_ALLOC | SHF_WRITE))
    return false;
  if (o.flags & SHF_TLS || o.type == SHT_INIT_ARRAY || o.type == SHT_FINI_ARRAY || o.type == SHT_PREINIT_ARRAY)
    return true;
  for (Synthetic s : {SynGot, SynDynamic, SynRelroPadding, SynGotPlt})
    if (synSec(ctx, s).type && synSec(ctx, s).osec == o.cls && (s != SynGotPlt || ctx.arg.zNow))
      return true;
  for (const char *s : {".data.rel.ro", ".bss.rel.ro", ".jcr", ".eh_frame", ".fini_array", ".init_array",
                        ".preinit_array", ".toc", ".ctors", ".dtors"})
    if (o.name == s)
      return true;
  return ctx.arg.zKeepDataPrefix && (o.name == ".data.rel.ro.hot" || o.name == ".data.rel.ro.unlikely");
}

// Large sections are away from the small ones, after .bss by default.
u32 yauld::rankOf(Ctx &ctx, OutSec &o) {
  if (o.startVA)
    return 0;
  if (!(o.flags & SHF_ALLOC))
    return RankNoStart | RankNotAlloc;
  bool exec = o.flags & SHF_EXECINSTR, write = o.flags & SHF_WRITE, large = o.flags & shfLarge,
       afterBss = ctx.arg.zLrodataAfterBss;
  u32 rank = RankNoStart;
  if (!write && !exec) {
    rank |= o.name == ".interp" ? 1 : o.type == SHT_NOTE ? 2 : o.type != SHT_PROGBITS ? 3 : RankRodata;
    if (large == afterBss)
      rank |= large ? RankLargeAlt : RankLarge;
  } else if (exec) {
    rank |= !large ? (write ? RankExecWrite : RankExec)
                   : (write ? RankLargeExecWrite : RankLargeExec) | (afterBss ? RankLargeAlt : 0);
  } else {
    const bool relro = isRelro(ctx, o);
    o.relro |= relro;
    rank |= RankWrite | (o.flags & SHF_TLS ? 0 : RankNotTls) | (relro ? 0 : RankNotRelro);
    if (large)
      rank |= afterBss ? RankLargeAlt : RankLarge;
  }
  return rank | (o.type == SHT_NOBITS ? RankBss : 0);
}

bool yauld::precedes(const OutSec &a, const OutSec &b) {
  return a.rank != b.rank ? a.rank < b.rank : a.startVA && *a.startVA < *b.startVA;
}

u32 yauld::phdrFlags(const OutSec &o) {
  return PF_R | (o.flags & SHF_WRITE ? PF_W : 0) | (o.flags & SHF_EXECINSTR ? PF_X : 0);
}

void yauld::extend(Ctx &ctx, OutPhdr &p, int out) {
  if (p.first == -3)
    p.first = out;
  p.last = out;
  p.align = std::max<u64>(p.align, ctx.outs[out].align);
}

void yauld::createPhdrs(Ctx &ctx) {
  const Config &c = ctx.arg;
  const int n = ctx.outs.size();
  auto add = [&](u32 type, u32 flags, int first = -3) -> OutPhdr & {
    return ctx.phdrs.emplace_back(OutPhdr{type, flags, type == PT_LOAD ? ctx.maxPageSize : 1, first, first});
  };
  auto single = [&](u32 type, int i) {
    if (i >= 0)
      extend(ctx, add(type, phdrFlags(ctx.outs[i])), i);
  };
  auto needsLoad = [](const OutSec &o) { return o.flags & SHF_ALLOC && !(o.flags & SHF_TLS && o.type == SHT_NOBITS); };

  u32 flags = c.omagic ? PF_R | PF_W | PF_X : PF_R;
  int load = -1;
  if (!c.nmagic && !c.omagic) {
    add(PT_PHDR, PF_R, -2).align = 8;
    int interp = n - 1; // may be of input sections, as in libc.so.6
    while (interp >= 0 && ctx.outs[interp].name != ".interp")
      --interp;
    single(PT_INTERP, interp);
    load = ctx.phdrs.size();
    add(PT_LOAD, flags, -1).last = -2;
  }

  std::vector<OutPhdr> relros; // one for each run of RELRO sections
  std::vector<bool> followsRelro(n);
  bool inRelro = false;
  for (int i = 0; i < n; ++i) {
    if (!needsLoad(ctx.outs[i]))
      continue;
    if (isRelro(ctx, ctx.outs[i])) {
      if (!inRelro)
        relros.push_back({PT_GNU_RELRO, PF_R, 1, i, i});
      relros.back().last = i;
      inRelro = true;
    } else
      followsRelro[i] = std::exchange(inRelro, false);
  }

  for (int i = 0; i < n; ++i) {
    OutSec &o = ctx.outs[i];
    if (!needsLoad(o))
      continue;
    u32 f = c.omagic ? PF_R | PF_W | PF_X : phdrFlags(o), incompatible = f ^ flags;
    if (!c.roSegment && !(f & PF_W))
      incompatible &= ~PF_X;
    const int first = load < 0 ? -1 : ctx.phdrs[load].first, last = load < 0 ? -1 : ctx.phdrs[load].last;
    // SECTIONS has no space for the alignment of another segment after SHT_NOBITS.
    bool isSeparate =
        !ctx.script->hasSections && last >= 0 && ctx.outs[last].type == SHT_NOBITS && o.type != SHT_NOBITS;
    const OutputDesc *d = o.desc, *p = first >= 0 ? ctx.outs[first].desc : nullptr;
    isSeparate |= d->region != (p ? p->region : nullptr) ||
                  (last >= 0 && (d->lma || d->lmaRegion != (p ? p->lmaRegion : nullptr)));
    if (load < 0 || incompatible || followsRelro[i] || isSeparate) {
      load = ctx.phdrs.size();
      add(PT_LOAD, flags = f);
    }
    ctx.phdrs[load].flags |= f;
    extend(ctx, ctx.phdrs[load], i);
    o.load = load;
  }

  OutPhdr tls{PT_TLS, PF_R, 1, -3, -3};
  for (int i = 0; i < n; ++i)
    if (ctx.outs[i].flags & SHF_TLS)
      extend(ctx, tls, i);
  if (tls.first != -3)
    ctx.phdrs.push_back(tls);
  single(PT_DYNAMIC, ctx.syn[SynDynamic].out);
  ctx.phdrs.insert(ctx.phdrs.end(), relros.begin(), relros.end());
  single(PT_GNU_EH_FRAME, ctx.syn[SynEhFrameHdr].out);
  if (c.gnuStack != Config::NoGnuStack)
    add(PT_GNU_STACK, PF_R | PF_W | (c.gnuStack == Config::ExecStack ? PF_X : 0)).align = 0;
  single(PT_GNU_PROPERTY, ctx.syn[SynGnuProperty].out);
  int note = -1;
  for (int i = 0; i < n; ++i) {
    if (ctx.outs[i].type != SHT_NOTE || !(ctx.outs[i].flags & SHF_ALLOC)) {
      note = -1;
      continue;
    }
    if (note < 0 || ctx.outs[ctx.phdrs[note].last].align != ctx.outs[i].align || ctx.outs[i].desc->lma) {
      note = ctx.phdrs.size();
      add(PT_NOTE, PF_R);
    }
    extend(ctx, ctx.phdrs[note], i);
  }
}

// lld: Writer::fixSectionAlignments. The address of the first section of a segment. Where the segments may share a
// page of the file, the address skips a page instead of the file having a hole.
u64 yauld::loadStart(Ctx &ctx, const OutPhdr &load, u64 dot) {
  const u64 page = ctx.maxPageSize;
  const Config &c = ctx.arg;
  const OutPhdr *previous = nullptr, *tls = nullptr;
  for (const OutPhdr &p : ctx.phdrs)
    if (p.type == PT_TLS)
      tls = &p;
    else if (p.type == PT_LOAD && &p < &load && p.first != -3)
      previous = &p;
  if (c.separate == Config::SeparateLoadable ||
      (c.separate == Config::SeparateCode && previous && (previous->flags ^ load.flags) & PF_X))
    return alignTo(dot, page);
  return alignTo(dot, page) + (tls && tls->first == load.first ? alignTo(dot % page, tls->align) : dot % page);
}

static string rangeToString(u64 start, u64 size) {
  char buf[60];
  snprintf(buf, sizeof buf, "[0x%lX, 0x%lX]", start, start + size - 1);
  return buf;
}

// The addresses and the size of PT_PHDR keep the space for the program headers.
void yauld::removeEmptyLoads(Ctx &ctx) {
  std::vector<int> index;
  int kept = 0;
  for (OutPhdr &p : ctx.phdrs) {
    const OutSec &last = ctx.outs[std::max(p.last, 0)];
    bool empty =
        p.first == -4 ||
        (p.type == PT_LOAD && (p.first == -3 || (p.first >= 0 && last.addr + last.size == ctx.outs[p.first].addr)));
    index.push_back(empty ? -1 : kept);
    if (!empty)
      ctx.phdrs[kept++] = p;
  }
  ctx.phdrs.resize(kept);
  for (OutSec &o : ctx.outs)
    o.load = o.load < 0 ? -1 : index[o.load];
}

void yauld::assignFileOffsets(Ctx &ctx) {
  u64 off = ctx.headerSize;
  int tls = -1, nobitsLoad = -1, lastExec = -1; // lastExec: the last section of the last executable segment
  for (OutPhdr &p : ctx.phdrs)
    if (p.type == PT_TLS)
      tls = p.first;
    else if (p.type == PT_LOAD && p.flags & PF_X)
      lastExec = p.last;
  for (int i = 0; i < int(ctx.outs.size()); ++i) {
    OutSec &o = ctx.outs[i];
    if (!(o.flags & SHF_ALLOC))
      continue;
    const OutPhdr *l = o.load >= 0 ? &ctx.phdrs[o.load] : nullptr;
    if (l && l->first == i)
      off += (o.addr - off) & (l->align - 1);
    else if (o.type == SHT_NOBITS && i != tls)
      ;
    else if (!l)
      off = alignTo(off, o.align);
    else if (o.size == 0 && o.load == nobitsLoad)
      ;
    else if (l->first < 0)
      off = o.addr - ctx.imageBase;
    else
      off = ctx.outs[l->first].off + o.addr - ctx.outs[l->first].addr;
    o.off = off;
    if (o.type != SHT_NOBITS)
      off += o.size;
    else if (l)
      nobitsLoad = o.load;
    // What follows is not to be mapped with the code.
    if (ctx.arg.separate != Config::NoSeparate && i == lastExec)
      off = alignTo(off, ctx.maxPageSize);
  }
  u32 num = 1;
  for (OutSec &o : ctx.outs) // the others
    if (o.flags & SHF_ALLOC)
      ++num;
    else if (ctx.arg.sectionHeader) {
      ++num;
      o.off = alignTo(off, o.align);
      off = o.off + o.size;
    }
  for (int s = 0; s < numSynthetics; ++s)
    if (SynPlace &p = ctx.syn[s]; p.out >= 0)
      p.off = ctx.outs[p.out].off + ctx.synFile->secOff[firstSec + s];
  ctx.shdrOff = alignTo(off, 8);
  ctx.fileSize = ctx.shdrOff + num * sizeof(Shdr); // as in lld also with -z nosectionheader
  // The location counter of SECTIONS may have gone back.
  for (const OutSec &o : ctx.outs)
    if (o.type != SHT_NOBITS && (o.off > ctx.fileSize || o.off + o.size > ctx.fileSize))
      error(ctx, "unable to place section " + str(o.name) + " at file offset " + rangeToString(o.off, o.size) +
                     "; check your linker script for overflows");
}

// lld: Writer::checkSections
void yauld::checkSections(Ctx &ctx) {
  auto check = [&](const char *what, auto startOf, bool isFile, bool nobits) {
    std::vector<std::pair<u64, const OutSec *>> v;
    for (const OutSec &o : ctx.outs)
      if (o.size && (nobits || o.type != SHT_NOBITS) && (isFile || (o.flags & SHF_ALLOC && !(o.flags & SHF_TLS))))
        v.push_back({startOf(o), &o});
    std::sort(v.begin(), v.end(), [&](auto &a, auto &b) { return a.first < b.first; });
    for (size_t i = 1; i < v.size(); ++i) {
      auto [start, a] = v[i - 1];
      auto [next, b] = v[i];
      if (next < start + a->size && !(nobits && a->desc->inOverlay && b->desc->inOverlay))
        errorOrWarn(ctx, "section " + str(a->name) + " " + what + " range overlaps with " + str(b->name) + "\n>>> " +
                             str(a->name) + " range is " + rangeToString(start, a->size) + "\n>>> " + str(b->name) +
                             " range is " + rangeToString(next, b->size));
    }
  };
  for (const OutSec &o : ctx.outs)
    if (o.flags & SHF_ALLOC && o.addr + o.size < o.addr)
      errorOrWarn(ctx, "section " + str(o.name) + " at " + hex(o.addr) + " of size " + hex(o.size) +
                           " exceeds available address space");
  check("file", [](const OutSec &o) { return o.off; }, true, false);
  if (ctx.arg.relocatable)
    return;
  check("virtual address", [](const OutSec &o) { return o.addr; }, false, true);
  check("load address", [&](const OutSec &o) { return loadAddress(ctx, o); }, false, false);
}

void yauld::checkSupported(Ctx &ctx) {
  u64 end = 0;
  for (const OutSec &o : ctx.outs)
    if (o.flags & SHF_ALLOC)
      end = std::max(end, o.addr + o.size);
  if (end > vaMask)
    unsupported(ctx, "an address of 2^62 or more");
  if (ctx.gotRelaxed && end > INT32_MAX && !(ctx.arg.pic && end - ctx.imageBase <= INT32_MAX))
    unsupported(ctx, "relaxed GOT relocations at addresses of 2 GiB or more");
}
