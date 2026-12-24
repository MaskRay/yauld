// Writes the output file.
#include "Compress.h"
#include "Layout.h"
#include "LinkerScript.h"
#include "OutputFile.h"
#include <algorithm>
#include <cerrno>
#include <span>
#include <sys/mman.h>
#include <unordered_map>

using namespace yauld;

void yauld::writeDependencyFile(Ctx &ctx) {
  FILE *f = ctx.dependencyFile;
  if (!f)
    return;
  auto escape = [](const string &path) {
    std::vector<string_view> parts;
    bool absolute = path[0] == '/';
    for (size_t i = 0; i < path.size();) {
      size_t e = std::min(path.find('/', i), path.size());
      string_view p = string_view(path).substr(i, e - i);
      if (p == ".." && !parts.empty() && parts.back() != "..")
        parts.pop_back();
      else if (!p.empty() && p != "." && !(p == ".." && absolute))
        parts.push_back(p);
      i = e + 1;
    }
    string s = absolute ? "/" : "";
    for (size_t i = 0; i < parts.size(); ++i)
      s.append(i ? "/" : "").append(parts[i]);
    string r;
    for (size_t i = 0; i < s.size(); ++i) {
      if (s[i] == '#' || s[i] == ' ')
        r += '\\';
      if (s[i] == ' ')
        for (size_t j = i; j > 0 && s[--j] == '\\';)
          r += '\\';
      if (s[i] == '$')
        r += '$';
      r += s[i];
    }
    return r;
  };
  string s = ctx.arg.output + ":", rules;
  for (const string &d : ctx.dependencies) {
    string e = escape(d);
    s += " \\\n " + e;
    rules += "\n" + e + ":\n";
  }
  s += "\n" + rules;
  fputs(s.c_str(), f);
  if (!isWritten(f))
    diag(ctx, {}, "cannot write " + ctx.arg.dependencyFile + ": " + strerror(errno), false, true);
}

// Relocations

LocalNeed *yauld::findLocalNeed(Ctx &ctx, LocalSym local) {
  auto it = std::lower_bound(ctx.localNeeds.begin(), ctx.localNeeds.end(), local,
                             [](const LocalNeed &a, LocalSym b) { return a.local < b; });
  return it != ctx.localNeeds.end() && it->local == local ? &*it : nullptr;
}

bool yauld::isCanonical(Ctx &ctx, const ObjFile &f, u32 sym) {
  if (f.syms[sym].type() != STT_GNU_IFUNC)
    return false;
  if (sym >= f.firstGlobal)
    return ctx.symFlags[f.symId[sym - f.firstGlobal]].load(relaxed) & NeedAddress;
  LocalNeed *need = findLocalNeed(ctx, {f.pos, sym});
  return need && need->flags & NeedAddress;
}

u64 yauld::sizeOf(Ctx &ctx, const ObjFile &f, u32 sym) {
  if (sym < f.firstGlobal)
    return isCanonical(ctx, f, sym) ? 0 : f.syms[sym].size;
  u32 id = f.symId[sym - f.firstGlobal];
  return ctx.symFlags[id].load(relaxed) & NeedAddress ? 0 : elfSym(ctx, id).size;
}

void yauld::rangeError(Ctx &ctx, const ObjFile &f, const Sec &s, const Rela &r, const u8 *loc, i64 v, i64 min,
                       u64 max) {
  // lld: getErrorPlace, for which .eh_frame is one section
  bool eh = s.flags & SEh;
  string msg =
      (eh ? "<internal>:(.eh_frame+" + hex(loc - synAt(ctx, SynEhFrame)) + ")" : locationOf(ctx, f, &s, r.offset)) +
      ": relocation " + ctx.arch->relocName(r.type) +
      " out of range: " + (min ? std::to_string(v) : std::to_string(u64(v))) + " is not in [" + std::to_string(min) +
      ", " + std::to_string(max) + "]";
  const ElfSym &sym = f.syms[r.sym];
  bool isSection = sym.type() == STT_SECTION, alloc = s.flags & SAlloc;
  if (alloc)
    msg += "; references " +
           (isSection ? "section '" + f.secName(&f.secs[f.secOf(sym)]) : "'" + symbolName(ctx, f, r.sym)) + "'";
  if (string source = eh ? "" : sourceOf(ctx, f, &s, r.offset, ""); !source.empty())
    msg += "\n>>> referenced by " + source;
  if (alloc && !isSection)
    msg += "\n>>> defined in " + (r.sym < f.firstGlobal ? f.name() : fileOf(ctx, f.symId[r.sym - f.firstGlobal]));
  if (f.secName(&s).starts_with(".debug"))
    msg += "; consider recompiling with -fdebug-types-section to reduce size of debug sections";
  diag(ctx, {u64(loc - ctx.out.buf)}, msg);
}

// Input sections

// The address of what is not in the output
static std::optional<u64> tombstoneIn(Ctx &ctx, const ObjFile &f, const Sec &s) {
  string_view name = className(ctx, s.osec);
  std::optional<u64> v;
  if (name.starts_with(".debug"))
    v = name == ".debug_loc" || name == ".debug_ranges" ? 1 : name == ".debug_names" ? ~0ull : 0;
  for (auto &[glob, value] : ctx.arg.deadRelocValues) // the last one that matches wins
    if (glob.match(f.secName(&s)))
      v = value;
  return v;
}

static bool isAbsolute(RelClass c) { return c == CAbs || c == CWord || c == CTlsOff; }
static bool isDefined(Ctx &ctx, const Target &t) { return !t.undef && (!t.id || kindOf(ctx, t.id) == KDefined); }

// The part of relocateNonAlloc() for -r
static void writeTombstones(Ctx &ctx, const ObjFile &f, const Sec &s, u8 *at) {
  const std::optional<u64> tombstone = tombstoneIn(ctx, f, s);
  for (const Rela &r : std::span(f.rels(&s), tombstone ? s.numRel : 0)) {
    if (unlikely(r.sym >= f.numSyms))
      failFile(ctx, f, "invalid symbol index");
    if (isAbsolute(ctx.arch->classOf(r.type)) && !isDefined(ctx, targetOf(ctx, f, r.sym)))
      ctx.arch->store(ctx, f, s, r, at + r.offset, r.type == ctx.arch->abs32Rel ? u32(*tombstone) : *tombstone);
  }
}

// lld: InputSection::relocateNonAlloc
static void relocateNonAlloc(Ctx &ctx, const ObjFile &f, const Sec &s, u8 *at) {
  const Arch &arch = *ctx.arch;
  const std::optional<u64> tombstone = tombstoneIn(ctx, f, s);
  // The address of a folded function is that of another one, but breakpoints on it should work.
  const bool seesFolding = ctx.folded.n && tombstone && className(ctx, s.osec) != ".debug_line";
  auto isFolded = [&](u32 sym) {
    const Sec *to = sym < f.firstGlobal ? &f.secs[f.secOf(f.syms[sym])] : ctx.symSec[f.symId[sym - f.firstGlobal]];
    return to && (sym < f.firstGlobal ? f : *ctx.objs[to->file]).stateOf(to) & Folded;
  };
  // References to strings mostly go to the piece after the last one.
  const Merge *last = nullptr;
  u64 lastVA = 0;
  u32 k = 0;
  for (const Rela &r : std::span(f.rels(&s), s.numRel)) {
    u8 *loc = at + r.offset;
    if (unlikely(r.sym >= f.numSyms))
      failFile(ctx, f, "invalid symbol index");
    u64 sva = r.sym >= f.firstGlobal ? ctx.symVA[f.symId[r.sym - f.firstGlobal]] : f.localVA[r.sym], v = sva + r.addend;
    const bool dead = unlikely(seesFolding) && isFolded(r.sym);
    if (likely(!(sva >> 62) && r.offset + 8 <= s.size && !dead)) {
      if (r.type == arch.symbolicRel) {
        write<u64>(loc, v);
        continue;
      }
      if (r.type == arch.abs32Rel && v <= UINT32_MAX) {
        write<u32>(loc, u32(v));
        continue;
      }
    }
    if (sva == slowVA && r.type == arch.abs32Rel && r.offset + 4 <= s.size) {
      const ElfSym &sym = f.syms[r.sym];
      const Sec &t = f.secs[f.secOf(sym)];
      if (u64 off = sym.value + r.addend; off < t.size) {
        const Merge &m = f.merges[t.relOff];
        if (&m != last) {
          last = &m;
          lastVA = ctx.outs[ctx.outOfClass[t.osec]].addr + offsetOf(ctx, *mergedOf(ctx, f, t).leader);
          k = 0;
        }
        auto inPiece = [&] { return m.off[k] <= off && off < m.off[k + 1]; };
        if (!inPiece() && !(++k < m.numPieces && inPiece()))
          k = pieceAt(m, off);
        if (v = lastVA + m.out[k] + (off - m.off[k]); v <= UINT32_MAX) {
          write<u32>(loc, u32(v));
          continue;
        }
      }
    }
    RelClass cls = arch.classOf(r.type);
    if (cls == CNone)
      continue;
    Target t = targetOf(ctx, f, r.sym);
    bool defined = isDefined(ctx, t) && !dead, isAbs = isAbsolute(cls);
    DiagKey key{u64(loc - ctx.out.buf)};
    v = defined ? targetVA(ctx, f, r, sva) - (t.tls && !t.absolute ? ctx.tlsBase : 0) : r.addend;
    if (isAbs && tombstone && !defined)
      v = r.type == arch.abs32Rel ? u32(*tombstone) : *tombstone;
    else if (cls == CSize) {
      // lld reads a stale field for a symbol that is not in the output.
      if (t.undef)
        unsupported(ctx, locationOf(ctx, f, &s, r.offset) + ": the size of a symbol that is not in the output");
      v = r.addend + sizeOf(ctx, f, r.sym);
    } else if (cls == CPc || cls == CGotBasePc) {
      diag(ctx, key,
           locationOf(ctx, f, &s, r.offset) + ": has non-ABS relocation " + arch.relocName(r.type) +
               " against symbol '" + symbolName(ctx, f, r.sym) + "'",
           cls == CPc);
      if (cls == CGotBasePc)
        continue;
      v -= offsetOf(ctx, s) + r.offset;
    } else if (!isAbs && cls != CGotBaseRel) {
      diag(ctx, key,
           locationOf(ctx, f, &s, r.offset) + ": unknown relocation (" + std::to_string(r.type) + ") against symbol " +
               symbolName(ctx, f, r.sym));
      continue;
    }
    arch.store(ctx, f, s, r, loc, v);
  }
}

// lld: InputSection::copyRelocations
static void copyRelocs(Ctx &ctx, const ObjFile &f, const Sec &s, u8 *at) {
  const Sec &to = f.secs[s.relOff];
  const u64 addr = ctx.outs[ctx.outOfClass[to.osec]].addr;
  Rela *out = (Rela *)at;
  for (Rela r : std::span(f.rels(&to), to.numRel)) {
    r.offset = addr + offsetInOutput(ctx, f, to, r.offset);
    if (unlikely(r.sym >= f.numSyms))
      failFile(ctx, f, "invalid symbol index");
    if (const ElfSym &sym = f.syms[r.sym]; r.sym < f.firstGlobal && sym.type() == STT_SECTION) {
      const u32 i = f.secOf(sym);
      if (f.state[i].load(relaxed) & Live)
        r.addend = offsetInOutput(ctx, f, f.secs[i], sym.value + r.addend);
      else {
        const string name = f.secName(&to);
        if ((to.flags & SAlloc || !name.starts_with(".debug")) && name != ".eh_frame" && name != ".gcc_except_table")
          diag(ctx, {u64((u8 *)out - ctx.out.buf)},
               "relocation refers to a discarded section: " + str(f.shstrtab + f.shdrs[f.headerOf(sym)].name) +
                   "\n>>> referenced by " + placeOf(ctx, f, &s, r.offset),
               true);
        r.type = 0;
      }
    }
    r.sym = symtabIndex(ctx, f, r.sym);
    *out++ = r;
  }
}

[[gnu::noinline]] static void writeUnusual(Ctx &ctx, const ObjFile &f, const Sec &s, u8 *at, u64 va) {
  if (s.flags & SNobits) {
    memset(at, 0, s.size);
    return;
  }
  if (s.type == SHT_RELA)
    return copyRelocs(ctx, f, s, at);
  if (s.type == SHT_GROUP) {
    memcpy(at, f.data + s.off, 4); // GRP_COMDAT
    for (u32 out : membersInOutput(ctx, f, s))
      write<u32>(at += 4, out);
    return;
  }
  if (!(s.flags & SCompressed))
    memcpy(at, f.data + s.off, s.size);
  else if (const char *e = decompress(f, f.headerOf(&s), at)) {
    memset(at, 0, s.size); // of the file that is overwritten
    decompress(f, f.headerOf(&s), at);
    diag(ctx, {u64(at - ctx.out.buf)}, f.place(&s) + ": decompress failed: " + e);
  }
  if (ctx.arg.relocatable)
    return s.flags & SAlloc ? void() : writeTombstones(ctx, f, s, at);
  if (!(s.flags & SAlloc))
    return relocateNonAlloc(ctx, f, s, at);
  if (s.flags & SRedirected)
    return relocateRedirected(ctx, f, s, at, va);
  const Rela *r = f.rels(&s);
  ctx.arch->relocate(ctx, f, s, r, r + s.numRel, at, va);
}

static void writeSection(Ctx &ctx, const ObjFile &f, const Sec &s, u16 mask, u8 *at, u64 va) {
  if (unlikely((s.flags & mask) != SAlloc))
    return writeUnusual(ctx, f, s, at, va);
  memcpy(at, f.data + s.off, s.size);
  const Rela *r = f.rels(&s);
  ctx.arch->relocate(ctx, f, s, r, r + s.numRel, at, va);
}

// For =fillexp
static void fillWith(Ctx &ctx, u64 off, u64 end, const std::array<u8, 4> &filler) {
  if (off < end)
    ctx.out.prepare(off, end - off);
  for (u64 i = off; i < end; ++i)
    ctx.out.buf[i] = filler[(i - off) % 4];
}

// Writes the sections of an output section that start in [begin, end) and the gaps after them.
static void writeRange(Ctx &ctx, const OutSec &o, u64 begin, u64 end) {
  u8 *base = ctx.out.buf + o.off;
  int filler = o.flags & SHF_EXECINSTR ? ctx.arch->trap : 0;
  Vec<RunRef> &runs = ctx.classRuns[o.cls];
  // Sections of the run before may be empty and start where it ends.
  RunRef *run = std::partition_point(runs.begin(), runs.end(), [&](const RunRef &r) { return r.end < begin; });
  const u16 mask = ctx.arg.relocatable ? 0 : SAlloc | SNobits | SCompressed | SRedirected;
  bool started = !begin;
  u64 pos = 0;
  auto fillGap = [&](u64 from, u64 to) {
    if (o.desc->filler)
      fillWith(ctx, o.off + from, o.off + to, *o.desc->filler);
    else
      ctx.out.fillGap(o.off + from, o.off + to, filler);
  };
  for (; run != runs.end(); ++run) {
    const ObjFile &f = *run->file;
    for (u32 i = run->first; i <= run->last; ++i) {
      const Sec &s = f.secs[i];
      if (s.osec != o.cls || !hasPlace(ctx, f, i))
        continue;
      u64 off = f.secOff[i];
      if (off < begin)
        continue;
      if (started)
        fillGap(pos, off);
      if (off >= end)
        return;
      started = true;
      if (!(s.flags & SPieces) && &f != ctx.synFile) {
        ctx.out.prepare(o.off + off, s.size);
        writeSection(ctx, f, s, mask, base + off, o.addr + off);
      }
      pos = off + placedSize(ctx, f, s);
    }
  }
  if (started)
    fillGap(pos, o.size);
}

static void writeShard(Ctx &ctx, const Merged &m, const Shard &shard) {
  u64 off = fileOffset(ctx, m) + shard.off, next = std::min(alignTo(shard.off + shard.size, 1ull << m.p2align), m.size);
  ctx.out.prepare(off, shard.size);
  u8 *at = ctx.out.buf + off;
  u64 end = 0;
  for (const Shard::Piece &p : shard.pieces) {
    ctx.out.fillGap(off + end, off + p.off);
    memcpy(at + p.off, p.p, p.len);
    end = p.off + p.len;
  }
  ctx.out.fillGap(off + end, fileOffset(ctx, m) + next);
}

// .eh_frame and .eh_frame_hdr

static void writeEhFrame(Ctx &ctx, u32 pos) {
  const ObjFile &f = *ctx.liveObjs[pos];
  u8 *base = synAt(ctx, SynEhFrame);
  u64 va = synAddr(ctx, SynEhFrame), hdr = synAddr(ctx, SynEhFrameHdr);
  const bool hasHeader = synOut(ctx, SynEhFrameHdr);
  FdeEntry *entry = ctx.fdeEntries + ctx.firstFde[pos];
  for (const EhSec &eh : f.ehs) {
    const Sec &s = *eh.sec;
    const u8 *data = f.data + s.off;
    const Rela *rels = f.rels(&s), *relEnd = rels + s.numRel;
    auto copy = [&](const EhPiece &p) {
      u8 *at = base + p.out;
      ctx.out.prepare(at - ctx.out.buf, p.size);
      memcpy(at, data + p.off, p.size);
      write<u32>(at, p.size - 4);
      if (p.rel == noRel)
        return;
      const Rela *r = rels + p.rel, *e = r;
      while (e != relEnd && e->offset < p.off + p.size)
        ++e;
      ctx.arch->relocate(ctx, f, s, r, e, at - p.off, va + p.out - p.off);
    };
    for (const EhPiece &c : eh.cies)
      if (c.out != dead)
        copy(c);
    u32 lastCie = ~0u, width = 0;
    for (const EhPiece &d : eh.fdes) {
      if (d.out == dead)
        continue;
      copy(d);
      write<u32>(base + d.out + 4, d.out + 4 - eh.cies[d.cie].cie);
      if (!hasHeader)
        continue;
      if (d.cie != lastCie) {
        lastCie = d.cie;
        width = ehPointerSize(ctx.fdeEncodings.find(eh.cies[d.cie].cie)->second);
      }
      const u8 *range = data + d.off + 8 + width;
      if (width && d.size >= 8 + 2 * width && std::all_of(range, range + width, [](u8 c) { return !c; })) {
        *entry++ = {INT32_MAX, 0};
        continue;
      }
      const Rela &r = rels[d.rel];
      u64 sva = r.sym >= f.firstGlobal ? ctx.symVA[f.symId[r.sym - f.firstGlobal]] : f.localVA[r.sym];
      i64 pc = addressOf(sva) + r.addend - hdr, fde = synOut(ctx, SynEhFrame)->addr + d.out - hdr;
      if (unlikely(pc != i32(pc) || fde != i32(fde)))
        unsupported(ctx, ".eh_frame_hdr with addresses 2 GiB away");
      *entry++ = {i32(pc), i32(fde)};
    }
  }
}

static void writeEhFrameHdr(Ctx &ctx) {
  // The entries consist of a few sorted runs.
  auto less = [](const FdeEntry &a, const FdeEntry &b) { return a.pc < b.pc; };
  std::vector<u32> runs{0};
  for (u32 i = 1; i < ctx.numFdes; ++i)
    if (less(ctx.fdeEntries[i], ctx.fdeEntries[i - 1]))
      runs.push_back(i);
  FdeEntry *from = ctx.fdeEntries, *to = alloc<FdeEntry>(ctx.numFdes);
  runs.push_back(ctx.numFdes);
  while (runs.size() > 2) {
    std::vector<u32> merged;
    for (size_t k = 0; k + 1 < runs.size(); k += 2) {
      u32 a = runs[k], b = runs[k + 1], c = k + 2 < runs.size() ? runs[k + 2] : b;
      std::merge(from + a, from + b, from + b, from + c, to + a, less);
      merged.push_back(a);
    }
    merged.push_back(ctx.numFdes);
    runs.swap(merged);
    std::swap(from, to);
  }
  FdeEntry *end =
      std::unique(from, from + ctx.numFdes, [](const FdeEntry &a, const FdeEntry &b) { return a.pc == b.pc; });
  if (end != from && end[-1].pc == INT32_MAX)
    --end;
  const u64 off = ctx.syn[SynEhFrameHdr].off, size = synSec(ctx, SynEhFrameHdr).size;
  u8 *p = ctx.out.buf + off;
  ctx.out.prepare(off, size);
  write<u32>(p, 0x3b031b01); // version 1; pcrel sdata4, udata4, datarel sdata4
  write<u32>(p + 4, u32(synOut(ctx, SynEhFrame)->addr - synAddr(ctx, SynEhFrameHdr) - 4));
  write<u32>(p + 8, u32(end - from));
  memcpy(p + 12, from, (end - from) * sizeof(FdeEntry));
  ctx.out.fillGap(off + 12 + (end - from) * sizeof(FdeEntry), off + size);
}

// Symbol tables

static u64 tlsBaseFor(Ctx &ctx, const ObjFile &f) {
  if (!ctx.threadPointer && !ctx.arg.relocatable)
    diag(ctx, {f.pos}, f.name() + " has an STT_TLS symbol but doesn't have a PT_TLS segment");
  return ctx.tlsBase;
}

// The address of the ifunc is its PLT entry. The dynamic linker must not call that as a resolver.
static void setCanonical(Ctx &ctx, ElfSym &s) {
  s.info = (s.info & 0xf0) | STT_FUNC;
  s.shndx = ctx.syn[SynIplt].out + 1;
  s.size = 0;
}

// Appends a name to .strtab and returns its offset, 0 for an empty one.
static u32 addName(char *names, auto &at, string_view s) {
  if (s.empty())
    return 0;
  const u32 off = at;
  memcpy(names + off, s.data(), s.size());
  names[off + s.size()] = 0;
  at += s.size() + 1;
  return off;
}

static void writeLocals(Ctx &ctx, const ObjFile &f) {
  ElfSym *out = (ElfSym *)(synAt(ctx, SynSymtab)) + f.localStart;
  char *names = (char *)synAt(ctx, SynStrtab);
  u32 name = f.localName;
  ctx.out.prepare((u8 *)out - ctx.out.buf, f.numLocals * sizeof(ElfSym));
  ctx.out.prepare((u8 *)names + name - ctx.out.buf, f.localNameSize);
  if (!f.fileSym.empty())
    *out++ = {addName(names, name, f.fileSym), STT_FILE, 0, SHN_ABS, 0, 0};
  for (u32 i = 1; i < f.firstGlobal; ++i) {
    if (!localInSymtab(f, i))
      continue;
    ElfSym s = f.syms[i];
    s.name = addName(names, name, {f.strtab + s.name, f.localLen[i]});
    if (u32 sec = f.secOf(f.syms[i])) {
      s.shndx = sec < firstSec ? u16(SHN_ABS) : ctx.shndxOfClass[f.secs[sec].osec];
      s.value = addressOf(f.localVA[i]) - (s.type() == STT_TLS ? tlsBaseFor(ctx, f) : 0);
      if (isCanonical(ctx, f, i))
        setCanonical(ctx, s);
    } else
      s.shndx = SHN_ABS;
    *out++ = s;
  }
}

static ElfSym symbolEntry(Ctx &ctx, u32 id, u32 name, bool local) {
  u32 st = ctx.symState[id], bind = local                              ? STB_LOCAL
                                    : st & Weak                        ? STB_WEAK
                                    : st & Unique && ctx.arg.gnuUnique ? STB_GNU_UNIQUE
                                                                       : STB_GLOBAL;
  bool defined = (st & KindMask) == KDefined;
  ElfSym s{name, u8(bind << 4), u8(visOf(ctx, id)), 0, 0, 0};
  if (!ctx.symDef[id].file) {
    if (defined) {
      const LinkerSym &l = ctx.linkerSyms[ctx.symDef[id].sym];
      s.shndx = shndxOfBase(ctx, l.cls);
      s.value = l.kind == LinkerSym::TlsBase ? 0
                : typeOf(ctx, id) == STT_TLS ? addressOf(ctx.symVA[id]) - ctx.tlsBase
                                             : addressOf(ctx.symVA[id]);
    }
    s.info |= typeOf(ctx, id);
    return s;
  }
  const ElfSym &def = elfSym(ctx, id);
  // The dynamic linker resolves an ifunc of a shared library; here it is a function.
  s.info |= ctx.symDef[id].file & dsoBit && def.type() == STT_GNU_IFUNC ? STT_FUNC : def.type();
  if (!(ctx.symDef[id].file & dsoBit))
    s.other |= def.other & ~3;
  if (defined && isOfDso(ctx, id)) {
    // The dynamic linker takes an undefined function with a value for the address of the function.
    s.value = addressOf(ctx.symVA[id]);
    if (!slotsOf(ctx, id).plt) { // a copy
      s.shndx = ctx.shndxOfClass[ctx.symSec[id]->osec];
      s.size = def.size;
    }
  } else if (defined) {
    const Sec *sec = ctx.symSec[id];
    if (ctx.arg.relocatable && sec && ctx.objs[sec->file] == ctx.commonFile) {
      s.shndx = SHN_COMMON;
      s.value = 1ull << sec->p2align;
      s.size = def.size;
      return s;
    }
    s.shndx = sec ? ctx.shndxOfClass[sec->osec] : u16(SHN_ABS);
    s.value = addressOf(ctx.symVA[id]) - (def.type() == STT_TLS && sec ? tlsBaseFor(ctx, *ctx.objs[sec->file]) : 0);
    s.size = def.size;
    if (def.type() == STT_GNU_IFUNC && ctx.symFlags[id].load(relaxed) & NeedAddress)
      setCanonical(ctx, s);
  }
  return s;
}

static void writeGlobals(Ctx &ctx, u32 c) {
  ElfSym *tab = (ElfSym *)(synAt(ctx, SynSymtab));
  char *names = (char *)synAt(ctx, SynStrtab);
  SymChunk s = ctx.symChunks[c], e = c + 1 < ctx.symChunks.n
                                         ? ctx.symChunks[c + 1]
                                         : SymChunk{ctx.numLocalSyms, ctx.numSymtab, synSec(ctx, SynStrtab).size};
  ctx.out.prepare((u8 *)(tab + s.localized) - ctx.out.buf, (e.localized - s.localized) * sizeof(ElfSym));
  ctx.out.prepare((u8 *)(tab + s.global) - ctx.out.buf, (e.global - s.global) * sizeof(ElfSym));
  ctx.out.prepare((u8 *)names + s.name - ctx.out.buf, e.name - s.name);
  for (size_t i = size_t(c) * symChunkSize, last = std::min<size_t>(ctx.symVector.n, i + symChunkSize); i < last; ++i) {
    u32 id = ctx.symVector[i];
    SymtabPart part = symtabPart(ctx, id);
    if (part == NotInSymtab)
      continue;
    const u32 name = addName(names, s.name, nameInSymtab(ctx, id));
    tab[part == Global ? s.global++ : s.localized++] = symbolEntry(ctx, id, name, part == Localized);
  }
}

// Headers and small sections

static void writeHeaders(Ctx &ctx) {
  // OutputFile::close() writes the magic number.
  const u8 ident[16] = {0, 0, 0, 0, ELFCLASS64, ELFDATA2LSB, EV_CURRENT};
  Ehdr h{};
  memcpy(h.ident, ident, 16);
  h.ident[EI_OSABI] = ctx.osabi;
  h.type = ctx.arg.relocatable ? ET_REL : ctx.arg.pic ? ET_DYN : ET_EXEC;
  h.machine = ctx.arch->machine;
  h.version = EV_CURRENT;
  h.entry = ctx.entryVA;
  h.phoff = ctx.arg.relocatable ? 0 : sizeof(Ehdr);
  h.ehsize = sizeof(Ehdr);
  h.phentsize = ctx.arg.relocatable ? 0 : sizeof(Phdr);
  h.phnum = ctx.phdrs.size();
  h.shentsize = sizeof(Shdr);
  if (ctx.arg.sectionHeader) {
    h.shoff = ctx.shdrOff;
    h.shnum = ctx.outs.size() + 1;
    h.shstrndx = ctx.syn[SynShstrtab].out + 1;
  }
  write<Ehdr>(ctx.out.buf, h);
  Phdr *p = (Phdr *)(ctx.out.buf + sizeof(Ehdr));
  Phdr *lastLoad = nullptr;
  int headerLoad = -1;
  for (const OutPhdr &q : ctx.phdrs)
    if (q.type == PT_LOAD && (q.first == -1 || q.first == -2))
      headerLoad = &q - ctx.phdrs.data();
  for (const OutPhdr &q : ctx.phdrs) {
    Phdr d{q.type, q.flags, 0, 0, 0, 0, 0, q.align};
    if (q.first != -3) {
      d.offset = q.first >= 0 ? ctx.outs[q.first].off : q.first == -1 ? 0 : sizeof(Ehdr);
      d.vaddr = q.first >= 0 ? ctx.outs[q.first].addr : ctx.imageBase + d.offset;
      if (q.last < 0) {
        d.filesz = d.memsz = (q.last == -1 ? sizeof(Ehdr) : ctx.headerSize) - d.offset;
      } else {
        const OutSec &l = ctx.outs[q.last];
        d.filesz = l.off - d.offset + (l.type == SHT_NOBITS ? 0 : l.size);
        d.memsz = l.addr + l.size - d.vaddr;
      }
    }
    if (q.type == PT_GNU_STACK)
      d.memsz = ctx.arg.stackSize;
    const int load = q.type == PT_LOAD ? &q - ctx.phdrs.data() : q.first >= 0 ? ctx.outs[q.first].load : headerLoad;
    d.paddr = q.lma.value_or(d.vaddr + (load < 0 || q.first == -3 ? 0 : ctx.phdrs[load].lmaOffset));
    if (q.type == PT_LOAD)
      lastLoad = p;
    *p++ = d;
  }
  // So that strip and others keep the trap instructions
  if (ctx.arg.separate != Config::NoSeparate && lastLoad && lastLoad->flags & PF_X) {
    lastLoad->filesz = alignTo(lastLoad->filesz, ctx.maxPageSize);
    lastLoad->memsz = std::max(lastLoad->memsz, lastLoad->filesz);
  }
  ctx.out.fillGap((u8 *)p - ctx.out.buf, ctx.headerSize);
  if (!ctx.arg.sectionHeader)
    return;
  Shdr *s = (Shdr *)(ctx.out.buf + ctx.shdrOff) + 1;
  for (const OutSec &o : ctx.outs)
    *s++ = {o.shName, o.type, o.flags, o.addr, o.off, o.size, o.link, o.info, o.align, o.entsize};
}

// The addend of its dynamic relocation or, if it has none, its contents.
static u64 gotValue(Ctx &ctx, const GotEntry &g) {
  if (g.use == GotTlsLd || (g.use == GotTlsGd && !g.second) || ctx.symFlags[g.id].load(relaxed) & Preempt)
    return 0;
  u64 va;
  bool undef;
  if (g.id) {
    va = addressOf(ctx.symVA[g.id]);
    undef = kindOf(ctx, g.id) != KDefined;
  } else {
    const ObjFile &f = *ctx.liveObjs[g.local.file];
    va = targetVA(ctx, f, {0, 0, g.local.sym, 0}, f.localVA[g.local.sym]);
    undef = targetOf(ctx, f, g.local.sym).undef;
  }
  if (g.use == GotAddress || undef)
    return va;
  return va - ctx.tlsBase;
}

// The R_*_RELATIVE relocations in .rela.dyn for the words of one section.
static void writeRelative(Ctx &ctx, const RelativeWords &w) {
  Rela *out = (Rela *)synAt(ctx, SynRelaDyn) + w.firstRela;
  ctx.out.prepare((u8 *)out - ctx.out.buf, w.rela.n * sizeof(Rela));
  u32 type = ctx.arch->relativeRel;
  if (w.sec == &synSec(ctx, SynGot)) {
    for (u32 i : w.rela)
      *out++ = {gotEntryVA(ctx, i + 1), type, 0, i64(gotValue(ctx, ctx.gotEntries[i]))};
    return;
  }
  const ObjFile &f = *ctx.objs[w.sec->file];
  u64 start = ctx.outs[ctx.outOfClass[w.sec->osec]].addr + offsetOf(ctx, *w.sec);
  for (u32 i : w.rela) {
    const Rela &r = f.rels(w.sec)[i];
    u64 sva = r.sym >= f.firstGlobal ? ctx.symVA[f.symId[r.sym - f.firstGlobal]] : f.localVA[r.sym];
    *out++ = {start + r.offset, type, 0, i64(targetVA(ctx, f, r, sva))};
  }
}

// What the ifuncs have in .rela.dyn, .got.plt, .symtab and .strtab
static void writeIfuncs(Ctx &ctx, Rela *rela) {
  ctx.out.prepare((u8 *)rela - ctx.out.buf, ctx.ifuncs.n * sizeof(Rela));
  ElfSym *sym = ctx.arg.stripAll ? nullptr : (ElfSym *)synAt(ctx, SynSymtab) + ctx.firstResolver;
  char *names = (char *)synAt(ctx, SynStrtab);
  u32 name = ctx.resolverNames;
  for (const Ifunc &i : ctx.ifuncs) {
    u64 slot = gotPltEntryVA(ctx, i.plt);
    *rela++ = {slot, ctx.arch->irelativeRel, 0, i64(i.resolver)};
    if (ctx.arg.applyDynamicRelocs)
      write<u64>(synAt(ctx, SynGotPlt) + (slot - synAddr(ctx, SynGotPlt)), i.resolver);
    if (!i.isCanonical || ctx.arg.stripAll)
      continue;
    const ObjFile &f = fileOfIfunc(ctx, i);
    const ElfSym &def = i.id ? elfSym(ctx, i.id) : f.syms[i.local.sym];
    string_view s = nameOfIfunc(ctx, i);
    ctx.out.prepare((u8 *)sym - ctx.out.buf, sizeof(ElfSym));
    ctx.out.prepare((u8 *)names + name - ctx.out.buf, s.size() + 1);
    *sym++ = {name, STT_GNU_IFUNC, 0, u16(ctx.shndxOfClass[f.secs[f.secOf(def)].osec]), i.resolver, def.size};
    memcpy(names + name, s.data(), s.size());
    names[name + s.size()] = 0;
    name += s.size() + 1;
  }
}

// lld: Writer::writeTrapInstr. The ranges between the sections of an executable segment and after it, up to the next
// page.
static std::vector<std::pair<u64, u64>> trapRanges(Ctx &ctx) {
  std::vector<std::pair<u64, u64>> r;
  if (ctx.arg.separate == Config::NoSeparate)
    return r;
  // Whole instructions of 4 bytes
  auto add = [&](u64 begin, u64 end) { r.push_back({begin & ~3ull, end - (end & 3)}); };
  const OutSec *prev = nullptr;
  for (const OutSec &o : ctx.outs) {
    if (o.load < 0 || !(ctx.phdrs[o.load].flags & PF_X))
      continue;
    if (prev && prev->load == o.load)
      add(prev->off + prev->size, o.off);
    prev = &o;
  }
  for (const OutPhdr &p : ctx.phdrs)
    if (p.type == PT_LOAD && p.flags & PF_X && p.last >= 0) {
      const OutSec &l = ctx.outs[p.last];
      u64 end = l.off + (l.type == SHT_NOBITS ? 0 : l.size);
      add(end, alignTo(end, ctx.maxPageSize));
    }
  return r;
}

static void writeSmall(Ctx &ctx) {
  auto traps = trapRanges(ctx);
  auto fillGap = [&](u64 off, u64 end) {
    ctx.out.fillGap(off, end);
    for (auto [b, e] : traps)
      ctx.out.fillGap(std::max(b, off), std::min(e, end), ctx.arch->trap);
  };
  ctx.out.prepare(0, ctx.headerSize);
  ctx.out.prepare(ctx.shdrOff, ctx.fileSize - ctx.shdrOff);
  u64 end = ctx.headerSize;
  std::vector<const OutSec *> outs;
  for (const OutSec &o : ctx.outs)
    if (o.type != SHT_NOBITS)
      outs.push_back(&o);
  // With SECTIONS, there may be others between sections without SHF_ALLOC.
  std::stable_sort(outs.begin(), outs.end(), [](auto *a, auto *b) { return a->off < b->off; });
  for (const OutSec *o : outs) {
    fillGap(end, o->off);
    end = std::max(end, o->off + o->size);
  }
  fillGap(end, ctx.arg.sectionHeader ? ctx.shdrOff + sizeof(Shdr) : ctx.fileSize);
  for (int i = 0; i < numSynthetics; ++i) {
    if (ctx.syn[i].out < 0 || ctx.outs[ctx.syn[i].out].type == SHT_NOBITS)
      continue;
    const u64 off = ctx.syn[i].off, size = synSec(ctx, Synthetic(i)).size;
    if (i == SynSymtab)
      ctx.out.fillGap(off, off + sizeof(ElfSym));
    else if (i == SynStrtab)
      ctx.out.fillGap(off, off + 1);
    else if (i == SynEhFrame)
      ctx.out.fillGap(off + size - 4, off + size);
    else if (i != SynEhFrameHdr && i != SynRelaDyn && i != SynDebugNames && i != SynGdbIndex) {
      ctx.out.prepare(off, size);
      ctx.out.fillGap(off, off + size);
    }
  }
  writeHeaders(ctx);
  auto at = [&](Synthetic s) { return synAt(ctx, s); };
  auto copy = [&](Synthetic s, const void *p, size_t n) {
    if (n && synOut(ctx, s))
      memcpy(at(s), p, n);
  };
  copy(SynInterp, ctx.arg.interp.c_str(), ctx.arg.interp.size() + 1);
  auto writeNote = [&](Synthetic s, u32 type, u32 name, string_view desc) {
    const u32 header[] = {4, u32(desc.size()), type, name};
    static_assert(sizeof header == buildIdOffset);
    if (u8 *p = at(s)) {
      memcpy(p, header, sizeof header);
      memcpy(p + sizeof header, desc.data(), desc.size());
    }
  };
  constexpr u32 gnu = 0x554e47, fdo = 0x4f4446, FDO_PACKAGING_METADATA = 0xcafe1a7e;
  const string &package = ctx.arg.packageMetadata;
  const u32 property[] = {ctx.arch->featureAnd, 4, ctx.features, 0};
  writeNote(SynBuildId, NT_GNU_BUILD_ID, gnu, ctx.arg.buildId.value_or(""));
  writeNote(SynPackageNote, FDO_PACKAGING_METADATA, fdo, {package.c_str(), package.size() + 1});
  writeNote(SynGnuProperty, NT_GNU_PROPERTY_TYPE_0, gnu, {(const char *)property, sizeof property});
  copy(SynDynstr, ctx.dynstr.data.data(), ctx.dynstr.data.size());
  copy(SynShstrtab, ctx.shstrtab.data.data(), ctx.shstrtab.data.size());
  copy(SynVerdef, ctx.verdef.p, ctx.verdef.n);
  copy(SynVerneed, ctx.verneed.p, ctx.verneed.n);
  copy(SynGnuHash, ctx.gnuHash.p, 4 * ctx.gnuHash.n);
  copy(SynHash, ctx.sysvHash.p, 4 * ctx.sysvHash.n);
  copy(SynRelrDyn, ctx.relr.p, 8 * ctx.relr.n);
  copy(SynDynamic, ctx.dynamicEntries.p, 16 * ctx.dynamicEntries.n);
  u32 sectionSym = ctx.firstResolver - ctx.sectionSyms.size();
  ctx.out.prepare(ctx.syn[SynSymtab].off + sectionSym * sizeof(ElfSym), ctx.sectionSyms.size() * sizeof(ElfSym));
  for (u32 cls : ctx.sectionSyms)
    ((ElfSym *)at(SynSymtab))[sectionSym++] = {
        0, STT_SECTION, 0, u16(ctx.shndxOfClass[cls]), ctx.outs[ctx.outOfClass[cls]].addr, 0};
  if (ctx.hasFileSym) {
    u32 i = ctx.symChunks[0].localized - 1;
    ctx.out.prepare(ctx.syn[SynSymtab].off + i * sizeof(ElfSym), sizeof(ElfSym));
    ((ElfSym *)at(SynSymtab))[i] = {0, STT_FILE, 0, SHN_ABS, 0, 0};
  }

  u8 *versym = at(SynVersym);
  for (u32 i = 0; i < ctx.dynSyms.n; ++i) {
    u32 id = ctx.dynSyms[i].id, ver = std::max<u32>(ctx.symVersion[id], VER_NDX_GLOBAL);
    ((ElfSym *)at(SynDynsym))[i + 1] = symbolEntry(ctx, id, ctx.dynSyms[i].name, false);
    if (isOfDso(ctx, id)) {
      const DsoFile &d = dsoOf(ctx, id);
      u32 v = d.versionOf(ctx.symDef[id].sym) & 0x7fff;
      ver = v == VER_NDX_GLOBAL ? v : d.vernaux[v];
    } else if (kindOf(ctx, id) != KDefined)
      ver = 0;
    if (versym)
      write<u16>(versym + 2 * (i + 1), ver);
  }

  Vec<Rela> rela;
  for (const DynReloc &r : ctx.dynRelocs)
    rela.push({ctx.outs[ctx.outOfClass[r.sec->osec]].addr + offsetOf(ctx, *r.sec) + r.off, r.type,
               slotsOf(ctx, r.sym).dynsym, r.addend});
  for (const CopiedSym &c : ctx.copiedSyms)
    if (!c.alias)
      rela.push({addressOf(ctx.symVA[c.id]), ctx.arch->copyRel, slotsOf(ctx, c.id).dynsym, 0});
  u8 *got = at(SynGot);
  for (u32 i = 0; i < ctx.gotEntries.n; ++i) {
    const GotEntry &g = ctx.gotEntries[i];
    u32 type = gotRelType(ctx, g);
    u64 v = gotValue(ctx, g);
    bool relative = type == ctx.arch->relativeRel, preempt = ctx.symFlags[g.id].load(relaxed) & Preempt;
    if (type && !relative)
      rela.push({gotEntryVA(ctx, i + 1), type, preempt ? slotsOf(ctx, g.id).dynsym : 0, i64(v)});
    // The second entry of a TLS descriptor stores the addend.
    if (g.use == GotTlsDesc ? g.second && ctx.arg.applyDynamicRelocs
                            : !type || ctx.arg.applyDynamicRelocs || (relative && ctx.arg.relrPack))
      write<u64>(got + 8 * i, v);
  }
  std::sort(rela.begin(), rela.end(),
            [](const Rela &a, const Rela &b) { return a.sym != b.sym ? a.sym < b.sym : a.offset < b.offset; });
  if (rela.n) {
    u8 *p = at(SynRelaDyn) + sizeof(Rela) * ctx.numRelative;
    ctx.out.prepare(p - ctx.out.buf, sizeof(Rela) * rela.n);
    memcpy(p, rela.p, sizeof(Rela) * rela.n);
  }
  writeIfuncs(ctx, (Rela *)at(SynRelaDyn) + ctx.numRelative + rela.n);

  ctx.arch->writePlt(ctx);
  for (u32 i = 0; i < ctx.pltSyms.n; ++i)
    ((Rela *)at(SynRelaPlt))[i] = {gotPltEntryVA(ctx, i + 1), ctx.arch->pltRel, slotsOf(ctx, ctx.pltSyms[i]).dynsym, 0};
}

// Tasks

namespace {
struct Task {
  u64 off; // in the file
  enum Kind { Range, ShardOf, Compressed, Eh, Locals, Globals, Relative, GdbIndex, DebugNames } kind;
  u32 a;
  u64 begin, end;
};
} // namespace

// Whether o is one section of the linker, which writeSmall() and others write, and nothing else.
static bool isSynthetic(Ctx &ctx, const OutSec &o) {
  const Vec<RunRef> &runs = ctx.classRuns[o.cls];
  return runs.n == 1 && runs[0].file == ctx.synFile &&
         placedSize(ctx, *ctx.synFile, ctx.synFile->secs[runs[0].first]) == o.size;
}

// The contents of one or all sections with input sections or with an index of the linker
static void addSectionTasks(Ctx &ctx, Vec<Task> &v, const OutSec *only) {
  for (u32 i = 0; i < ctx.outs.size(); ++i) {
    const OutSec &o = ctx.outs[i];
    if (o.type == SHT_NOBITS || (only && only != &o) || isSynthetic(ctx, o))
      continue;
    u64 off = o.off;
    for (u32 k = 0; k < o.compressed.size(); off += o.compressed[k++].size())
      v.push({off, Task::Compressed, i, k, 0});
    if (!o.compressed.empty())
      continue;
    for (u64 b = 0; b < o.size || !b;) {
      u64 e = alignTo(o.off + b + 1, blockSize) - o.off;
      v.push({o.off + b, Task::Range, i, b, e >= o.size ? ~0ull : e});
      b = e;
    }
  }
  for (u32 i = 0; i < ctx.mergedSecs.n; ++i) {
    const Merged &m = *ctx.mergedSecs[i];
    const OutSec &o = ctx.outs[ctx.outOfClass[m.leader->osec]];
    if (o.type == SHT_NOBITS /* -z nosectionheader */ || !o.compressed.empty() || (only && only != &o))
      continue;
    for (u32 s = 0; s < 32; ++s)
      if (m.shards[s].size)
        v.push({fileOffset(ctx, m) + m.shards[s].off, Task::ShardOf, i, s, 0});
  }

  // SECTIONS may have placed an index among other sections.
  auto addIndexTasks = [&](Synthetic index, Task::Kind kind, u32 numTasks) {
    const OutSec &o = *synOut(ctx, index);
    if (o.type == SHT_NOBITS || !o.compressed.empty() || (only && only != &o))
      return;
    for (u32 task = 0; task < numTasks; ++task)
      v.push({o.off + offsetOf(ctx, synSec(ctx, index)), kind, task, 0, 0});
  };
  if (synOut(ctx, SynDebugNames))
    addIndexTasks(SynDebugNames, Task::DebugNames, numDebugNamesTasks());
  if (synOut(ctx, SynGdbIndex))
    addIndexTasks(SynGdbIndex, Task::GdbIndex, numGdbIndexTasks(ctx));
}

static Vec<Task> makeTasks(Ctx &ctx) {
  constexpr u64 small = 64 << 10;
  Vec<Task> v;
  addSectionTasks(ctx, v, nullptr);
  auto perFile = [&](Task::Kind kind, u64 limit, auto size) {
    u64 sum = 0, off = 0;
    for (u32 i = 0, first = 0; i < ctx.liveObjs.n; ++i) {
      sum += size(*ctx.liveObjs[i]);
      if (sum >= limit || i + 1 == ctx.liveObjs.n) {
        v.push({off, kind, 0, first, i + 1});
        first = i + 1;
        off += sum;
        sum = 0;
      }
    }
  };
  if (ctx.syn[SynEhFrame].out >= 0) {
    u32 k = v.n;
    perFile(Task::Eh, 4 * small, [](ObjFile &f) {
      u64 n = 0;
      for (EhSec &e : f.ehs)
        n += e.sec->size;
      return n;
    });
    for (; k < v.n; ++k)
      v[k].off += ctx.syn[SynEhFrame].off;
  }
  if (ctx.syn[SynSymtab].out >= 0) {
    const u64 off = ctx.syn[SynSymtab].off;
    u32 k = v.n;
    perFile(Task::Locals, small / sizeof(ElfSym), [](ObjFile &f) { return f.numLocals; });
    for (; k < v.n; ++k)
      v[k].off = off + v[k].off * sizeof(ElfSym);
    for (u32 c = 0; c < ctx.symChunks.n; ++c)
      v.push({off + ctx.symChunks[c].global * sizeof(ElfSym), Task::Globals, c, 0, 0});
  }
  for (u32 i = 0; i < ctx.relativeWords.n && ctx.numRelative;) {
    u32 n = 0, first = i;
    while (i < ctx.relativeWords.n && n < small / sizeof(Rela))
      n += ctx.relativeWords[i++].rela.n;
    if (n)
      v.push({ctx.syn[SynRelaDyn].off, Task::Relative, 0, first, i});
  }
  std::sort(v.begin(), v.end(), [](const Task &a, const Task &b) { return a.off < b.off; });
  return v;
}

// BYTE and others, over the gaps that they are in
static void writeData(Ctx &ctx, const OutSec &o) {
  for (size_t i = 0; o.type != SHT_NOBITS && o.compressed.empty() && i < o.desc->commands.size(); ++i)
    if (auto *d = getAs<DataCommand>(o.desc->commands[i])) {
      ctx.script->dotBase = absoluteBase; // As in lld, `.` has no value here.
      const u64 v = valueOf(ctx, d->expr());
      memcpy(ctx.out.buf + o.off + d->offset, &v, d->size);
    }
}

static void writeContents(Ctx &ctx, const Task &t) {
  if (t.kind == Task::GdbIndex)
    writeGdbIndex(ctx, ctx.out.buf + t.off, t.a);
  else if (t.kind == Task::DebugNames)
    writeDebugNames(ctx, ctx.out.buf + t.off, t.a);
  else if (t.kind == Task::Range)
    writeRange(ctx, ctx.outs[t.a], t.begin, t.end);
  else
    writeShard(ctx, *ctx.mergedSecs[t.a], ctx.mergedSecs[t.a]->shards[t.begin]);
}

void yauld::compressSections(Ctx &ctx) {
  for (OutSec &o : ctx.outs) {
    Compression c{};
    if (!(o.flags & SHF_ALLOC) && o.name.starts_with(".debug_"))
      c = ctx.arg.debugCompression;
    for (auto &[glob, compression] : ctx.arg.compressSections)
      if (glob.match(o.name))
        c = compression;
    if (!c.type)
      continue;
    if (o.flags & SHF_ALLOC) {
      error(ctx, "--compress-sections: section '" + str(o.name) + "' with the SHF_ALLOC flag cannot be compressed");
      continue;
    }
    if (ctx.e.count)
      continue;
    // addSectionTasks() has no tasks for the other sections of the linker.
    for (int i = 0; i < numSynthetics; ++i)
      if (synOut(ctx, Synthetic(i)) == &o && i != SynDebugNames && i != SynGdbIndex)
        unsupported(ctx, "--compress-sections for " + str(o.name));
    // Write it to a buffer that takes the place of the output file.
    o.align = 1;
    o.off = 0;
    ctx.out.buf = (u8 *)mmap(nullptr, o.size + 1, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (ctx.out.buf == MAP_FAILED)
      fatal(ctx, "cannot allocate memory to compress " + str(o.name));
    Vec<Task> tasks;
    addSectionTasks(ctx, tasks, &o);
    parallelFor(ctx, tasks.n, [&](size_t i) { writeContents(ctx, tasks[i]); });
    writeData(ctx, o);
    o.compressed = compress(ctx, {(char *)ctx.out.buf, o.size}, c);
    munmap(ctx.out.buf, o.size + 1);
    if (o.compressed.empty())
      continue;
    o.size = 0;
    for (string_view part : o.compressed)
      o.size += part.size();
    o.flags |= SHF_COMPRESSED;
  }
  reportDiags(ctx);
  phase(ctx, "compress");
}

void yauld::writeOutput(Ctx &ctx) {
  // If SECTIONS moves the location counter back, a size may be below zero.
  auto isTooLarge = [&](const OutSec &o) { return o.type != SHT_NOBITS && o.size > ctx.fileSize; };
  if (ctx.fileSize > INT64_MAX || std::any_of(ctx.outs.begin(), ctx.outs.end(), isTooLarge)) {
    string s = "output file too large: " + std::to_string(ctx.fileSize) + " bytes\nsection sizes:\n";
    for (const OutSec &o : ctx.outs)
      s += str(o.name) + " " + std::to_string(o.size) + "\n";
    fatal(ctx, s);
  }
  ctx.out.open(ctx, ctx.fileSize);
  Vec<Task> tasks = makeTasks(ctx);
  ctx.fdeEntries = alloc<FdeEntry>(ctx.numFdes);
  atomic<u32> ehLeft{1};
  for (Task &t : tasks)
    ehLeft.fetch_add(t.kind == Task::Eh, relaxed);
  auto ehDone = [&] {
    if (ehLeft.fetch_sub(1) == 1 && synOut(ctx, SynEhFrameHdr))
      writeEhFrameHdr(ctx);
  };
  parallelFor(ctx, tasks.n + 1, [&](size_t i) {
    if (!i) {
      writeSmall(ctx);
      ehDone();
      return;
    }
    const Task &t = tasks[i - 1];
    switch (t.kind) {
    case Task::Range:
    case Task::ShardOf:
    case Task::GdbIndex:
    case Task::DebugNames:
      writeContents(ctx, t);
      break;
    case Task::Compressed: {
      string_view s = ctx.outs[t.a].compressed[t.begin];
      ctx.out.prepare(t.off, s.size());
      memcpy(ctx.out.buf + t.off, s.data(), s.size());
      break;
    }
    case Task::Eh:
      for (u32 k = t.begin; k < t.end; ++k)
        writeEhFrame(ctx, k);
      ehDone();
      break;
    case Task::Locals:
      for (u32 k = t.begin; k < t.end; ++k)
        writeLocals(ctx, *ctx.liveObjs[k]);
      break;
    case Task::Globals:
      writeGlobals(ctx, t.a);
      break;
    case Task::Relative:
      for (u32 k = t.begin; k < t.end; ++k)
        writeRelative(ctx, ctx.relativeWords[k]);
      break;
    }
  });
  for (const OutSec &o : ctx.outs)
    writeData(ctx, o);
  checkErrors(ctx);
  if (!ctx.localOrder.empty()) {
    ElfSym *tab = (ElfSym *)synAt(ctx, SynSymtab);
    const std::vector<ElfSym> old(tab, tab + ctx.localOrder.size());
    for (u32 i = 0; i < old.size(); ++i)
      tab[ctx.localOrder[i]] = old[i];
  }
  phase(ctx, "write");
  if (ctx.arg.buildIdHash) {
    writeBuildId(ctx);
    phase(ctx, "build ID");
  }

  ctx.out.close(ctx);
  phase(ctx, "close");
}
