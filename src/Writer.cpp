// Writes the output file.
#include "Layout.h"
#include "OutputFile.h"
#include <algorithm>
#include <cerrno>
#include <unordered_map>

void writeDependencyFile(Ctx &ctx) {
  FILE *f = fopen(ctx.arg.dependencyFile.c_str(), "w");
  if (!f)
    fatal(ctx, "cannot open " + ctx.arg.dependencyFile + ": " + strerror(errno));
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
  if (fwrite(s.data(), 1, s.size(), f) != s.size() || fclose(f))
    fatal(ctx, "cannot write " + ctx.arg.dependencyFile);
}

// Relocations

static u64 gotEntryVA(Ctx &ctx, u32 slot) { return synAddr(ctx, SynGot) + 8 * u64(slot - 1); }
static u32 localGot(Ctx &ctx, const ObjFile &f, u32 sym) {
  auto it = std::lower_bound(ctx.localNeeds.begin(), ctx.localNeeds.end(), LocalNeed{f.pos, sym});
  if (it == ctx.localNeeds.end() || *it != LocalNeed{f.pos, sym})
    fatal(ctx, f.name() + ": no GOT entry for a local symbol");
  return ctx.gotEntries.n - (ctx.localNeeds.end() - it) + 1;
}

static u64 targetVA(Ctx &ctx, const ObjFile &f, const Rela &r, u64 sva) {
  if (sva & slowVA) {
    if (r.sym >= f.firstGlobal)
      return (r.type == R_X86_64_PLT32 ? sva & vaMask : 0) + r.addend;
    const Sec &s = f.secs[f.secIdx[f.syms[r.sym].shndx]];
    u64 off = f.syms[r.sym].value + r.addend;
    if (off < s.size)
      return ctx.outs[ctx.outOfClass[s.osec]].addr + mergedOffset(ctx, f, s, off);
    if (off > s.size)
      diag(ctx, scanKey(f, &s, 0),
           f.name() + ":(" + f.secName(&s) + "): offset " + hex(off) + " is outside the section");
    return r.addend; // as lld
  }
  return (sva & vaMask) + r.addend;
}

[[gnu::cold, gnu::noinline]] static void rangeError(Ctx &ctx, const ObjFile &f, const Sec &s, const Rela &r, i64 v,
                                                    i64 min, u64 max) {
  string msg = locationOf(ctx, f, &s, r.offset) + ": relocation " + relocName(r.type) +
               " out of range: " + std::to_string(v) + " is not in [" + std::to_string(min) + ", " +
               std::to_string(max) + "]; references ";
  if (const ElfSym &sym = f.syms[r.sym]; sym.type() == STT_SECTION)
    msg += "section '" + f.secName(&f.secs[f.secOf(sym)]) + "'";
  else
    msg += "'" + symbolName(ctx, f, r.sym) + "'\n>>> defined in " +
           (r.sym < f.firstGlobal ? f.name() : fileOf(ctx, f.symId[r.sym - f.firstGlobal]));
  diag(ctx, {ctx.outs[ctx.outOfClass[s.osec]].addr + f.secOff[f.indexOf(&s)] + r.offset}, msg);
}

// Everything that relocate() leaves open. Returns whether it has handled the next relocation, too.
static bool relocateSlow(Ctx &ctx, const ObjFile &f, const Sec &s, const Rela &r, u8 *loc, u64 p, u64 sva) {
  if (r.type == R_X86_64_NONE)
    return false;
  Target t = targetOf(ctx, f, r.sym);
  u64 sa = targetVA(ctx, f, r, sva);
  auto range = [&](i64 v, i64 min, u64 max) {
    if (v < min || (v > 0 && u64(v) > max))
      rangeError(ctx, f, s, r, v, min, max);
  };
  auto put32 = [&](u8 *at, u64 v) {
    range(v, INT32_MIN, INT32_MAX);
    write<u32>(at, u32(v));
  };
  u64 tp = t.undef ? r.addend : sa - ctx.tlsOffset;
  if (t.tls && !t.undef)
    sa -= ctx.tlsBase; // for relocation types that are not for TLS
  switch (r.type) {
  case R_X86_64_PC8:
    range(sa - p, INT8_MIN, INT8_MAX);
    *loc = u8(sa - p);
    break;
  case R_X86_64_PC16:
    range(sa - p, INT16_MIN, INT16_MAX);
    write<u16>(loc, u16(sa - p));
    break;
  case R_X86_64_PC32:
  case R_X86_64_PLT32:
    put32(loc, sa - p);
    break;
  case R_X86_64_PC64:
    write<u64>(loc, sa - p);
    break;
  case R_X86_64_8:
    range(sa, INT8_MIN, UINT8_MAX);
    *loc = u8(sa);
    break;
  case R_X86_64_16:
    range(sa, INT16_MIN, UINT16_MAX);
    write<u16>(loc, u16(sa));
    break;
  case R_X86_64_32:
    range(sa, 0, UINT32_MAX);
    write<u32>(loc, u32(sa));
    break;
  case R_X86_64_32S:
    put32(loc, sa);
    break;
  case R_X86_64_64:
    if (!t.preempt || (t.undef && !ctx.arg.pie))
      write<u64>(loc, sa);
    break;
  case R_X86_64_GOTPCRELX:
  case R_X86_64_REX_GOTPCRELX:
    if (relaxesGot(ctx, t, loc, r)) {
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
        loc[-3] = (loc[-3] & ~4) | (loc[-3] & 4) >> 2;
        put32(loc, sa + 4);
      }
      break;
    }
    [[fallthrough]];
  case R_X86_64_GOTPCREL:
    put32(loc, gotEntryVA(ctx, t.id ? ctx.slots[t.id].got : localGot(ctx, f, r.sym)) + r.addend - p);
    break;
  case R_X86_64_TPOFF32:
  case R_X86_64_DTPOFF32:
    put32(loc, tp);
    break;
  case R_X86_64_TPOFF64:
  case R_X86_64_DTPOFF64:
    write<u64>(loc, tp);
    break;
  case R_X86_64_GOTTPOFF: {
    if (t.preempt) {
      put32(loc, gotEntryVA(ctx, ctx.slots[t.id].tlsIe) + r.addend - p);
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
      fatal(ctx,
            locationOf(ctx, f, &s, r.offset) + ": R_X86_64_GOTTPOFF must be used in MOVQ or ADDQ instructions only");
    put32(loc, tp + 4);
    break;
  }
  case R_X86_64_TLSGD:
    if (r.offset < 4 || r.offset + 12 > s.size)
      unsupported(ctx, locationOf(ctx, f, &s, r.offset) + ": this R_X86_64_TLSGD sequence");
    if (t.preempt) { // -> mov %fs:0, %rax; add foo@GOTTPOFF(%rip), %rax
      memcpy(loc - 4, "\x64\x48\x8b\x04\x25\0\0\0\0\x48\x03\x05", 12);
      put32(loc + 8, gotEntryVA(ctx, ctx.slots[t.id].tlsIe) + r.addend - p - 8);
    } else { // -> mov %fs:0, %rax; lea foo@TPOFF(%rax), %rax
      memcpy(loc - 4, "\x64\x48\x8b\x04\x25\0\0\0\0\x48\x8d\x80", 12);
      put32(loc + 8, tp + 4);
    }
    return true;
  case R_X86_64_TLSLD: // -> mov %fs:0, %rax with padding
    if (r.offset < 3 || r.offset + 10 > s.size || (loc[4] != 0xe8 && loc[4] != 0xff))
      unsupported(ctx, locationOf(ctx, f, &s, r.offset) + ": this R_X86_64_TLSLD sequence");
    if (loc[4] == 0xff)
      *(loc++ - 3) = 0x66;
    memcpy(loc - 3, "\x66\x66\x66\x64\x48\x8b\x04\x25\0\0\0", 12);
    return true;
  }
  return false;
}

// Applies relocations to the contents at `at`, whose address is va.
static void relocate(Ctx &ctx, const ObjFile &f, const Sec &s, const Rela *r, const Rela *end, u8 *at, u64 va) {
  for (; r != end; ++r) {
    u8 *loc = at + r->offset;
    u64 p = va + r->offset;
    u64 sva = r->sym >= f.firstGlobal ? ctx.symVA[f.symId[r->sym - f.firstGlobal]] : f.localVA[r->sym];
    if ((r->type == R_X86_64_PC32 || r->type == R_X86_64_PLT32) && likely(!(sva & slowVA) && r->offset + 4 <= s.size)) {
      i64 v = (sva & vaMask) + r->addend - p;
      if (unlikely(v != i32(v)))
        rangeError(ctx, f, s, *r, v, INT32_MIN, INT32_MAX);
      write<u32>(loc, u32(v));
    } else if (r->type == R_X86_64_64 && likely(!(sva >> 62) && r->offset + 8 <= s.size)) {
      write<u64>(loc, sva + r->addend);
    } else {
      u32 size = r->type == R_X86_64_NONE || r->type == R_X86_64_PC8 || r->type == R_X86_64_8 ? 1
                 : r->type == R_X86_64_PC16 || r->type == R_X86_64_16                         ? 2
                 : r->type == R_X86_64_64 || r->type == R_X86_64_PC64 || r->type == R_X86_64_TPOFF64 ||
                         r->type == R_X86_64_DTPOFF64
                     ? 8
                     : 4;
      if (r->offset + size > s.size)
        fatal(ctx, locationOf(ctx, f, &s, r->offset) + ": relocation is past the end of the section");
      r += relocateSlow(ctx, f, s, *r, loc, p, sva);
    }
  }
}

// Input sections

static void writeSection(Ctx &ctx, const ObjFile &f, const Sec &s, u8 *at, u64 va) {
  memcpy(at, f.data + s.off, s.size);
  const Rela *r = f.rels(&s);
  relocate(ctx, f, s, r, r + s.numRel, at, va);
}

// Writes the sections of an output section that start in [begin, end) and the gaps after them.
static void writeRange(Ctx &ctx, const OutSec &o, u64 begin, u64 end) {
  u8 *base = ctx.out.buf + o.off;
  int filler = o.flags & SHF_EXECINSTR ? 0xcc : 0;
  Vec<RunRef> &runs = ctx.classRuns[o.cls];
  // Sections of the run before may be empty and start where it ends.
  RunRef *run = std::partition_point(runs.begin(), runs.end(), [&](const RunRef &r) { return r.end < begin; });
  bool started = false;
  u64 pos = 0;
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
        ctx.out.fillGap(o.off + pos, o.off + off, filler);
      if (off >= end)
        return;
      started = true;
      if (!(s.flags & SPieces)) {
        ctx.out.prepare(o.off + off, s.size);
        writeSection(ctx, f, s, base + off, o.addr + off);
      }
      pos = off + placedSize(ctx, f, s);
    }
  }
  if (started)
    ctx.out.fillGap(o.off + pos, o.off + o.size, filler);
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
  u8 *base = ctx.out.buf + synOut(ctx, SynEhFrame)->off;
  u64 va = synAddr(ctx, SynEhFrame), hdr = synAddr(ctx, SynEhFrameHdr);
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
      relocate(ctx, f, s, r, e, at - p.off, va + p.out - p.off);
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
      if (!hdr)
        continue;
      if (d.cie != lastCie) {
        lastCie = d.cie;
        const EhPiece &c = eh.cies[d.cie];
        width = ehPointerSize(fdeEncoding(ctx, f, s, c));
      }
      const u8 *range = data + d.off + 8 + width;
      if (width && d.size >= 8 + 2 * width && std::all_of(range, range + width, [](u8 c) { return !c; })) {
        *entry++ = {INT32_MAX, 0};
        continue;
      }
      const Rela &r = rels[d.rel];
      u64 sva = r.sym >= f.firstGlobal ? ctx.symVA[f.symId[r.sym - f.firstGlobal]] : f.localVA[r.sym];
      *entry++ = {i32((sva & vaMask) + r.addend - hdr), i32(va + d.out - hdr)};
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
  OutSec &o = *synOut(ctx, SynEhFrameHdr);
  u8 *p = ctx.out.buf + o.off;
  ctx.out.prepare(o.off, o.size);
  write<u32>(p, 0x3b031b01); // version 1; pcrel sdata4, udata4, datarel sdata4
  write<u32>(p + 4, u32(synAddr(ctx, SynEhFrame) - o.addr - 4));
  write<u32>(p + 8, u32(end - from));
  memcpy(p + 12, from, (end - from) * sizeof(FdeEntry));
  ctx.out.fillGap(o.off + 12 + (end - from) * sizeof(FdeEntry), o.off + o.size);
}

// Symbol tables

static u32 shndxOf(Ctx &ctx, const ObjFile &f, const Sec &s) {
  return s.flags & SEh ? ctx.outOfSyn[SynEhFrame] + 1 : ctx.outOfClass[s.osec] + 1;
}

static u64 tlsBaseFor(Ctx &ctx, const ObjFile &f) {
  if (!ctx.tlsBase)
    diag(ctx, {f.pos}, f.name() + " has an STT_TLS symbol but doesn't have a PT_TLS segment");
  return ctx.tlsBase;
}

static void writeLocals(Ctx &ctx, const ObjFile &f) {
  ElfSym *out = (ElfSym *)(ctx.out.buf + synOut(ctx, SynSymtab)->off) + f.localStart;
  char *names = (char *)ctx.out.buf + synOut(ctx, SynStrtab)->off;
  u32 name = f.localName;
  ctx.out.prepare((u8 *)out - ctx.out.buf, f.numLocals * sizeof(ElfSym));
  ctx.out.prepare((u8 *)names + name - ctx.out.buf, f.localNameSize);
  for (u32 i = 1; i < f.firstGlobal; ++i) {
    if (!localInSymtab(f, i))
      continue;
    ElfSym s = f.syms[i];
    if (u32 len = f.localLen[i]) {
      memcpy(names + name, f.strtab + s.name, len);
      names[name + len] = 0;
      s.name = name;
      name += len + 1;
    } else
      s.name = 0;
    if (s.shndx < SHN_LORESERVE) {
      u32 sec = f.secIdx[s.shndx];
      s.shndx = sec < firstSec ? u16(SHN_ABS) : shndxOf(ctx, f, f.secs[sec]);
      s.value = (f.localVA[i] & vaMask) - (s.type() == STT_TLS ? tlsBaseFor(ctx, f) : 0);
    }
    *out++ = s;
  }
}

static ElfSym symbolEntry(Ctx &ctx, u32 id, u32 name, bool local) {
  u32 st = ctx.symState[id], bind = local         ? STB_LOCAL
                                    : st & Weak   ? STB_WEAK
                                    : st & Unique ? STB_GNU_UNIQUE
                                                  : STB_GLOBAL;
  bool defined = (st & KindMask) == KDefined;
  ElfSym s{name, u8(bind << 4), u8(visOf(ctx, id)), 0, 0, 0};
  if (!ctx.symDef[id].file) {
    if (defined) {
      s.shndx = ctx.linkerSyms[ctx.symDef[id].sym].out < 0 ? 1 : ctx.linkerSyms[ctx.symDef[id].sym].out + 1;
      s.value = ctx.symVA[id] & vaMask;
    }
    return s;
  }
  const ElfSym &def = elfSym(ctx, id);
  // The dynamic linker resolves an ifunc of a shared library; here it is a function.
  s.info |= ctx.symDef[id].file & dsoBit && def.type() == STT_GNU_IFUNC ? STT_FUNC : def.type();
  if (!(ctx.symDef[id].file & dsoBit))
    s.other |= def.other & ~3;
  if (defined) {
    const Sec *sec = ctx.symSec[id];
    s.shndx = sec ? shndxOf(ctx, *ctx.objs[sec->file], *sec) : u16(SHN_ABS);
    s.value = (ctx.symVA[id] & vaMask) - (def.type() == STT_TLS && sec ? tlsBaseFor(ctx, *ctx.objs[sec->file]) : 0);
    s.size = def.size;
  }
  return s;
}

static void writeGlobals(Ctx &ctx, u32 c) {
  ElfSym *tab = (ElfSym *)(ctx.out.buf + synOut(ctx, SynSymtab)->off);
  char *names = (char *)ctx.out.buf + synOut(ctx, SynStrtab)->off;
  SymChunk s = ctx.symChunks[c], e = c + 1 < ctx.symChunks.n
                                         ? ctx.symChunks[c + 1]
                                         : SymChunk{ctx.numLocalSyms, ctx.numSymtab, synOut(ctx, SynStrtab)->size};
  ctx.out.prepare((u8 *)(tab + s.localized) - ctx.out.buf, (e.localized - s.localized) * sizeof(ElfSym));
  ctx.out.prepare((u8 *)(tab + s.global) - ctx.out.buf, (e.global - s.global) * sizeof(ElfSym));
  ctx.out.prepare((u8 *)names + s.name - ctx.out.buf, e.name - s.name);
  for (size_t i = size_t(c) * symChunkSize, last = std::min<size_t>(ctx.symVector.n, i + symChunkSize); i < last; ++i) {
    u32 id = ctx.symVector[i];
    SymtabPart part = symtabPart(ctx, id);
    if (part == NotInSymtab)
      continue;
    string_view n = symName(ctx, id);
    tab[part == Global ? s.global++ : s.localized++] =
        symbolEntry(ctx, id, n.empty() ? 0 : u32(s.name), part == Localized);
    if (n.empty())
      continue;
    memcpy(names + s.name, n.data(), n.size());
    names[s.name + n.size()] = 0;
    s.name += n.size() + 1;
  }
}

// Headers and small sections

static void writeHeaders(Ctx &ctx) {
  // OutputFile::close() writes the magic number.
  const u8 ident[16] = {0, 0, 0, 0, ELFCLASS64, ELFDATA2LSB, EV_CURRENT};
  Ehdr h{};
  memcpy(h.ident, ident, 16);
  h.ident[EI_OSABI] = ctx.osabi;
  h.type = ctx.arg.pie ? ET_DYN : ET_EXEC;
  h.machine = EM_X86_64;
  h.version = EV_CURRENT;
  h.entry = ctx.entryVA;
  h.phoff = sizeof(Ehdr);
  h.shoff = ctx.shdrOff;
  h.ehsize = sizeof(Ehdr);
  h.phentsize = sizeof(Phdr);
  h.phnum = ctx.phdrs.size();
  h.shentsize = sizeof(Shdr);
  h.shnum = ctx.outs.size() + 1;
  h.shstrndx = ctx.outOfSyn[SynShstrtab] + 1;
  write<Ehdr>(ctx.out.buf, h);
  Phdr *p = (Phdr *)(ctx.out.buf + sizeof(Ehdr));
  for (const OutPhdr &q : ctx.phdrs) {
    Phdr d{q.type, q.flags, 0, 0, 0, 0, 0, q.align};
    if (q.first == -2) {
      d.offset = sizeof(Ehdr);
      d.vaddr = ctx.imageBase + sizeof(Ehdr);
      d.filesz = d.memsz = ctx.headerSize - sizeof(Ehdr);
    } else if (q.first != -3) {
      if (q.first >= 0) {
        d.offset = ctx.outs[q.first].off;
        d.vaddr = ctx.outs[q.first].addr;
      } else
        d.vaddr = ctx.imageBase;
      if (q.last < 0) {
        d.filesz = d.memsz = ctx.headerSize;
      } else {
        const OutSec &l = ctx.outs[q.last];
        d.filesz = l.off - d.offset + (l.type == SHT_NOBITS ? 0 : l.size);
        d.memsz = l.addr + l.size - d.vaddr;
      }
    }
    d.paddr = d.vaddr;
    *p++ = d;
  }
  ctx.out.fillGap((u8 *)p - ctx.out.buf, ctx.headerSize);
  Shdr *s = (Shdr *)(ctx.out.buf + ctx.shdrOff) + 1;
  for (const OutSec &o : ctx.outs)
    *s++ = {o.shName, o.type, o.flags, o.addr, o.off, o.size, o.link, o.info, o.align, o.entsize};
}

// Sections that writeSmall() writes.
static bool isSmall(const OutSec &o) {
  if (o.syn == SynNone)
    return o.cls == OInitArray || o.cls == OFiniArray;
  return o.type != SHT_NOBITS && o.syn != SynEhFrame && o.syn != SynEhFrameHdr && o.syn != SynSymtab &&
         o.syn != SynStrtab;
}

static void writeSmall(Ctx &ctx) {
  ctx.out.prepare(0, ctx.headerSize);
  ctx.out.prepare(ctx.shdrOff, ctx.fileSize - ctx.shdrOff);
  u64 end = ctx.headerSize;
  for (const OutSec &o : ctx.outs) {
    if (o.type == SHT_NOBITS)
      continue;
    ctx.out.fillGap(end, o.off);
    end = o.off + o.size;
    if (isSmall(o)) {
      ctx.out.prepare(o.off, o.size);
      ctx.out.fillGap(o.off, end);
    }
  }
  ctx.out.fillGap(end, ctx.shdrOff + sizeof(Shdr));
  ctx.out.fillGap(synOut(ctx, SynSymtab)->off, synOut(ctx, SynSymtab)->off + sizeof(ElfSym));
  ctx.out.fillGap(synOut(ctx, SynStrtab)->off, synOut(ctx, SynStrtab)->off + 1);
  if (OutSec *o = synOut(ctx, SynEhFrame))
    ctx.out.fillGap(o->off + o->size - 4, o->off + o->size);
  writeHeaders(ctx);
  auto at = [&](Synthetic s) { return synOut(ctx, s) ? ctx.out.buf + synOut(ctx, s)->off : nullptr; };
  auto copy = [&](Synthetic s, const void *p, size_t n) {
    if (synOut(ctx, s))
      memcpy(at(s), p, n);
  };
  copy(SynInterp, ctx.arg.interp.c_str(), ctx.arg.interp.size() + 1);
  copy(SynDynstr, ctx.dynstr.data.data(), ctx.dynstr.data.size());
  copy(SynShstrtab, ctx.shstrtab.data.data(), ctx.shstrtab.data.size());
  copy(SynVerneed, ctx.verneed.p, ctx.verneed.n);
  copy(SynGnuHash, ctx.gnuHash.p, 4 * ctx.gnuHash.n);
  copy(SynHash, ctx.sysvHash.p, 4 * ctx.sysvHash.n);
  copy(SynRelrDyn, ctx.relr.p, 8 * ctx.relr.n);
  copy(SynDynamic, ctx.dynamicEntries.p, 16 * ctx.dynamicEntries.n);
  if (u8 *p = at(SynGnuProperty)) {
    const u32 note[] = {4, 16, NT_GNU_PROPERTY_TYPE_0, 0x554e47, GNU_PROPERTY_X86_FEATURE_1_AND, 4, ctx.features, 0};
    memcpy(p, note, sizeof note);
  }
  if (ctx.hasFileSym) {
    u32 i = ctx.symChunks[0].localized - 1;
    ctx.out.prepare(synOut(ctx, SynSymtab)->off + i * sizeof(ElfSym), sizeof(ElfSym));
    ((ElfSym *)at(SynSymtab))[i] = {0, STT_FILE, 0, SHN_ABS, 0, 0};
  }

  u8 *versym = at(SynVersym);
  for (u32 i = 0; i < ctx.dynSyms.n; ++i) {
    u32 id = ctx.dynSyms[i].id, ver = VER_NDX_GLOBAL;
    ((ElfSym *)at(SynDynsym))[i + 1] = symbolEntry(ctx, id, ctx.dynSyms[i].name, false);
    if (kindOf(ctx, id) == KShared) {
      const DsoFile &d = dsoOf(ctx, id);
      u32 v = d.versionOf(ctx.symDef[id].sym);
      ver = v == VER_NDX_GLOBAL ? v : d.vernaux[v];
    } else if (kindOf(ctx, id) != KDefined)
      ver = 0;
    if (versym)
      write<u16>(versym + 2 * (i + 1), ver);
  }

  Vec<Rela> rela;
  for (const DynReloc &r : ctx.dynRelocs)
    rela.push({ctx.outs[ctx.outOfClass[r.sec->osec]].addr + offsetOf(ctx, *r.sec) + r.off, R_X86_64_64,
               ctx.slots[r.sym].dynsym, r.addend});
  u8 *got = at(SynGot);
  for (u32 i = 0; i < ctx.gotEntries.n; ++i) {
    const GotEntry &g = ctx.gotEntries[i];
    if (g.id && ctx.symFlags[g.id].load(relaxed) & Preempt)
      rela.push(
          {gotEntryVA(ctx, i + 1), u32(g.tpOff ? R_X86_64_TPOFF64 : R_X86_64_GLOB_DAT), ctx.slots[g.id].dynsym, 0});
    else if (g.id)
      write<u64>(got + 8 * i, ctx.symVA[g.id] & vaMask);
    else {
      const ObjFile &f = *ctx.liveObjs[g.local.file];
      Rela r{0, 0, g.local.sym, 0};
      write<u64>(got + 8 * i, targetVA(ctx, f, r, f.localVA[g.local.sym]));
    }
  }
  std::sort(rela.begin(), rela.end(),
            [](const Rela &a, const Rela &b) { return a.sym != b.sym ? a.sym < b.sym : a.offset < b.offset; });
  copy(SynRelaDyn, rela.p, sizeof(Rela) * rela.n);

  for (const Sec *s : ctx.initFini) {
    const OutSec &o = ctx.outs[ctx.outOfClass[s->osec]];
    writeSection(ctx, *ctx.objs[s->file], *s, ctx.out.buf + o.off + offsetOf(ctx, *s), o.addr + offsetOf(ctx, *s));
  }

  if (u8 *gotPlt = at(SynGotPlt))
    write<u64>(gotPlt, synAddr(ctx, SynDynamic));
  if (!ctx.pltSyms.n)
    return;
  u64 lazy = synAddr(ctx, SynPlt), gp = synAddr(ctx, SynGotPlt);
  u8 *header = at(SynPlt);
  memcpy(header, "\xff\x35\0\0\0\0\xff\x25\0\0\0\0\x0f\x1f\x40", 16);
  write<u32>(header + 2, u32(gp - lazy + 2));
  write<u32>(header + 8, u32(gp - lazy + 4));
  for (u32 i = 0; i < ctx.pltSyms.n; ++i) {
    u64 slot = gotPltEntryVA(ctx, i + 1), entry = pltEntryVA(ctx, i + 1), lazyEntry = lazy + 16 + 16 * u64(i);
    u8 *p = header + 16 + 16 * u64(i);
    if (ibt(ctx)) {
      memcpy(p, "\xf3\x0f\x1e\xfa\x68\0\0\0\0\xe9\0\0\0\0\x66\x90", 16);
      write<u32>(p + 5, i);
      write<u32>(p + 10, u32(lazy - lazyEntry - 14));
      u8 *q = at(SynPltSec) + 16 * u64(i);
      memcpy(q, "\xf3\x0f\x1e\xfa\xff\x25\0\0\0\0\x66\x0f\x1f\x44\0", 16);
      write<u32>(q + 6, u32(slot - entry - 10));
    } else {
      memcpy(p, "\xff\x25\0\0\0\0\x68\0\0\0\0\xe9\0\0\0", 16);
      write<u32>(p + 2, u32(slot - entry - 6));
      write<u32>(p + 7, i);
      write<u32>(p + 12, u32(lazy - lazyEntry - 16));
    }
    write<u64>(at(SynGotPlt) + 8 * (3 + u64(i)), ibt(ctx) ? lazyEntry : entry + 6);
    ((Rela *)at(SynRelaPlt))[i] = {slot, R_X86_64_JUMP_SLOT, ctx.slots[ctx.pltSyms[i]].dynsym, 0};
  }
}

// Tasks

struct Task {
  u64 off; // in the file
  enum Kind { Range, ShardOf, Eh, Locals, Globals } kind;
  u32 a;
  u64 begin, end;
};

static Vec<Task> makeTasks(Ctx &ctx) {
  constexpr u64 block = 2 << 20, small = 64 << 10;
  Vec<Task> v;
  for (u32 i = 0; i < ctx.outs.size(); ++i) {
    const OutSec &o = ctx.outs[i];
    if (o.cls < 0 || o.type == SHT_NOBITS || isSmall(o))
      continue;
    for (u64 b = 0; b < o.size || !b;) {
      u64 e = alignTo(o.off + b + 1, block) - o.off;
      v.push({o.off + b, Task::Range, i, b, e >= o.size ? ~0ull : e});
      b = e;
    }
  }
  for (u32 i = 0; i < ctx.mergedSecs.n; ++i) {
    const Merged &m = *ctx.mergedSecs[i];
    for (u32 s = 0; s < 32; ++s)
      if (m.shards[s].size)
        v.push({fileOffset(ctx, m) + m.shards[s].off, Task::ShardOf, i, s, 0});
  }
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
  if (OutSec *eh = synOut(ctx, SynEhFrame)) {
    u32 k = v.n;
    perFile(Task::Eh, 4 * small, [](ObjFile &f) {
      u64 n = 0;
      for (EhSec &e : f.ehs)
        n += e.sec->size;
      return n;
    });
    for (; k < v.n; ++k)
      v[k].off += eh->off;
  }
  u32 k = v.n;
  perFile(Task::Locals, small / sizeof(ElfSym), [](ObjFile &f) { return f.numLocals; });
  for (; k < v.n; ++k)
    v[k].off = synOut(ctx, SynSymtab)->off + v[k].off * sizeof(ElfSym);
  for (u32 c = 0; c < ctx.symChunks.n; ++c)
    v.push({synOut(ctx, SynSymtab)->off + ctx.symChunks[c].global * sizeof(ElfSym), Task::Globals, c, 0, 0});
  std::sort(v.begin(), v.end(), [](const Task &a, const Task &b) { return a.off < b.off; });
  return v;
}

// Without an STT_FILE symbol, localized symbols follow the other local symbols of their file.
static void groupLocals(Ctx &ctx) {
  ElfSym *tab = (ElfSym *)(ctx.out.buf + synOut(ctx, SynSymtab)->off);
  std::vector<std::vector<ElfSym>> groups;
  std::unordered_map<u32, u32> groupOf; // by the id of the file
  auto group = [&](u32 file) -> std::vector<ElfSym> & {
    auto [it, inserted] = groupOf.try_emplace(file, groups.size());
    if (inserted)
      groups.emplace_back();
    return groups[it->second];
  };
  u32 i = 1;
  for (ObjFile *f : ctx.liveObjs)
    if (f->numLocals) {
      group(f->id).assign(tab + i, tab + i + f->numLocals);
      i += f->numLocals;
    }
  if (i == ctx.numLocalSyms)
    return;
  for (u32 id : ctx.symVector)
    if (symtabPart(ctx, id) == Localized)
      group(ctx.symDef[id].file).push_back(tab[i++]);
  ElfSym *out = tab + 1;
  for (auto &g : groups)
    out = std::copy(g.begin(), g.end(), out);
}

void writeOutput(Ctx &ctx) {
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
      writeRange(ctx, ctx.outs[t.a], t.begin, t.end);
      break;
    case Task::ShardOf:
      writeShard(ctx, *ctx.mergedSecs[t.a], ctx.mergedSecs[t.a]->shards[t.begin]);
      break;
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
    }
  });
  checkErrors(ctx);
  if (!ctx.hasFileSym && synOut(ctx, SynSymtab))
    groupLocals(ctx);
  phase(ctx, "write");

  ctx.out.close(ctx);
  phase(ctx, "close");
}
