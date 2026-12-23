// --Map, --print-map and --cref (lld: MapFile.cpp)
#include "Layout.h"
#include <algorithm>
#include <cerrno>
#include <unordered_map>

using namespace yauld;

namespace {
struct MapSym {
  u32 sec, sym; // in the file
  u64 va;
};
struct Text {
  string s;
  void line(u64 va, u64 size, u64 align, const char *indent, string_view what) {
    char buf[80];
    s.append(buf, snprintf(buf, sizeof buf, "%16lx %16lx %8lx %5lu %s", va, va, size, align, indent));
    (s += what) += '\n';
  }
  void section(u64 va, u64 size, u64 align, const string &file, string_view name) {
    line(va, size, align, "        ", file + ":(" + str(name) + ")");
  }
  void symbol(u64 va, u64 size, const string &name) { line(va, size, 1, "                ", name); }
};
} // namespace

// The symbols with a line below an input section of their file, by section and address
static std::vector<MapSym> symbolsOf(Ctx &ctx, const ObjFile &f) {
  std::vector<MapSym> v;
  for (u32 i = 1; i < f.numSyms; ++i) {
    const ElfSym &sym = f.syms[i];
    u32 s = f.secOf(sym);
    if (sym.type() == STT_SECTION || s < firstSec || !(f.state[s].load(relaxed) & Live) ||
        f.secs[s].flags & (SPieces | SEh) || isCanonical(ctx, f, i))
      continue;
    u64 va;
    if (i < f.firstGlobal) {
      va = f.localVA[i];
    } else {
      u32 id = f.symId[i - f.firstGlobal];
      if (kindOf(ctx, id) != KDefined || ctx.symDef[id].file != f.id || ctx.symDef[id].sym != i)
        continue;
      va = ctx.symVA[id];
    }
    v.push_back({s, i, addressOf(va) - (sym.type() == STT_TLS ? ctx.tlsBase : 0)});
  }
  std::stable_sort(v.begin(), v.end(), [](auto &a, auto &b) { return a.sec != b.sec ? a.sec < b.sec : a.va < b.va; });
  return v;
}

static void writeRun(Ctx &ctx, Text &t, const OutSec &o, const RunRef &run, const std::vector<MapSym> &syms) {
  const ObjFile &f = *run.file;
  for (u32 i = run.first; i <= run.last; ++i) {
    const Sec &s = f.secs[i];
    if (s.osec != o.cls || !hasPlace(ctx, f, i))
      continue;
    u64 va = o.addr + f.secOff[i];
    if (&f == ctx.liveObjs[0] && i - firstSec < ctx.commonSyms.n) {
      u32 id = ctx.commonSyms[i - firstSec];
      t.section(va, s.size, 1u << s.p2align, fileOf(ctx, id), "COMMON");
      t.symbol(va, s.size, demangleId(ctx, id));
      continue;
    }
    t.section(va, placedSize(ctx, f, s), 1u << placedAlign(ctx, f, s), s.flags & SPieces ? "<internal>" : f.name(),
              f.shdrs ? f.secName(&s) : str(o.name) /* the version string */);
    auto sym = std::partition_point(syms.begin(), syms.end(), [&](const MapSym &m) { return m.sec < i; });
    for (; sym != syms.end() && sym->sec == i; ++sym)
      t.symbol(sym->va, sizeOf(ctx, f, sym->sym), symbolName(ctx, f, sym->sym));
  }
}

// Of a class, the sections for copy relocations. Aliases are in the order in which the objects refer to them.
static void writeCopies(Ctx &ctx, Text &t, const OutSec &o) {
  std::unordered_map<u32, u32> order; // by symbol id
  for (ObjFile *f : ctx.liveObjs)
    for (u32 i = f->firstGlobal; i < f->numSyms; ++i)
      if (u32 id = f->symId[i - f->firstGlobal]; isOfDso(ctx, id))
        order.try_emplace(id, order.size());
  for (u32 i = 0; i < ctx.copiedSyms.n;) {
    const CopiedSym &c = ctx.copiedSyms[i];
    std::vector<std::pair<u32, u32>> ids;
    do {
      if (auto it = order.find(ctx.copiedSyms[i].id); it != order.end())
        ids.push_back({it->second, it->first});
    } while (++i < ctx.copiedSyms.n && ctx.copiedSyms[i].alias);
    if (int(c.cls) != o.cls)
      continue;
    std::sort(ids.begin(), ids.end());
    t.section(o.addr + c.off, elfSym(ctx, c.id).size, c.align, "<internal>", o.name);
    for (auto [_, id] : ids)
      t.symbol(o.addr + c.off, elfSym(ctx, id).size, demangleId(ctx, id));
  }
}

// Adjacent pieces are one line.
static void writeEhPieces(Ctx &ctx, Text &t, const OutSec &o) {
  const ObjFile *file = nullptr;
  const EhSec *sec = nullptr;
  EhPiece last{};
  auto flush = [&] {
    if (sec)
      t.line(o.addr + last.out, last.size, 1, "        ",
             file->name() + ":(" + file->secName(sec->sec) + "+" + hex(last.off) + ")");
  };
  for (auto pieces : {&EhSec::cies, &EhSec::fdes})
    for (const ObjFile *f : ctx.liveObjs)
      for (const EhSec &eh : f->ehs) {
        if (!(f->stateOf(eh.sec) & Live))
          continue;
        for (const EhPiece &p : eh.*pieces) {
          if (p.out == dead)
            continue;
          if (sec == &eh && last.off + last.size == p.off) {
            last.size += p.size;
            continue;
          }
          flush();
          file = f;
          sec = &eh;
          last = p;
        }
      }
  flush();
}

static void writeSynthetic(Ctx &ctx, Text &t, const OutSec &o) {
  auto section = [&](u64 off, u64 size) { t.section(o.addr + off, size, o.align, "<internal>", o.name); };
  switch (o.syn) {
  case SynEhFrame:
    return writeEhPieces(ctx, t, o);
  case SynRelroPadding:
    return section(0, 0);
  case SynGotPlt: // lld has a second one for ifuncs
    if (ctx.numGotPlt)
      section(0, 8 * ctx.numGotPlt);
    if (ctx.ifuncs.n)
      section(8 * ctx.numGotPlt, 8 * ctx.ifuncs.n);
    return;
  default:
    section(0, o.size);
  }
  // Functions whose address is a PLT entry
  if (o.syn == SynIplt)
    for (const Ifunc &i : ctx.ifuncs)
      if (i.isCanonical)
        t.symbol(pltEntryVA(ctx, i.plt), 0,
                 i.id ? demangleId(ctx, i.id) : symbolName(ctx, fileOfIfunc(ctx, i), i.local.sym));
  if (o.syn == (usesPltSec(ctx) ? SynPltSec : SynPlt))
    for (u32 i = 0; i < ctx.pltSyms.n; ++i)
      if (u32 id = ctx.pltSyms[i]; isOfDso(ctx, id) && kindOf(ctx, id) == KDefined)
        t.symbol(pltEntryVA(ctx, i + 1), 0, demangleId(ctx, id));
}

static void writeMap(Ctx &ctx, FILE *file) {
  std::vector<std::vector<MapSym>> syms(ctx.liveObjs.n); // by position in liveObjs
  parallelFor(ctx, ctx.liveObjs.n, [&](size_t i) { syms[i] = symbolsOf(ctx, *ctx.liveObjs[i]); });

  struct Part {
    const OutSec *out;
    const RunRef *run; // null: all but the runs
    Text text;
  };
  std::vector<Part> parts;
  for (const OutSec &o : ctx.outs) {
    parts.push_back({&o, nullptr, {}});
    parts.back().text.line(o.addr, o.size, o.align, "", o.name);
    if (o.cls < 0) {
      writeSynthetic(ctx, parts.back().text, o);
      continue;
    }
    for (const RunRef &r : ctx.classRuns[o.cls])
      parts.push_back({&o, &r, {}});
    if (ctx.copiedSyms.n && (o.cls == OBss || o.cls == OBssRelRo)) {
      parts.push_back({&o, nullptr, {}});
      writeCopies(ctx, parts.back().text, o);
    }
  }
  parallelFor(
      ctx, parts.size(),
      [&](size_t i) {
        if (Part &p = parts[i]; p.run)
          writeRun(ctx, p.text, *p.out, *p.run, syms[p.run->file->pos]);
      },
      16);
  fputs("             VMA              LMA     Size Align Out     In      Symbol\n", file);
  for (const Part &p : parts)
    fwrite(p.text.s.data(), 1, p.text.s.size(), file);
}

// For each global symbol the file that defines it and the others that refer to it
static void writeCref(Ctx &ctx, FILE *file) {
  std::unordered_map<u32, u32> index; // by symbol id
  std::vector<std::pair<u32, std::vector<const ObjFile *>>> table;
  for (const ObjFile *f : ctx.liveObjs)
    for (u32 i = f->firstGlobal; i < f->numSyms; ++i) {
      u32 id = f->symId[i - f->firstGlobal], kind = kindOf(ctx, id);
      if (kind == KDefined ? symtabPart(ctx, id) == Localized : kind != KShared)
        continue;
      auto [it, inserted] = index.try_emplace(id, table.size());
      if (inserted)
        table.push_back({id, {}});
      if (auto &files = table[it->second].second; f->id != ctx.symDef[id].file && (files.empty() || files.back() != f))
        files.push_back(f);
    }
  fprintf(file, "\nCross Reference Table\n\n%-49s %s\n", "Symbol", "File");
  for (auto &[id, files] : table) {
    fprintf(file, "%-49s %s\n", demangleId(ctx, id).c_str(), fileOf(ctx, id).c_str());
    for (const ObjFile *f : files)
      fprintf(file, "%-49s %s\n", "", f->name().c_str());
  }
}

void yauld::writeMapAndCref(Ctx &ctx) {
  const string &path = ctx.arg.mapFile;
  if (path.empty() && !ctx.arg.cref)
    return;
  FILE *file = path.empty() || path == "-" ? stdout : fopen(path.c_str(), "w");
  if (!file) {
    error(ctx, "cannot open " + path + ": " + strerror(errno));
    return;
  }
  if (!path.empty())
    writeMap(ctx, file);
  if (ctx.arg.cref)
    writeCref(ctx, file);
  if ((file == stdout ? fflush : fclose)(file))
    error(ctx, "cannot write " + path + ": " + strerror(errno));
}
