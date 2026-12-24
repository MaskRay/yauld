// --Map, --print-map and --cref (lld: MapFile.cpp)
#include "Layout.h"
#include "LinkerScript.h"
#include <algorithm>
#include <cerrno>
#include <unordered_map>

using namespace yauld;

namespace {
struct MapSym {
  const ObjFile *file;
  u32 sec, sym; // in the file
  u64 va;
};
struct Text {
  string s;
  u64 lmaOffset = 0; // load address minus address
  void line(u64 va, u64 size, u64 align, const char *indent, string_view what) {
    char buf[80];
    s.append(buf, snprintf(buf, sizeof buf, "%16lx %16lx %8lx %5lu %s", va, va + lmaOffset, size, align, indent));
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
  for (u32 i = 1; i < f.numSyms && f.isObject(); ++i) { // lld lists none of those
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
    v.push_back({&f, s, i, addressOf(va) - (sym.type() == STT_TLS ? ctx.tlsBase : 0)});
  }
  std::stable_sort(v.begin(), v.end(), [](auto &a, auto &b) { return a.sec != b.sec ? a.sec < b.sec : a.va < b.va; });
  return v;
}

using CopyOrder = std::unordered_map<u32, u32>; // of the symbols of shared libraries, by id
static void writeCopy(Ctx &ctx, Text &t, u32 sec, const CopyOrder &order);
static void writeSynthetic(Ctx &ctx, Text &t, Synthetic s, u32 align);

using SymsOfFile = std::vector<std::vector<MapSym>>; // by position in liveObjs
static std::span<const MapSym> symbolsOf(const std::vector<MapSym> &syms, u32 sec) {
  auto [begin, end] = std::equal_range(syms.begin(), syms.end(), MapSym{nullptr, sec, 0, 0},
                                       [](const MapSym &a, const MapSym &b) { return a.sec < b.sec; });
  return {begin, end};
}

static void writeRun(Ctx &ctx, Text &t, const OutSec &o, const RunRef &run, const SymsOfFile &syms,
                     const CopyOrder &order) {
  const ObjFile &f = *run.file;
  if (&f == ctx.copyFile)
    return writeCopy(ctx, t, run.first, order);
  if (&f == ctx.synFile)
    return writeSynthetic(ctx, t, Synthetic(run.first - firstSec), 1u << f.secs[run.first].p2align);
  for (u32 i = run.first; i <= run.last; ++i) {
    const Sec &s = f.secs[i];
    if (s.osec != o.cls || !hasPlace(ctx, f, i))
      continue;
    u64 va = o.addr + f.secOff[i];
    if (&f == ctx.commonFile) {
      u32 id = ctx.commonSyms[i - firstSec];
      const u64 size = placedSize(ctx, f, s);
      t.section(va, size, 1u << s.p2align, fileOf(ctx, id), "COMMON");
      t.symbol(va, size, demangleId(ctx, id));
      continue;
    }
    t.section(va, placedSize(ctx, f, s), 1u << placedAlign(ctx, f, s), s.flags & SPieces ? "<internal>" : f.name(),
              f.secName(&s));
    std::span<const MapSym> own = symbolsOf(syms[f.pos], i);
    std::vector<MapSym> all;
    auto folded =
        std::lower_bound(ctx.folded.begin(), ctx.folded.end(), &s, [&](const Ctx::FoldedSec &a, const Sec *b) {
          return std::pair(ctx.objs[a.kept->file]->pos, a.kept) < std::pair(f.pos, (Sec *)b);
        });
    for (; folded != ctx.folded.end() && folded->kept == &s; ++folded) {
      if (all.empty())
        all.assign(own.begin(), own.end());
      const ObjFile &g = *ctx.objs[folded->sec->file];
      std::span<const MapSym> more = symbolsOf(syms[g.pos], g.indexOf(folded->sec));
      all.insert(all.end(), more.begin(), more.end());
    }
    if (!all.empty()) {
      std::sort(all.begin(), all.end(), [](auto &a, auto &b) {
        return std::tuple(a.va, a.file->pos, a.sym) < std::tuple(b.va, b.file->pos, b.sym);
      });
      own = all;
    }
    for (const MapSym &m : own)
      t.symbol(m.va, sizeOf(ctx, *m.file, m.sym), symbolName(ctx, *m.file, m.sym));
  }
}

// A section for a copy relocation. Aliases are in the order in which the objects refer to them.
static void writeCopy(Ctx &ctx, Text &t, u32 sec, const CopyOrder &order) {
  std::vector<std::pair<u32, u32>> ids;
  for (const CopiedSym &c : ctx.copiedSyms)
    if (auto it = order.find(c.id); c.sec == sec && it != order.end())
      ids.push_back({it->second, it->first});
  std::sort(ids.begin(), ids.end());
  const Sec &s = ctx.copyFile->secs[sec];
  u64 va = ctx.outs[ctx.outOfClass[s.osec]].addr + offsetOf(ctx, s);
  t.section(va, placedSize(ctx, *ctx.copyFile, s), 1u << s.p2align, "<internal>", ctx.copyFile->secName(&s));
  for (auto [_, id] : ids)
    t.symbol(va, elfSym(ctx, id).size, demangleId(ctx, id));
}

// Adjacent pieces are one line.
static void writeEhPieces(Ctx &ctx, Text &t) {
  const u64 addr = outOf(ctx, synSec(ctx, SynEhFrame).osec)->addr; // As in lld, that of the output section.
  const ObjFile *file = nullptr;
  const EhSec *sec = nullptr;
  EhPiece last{};
  auto flush = [&] {
    if (sec)
      t.section(addr + last.out, last.size, 1, file->name(), file->secName(sec->sec) + "+" + hex(last.off));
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

static void writeSynthetic(Ctx &ctx, Text &t, Synthetic s, u32 align) {
  auto section = [&](u64 off, u64 size) {
    t.section(synAddr(ctx, s) + off, size, align, "<internal>", ctx.synFile->names[firstSec + s]);
  };
  switch (s) {
  case SynEhFrame:
    return writeEhPieces(ctx, t);
  case SynGotPlt: // lld has a second one for ifuncs
    if (ctx.numGotPlt)
      section(0, 8 * ctx.numGotPlt);
    if (ctx.ifuncs.n)
      section(8 * ctx.numGotPlt, 8 * ctx.ifuncs.n);
    return;
  default:
    section(0, synSec(ctx, s).size);
  }
  // Functions whose address is a PLT entry
  if (s == SynIplt)
    for (const Ifunc &i : ctx.ifuncs)
      if (i.isCanonical)
        t.symbol(pltEntryVA(ctx, i.plt), 0,
                 i.id ? demangleId(ctx, i.id) : symbolName(ctx, fileOfIfunc(ctx, i), i.local.sym));
  if (s == (ctx.arch->pltSec ? SynPltSec : SynPlt))
    for (u32 i = 0; i < ctx.pltSyms.n; ++i)
      if (u32 id = ctx.pltSyms[i]; isOfDso(ctx, id) && kindOf(ctx, id) == KDefined)
        t.symbol(pltEntryVA(ctx, i + 1), 0, demangleId(ctx, id));
}

static void writeMap(Ctx &ctx, FILE *file) {
  SymsOfFile syms(ctx.liveObjs.n);
  parallelFor(ctx, ctx.liveObjs.n, [&](size_t i) { syms[i] = symbolsOf(ctx, *ctx.liveObjs[i]); });
  CopyOrder order;
  for (ObjFile *f : ctx.liveObjs)
    for (u32 i = f->firstGlobal; ctx.copiedSyms.n && i < f->numSyms; ++i)
      if (u32 id = f->symId[i - f->firstGlobal]; isOfDso(ctx, id))
        order.try_emplace(id, order.size());

  struct Part {
    const OutSec *out;
    const RunRef *run; // null: the line of the output section
    Text text;
  };
  std::vector<Part> parts;
  auto add = [&](const OutSec *o, const RunRef *run, u64 addr = 0) -> Text & { // addr: used if o is null
    parts.push_back({o, run, {"", o ? loadAddress(ctx, *o) - o->addr : -addr}});
    return parts.back().text;
  };
  const OutSec *last = nullptr;
  auto addAssignment = [&](const Assignment &a, const char *indent) {
    if (!a.provide || a.id)
      add(last, nullptr, a.addr).line(a.addr, a.size, 1, indent, a.text);
  };
  for (Command c : ctx.script->commands) {
    if (auto *a = getAs<Assignment>(c)) {
      addAssignment(*a, "");
      continue;
    }
    const OutputDesc &desc = *std::get<OutputDesc *>(c);
    const OutSec &o = *(last = outOf(ctx, desc.cls));
    add(&o, nullptr).line(o.addr, o.size, o.align, "", o.name);
    for (auto &command : desc.commands)
      if (auto *in = getAs<InputDesc>(command))
        for (u32 i = 0; i < in->num; ++i)
          add(&o, &ctx.classRuns[o.cls][in->first + i]);
      else if (auto *a = getAs<Assignment>(command))
        addAssignment(*a, "        ");
      else if (auto *d = getAs<DataCommand>(command))
        add(&o, nullptr).line(o.addr + d->offset, d->size, 1, "        ", d->text);
  }
  parallelFor(
      ctx, parts.size(),
      [&](size_t i) {
        if (Part &p = parts[i]; p.run)
          writeRun(ctx, p.text, *p.out, *p.run, syms, order);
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
    for (u32 i = f->firstGlobal; i < f->numSyms && f->isObject(); ++i) {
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
  FILE *file = openReport(ctx, path.empty() ? "-" : path);
  if (!file)
    return;
  if (!path.empty())
    writeMap(ctx, file);
  if (ctx.arg.cref)
    writeCref(ctx, file);
  closeReport(ctx, file, path);
}
