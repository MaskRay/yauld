//===- MapFile.cpp - -Map, --print-map and --cref -------------------------===//

// Threads write the lines of the runs of input sections, which are then printed in order. (lld: MapFile.cpp)

#include "MapFile.h"
#include "Arch.h"
#include "Diagnostics.h"
#include "Layout.h"
#include "LinkerScript.h"
#include "Reports.h"
#include "SymbolTables.h"
#include <algorithm>
#include <cerrno>
#include <unordered_map>

using namespace yauld;

namespace {
// A symbol with a line below its input section.
struct MapSymbol {
  const ObjFile *file;
  u32 secIndex;
  u32 symIndex;
  u64 va;
};
// By position in Ctx::liveObjs
using SymbolsOfFiles = std::vector<std::vector<MapSymbol>>;

// The order in which the objects refer to the symbols of shared libraries, by symbol id
using CopyOrder = std::unordered_map<u32, u32>;

// Some lines of the map.
struct Text {
  string text;
  // The load address minus the address
  u64 lmaOffset = 0;

  void addLine(u64 va, u64 size, u64 align, const char *indent, string_view what) {
    char buf[80];
    const int length = snprintf(buf, sizeof buf, "%16lx %16lx %8lx %5lu %s", va, va + lmaOffset, size, align, indent);
    text.append(buf, length);
    text += what;
    text += '\n';
  }
  void addSection(u64 va, u64 size, u64 align, const string &file, string_view name) {
    addLine(va, size, align, "        ", file + ":(" + str(name) + ")");
  }
  void addSymbol(u64 va, u64 size, const string &name) { addLine(va, size, 1, "                ", name); }
};
} // namespace

// Returns the symbols of a file by section and address.
static std::vector<MapSymbol> collectSymbols(Ctx &ctx, const ObjFile &file) {
  std::vector<MapSymbol> symbols;
  // As in lld, there are none of binary files and those of the linker.
  if (!file.isObject())
    return symbols;

  for (u32 i = 1; i < file.numSyms; ++i) {
    u32 defIndex = i;
    u64 va;
    if (i < file.firstGlobal) {
      va = file.localVA[i];
    } else {
      const u32 id = file.symId[i - file.firstGlobal];
      const SymDef def = ctx.symDef[id];
      if (kindOf(ctx, id) != KDefined || def.file != file.id)
        continue;
      // With --wrap=foo, the symbol of the definition of foo is __wrap_foo and that of __real_foo is foo.
      if (def.sym != i && file.symId[def.sym - file.firstGlobal] == id)
        continue;
      defIndex = def.sym;
      va = ctx.symVA[id];
    }

    const ElfSym &sym = file.syms[defIndex];
    const u32 secIndex = file.secOf(sym);
    if (sym.type() == STT_SECTION || secIndex < firstSec || !(file.state[secIndex].load(relaxed) & Live))
      continue;
    if (file.secs[secIndex].flags & (SPieces | SEh) || isCanonical(ctx, file, defIndex))
      continue;

    const u64 base = sym.type() == STT_TLS ? ctx.tlsBase : 0;
    symbols.push_back({&file, secIndex, i, addressOf(va) - base});
  }
  std::stable_sort(symbols.begin(), symbols.end(), [](const MapSymbol &a, const MapSymbol &b) {
    return a.secIndex != b.secIndex ? a.secIndex < b.secIndex : a.va < b.va;
  });
  return symbols;
}

// Returns the symbols of one section.
static std::span<const MapSymbol> symbolsOf(const std::vector<MapSymbol> &symbols, u32 secIndex) {
  auto [begin, end] = std::equal_range(symbols.begin(), symbols.end(), MapSymbol{nullptr, secIndex, 0, 0},
                                       [](const MapSymbol &a, const MapSymbol &b) { return a.secIndex < b.secIndex; });
  return {begin, end};
}

// Writes a section for copy relocations. Aliases are in the order in which the objects refer to them.
static void writeCopy(Ctx &ctx, Text &text, u32 secIndex, const CopyOrder &order) {
  std::vector<std::pair<u32, u32>> ids;
  for (const CopiedSym &copied : ctx.copiedSyms) {
    auto it = order.find(copied.id);
    if (copied.sec == secIndex && it != order.end())
      ids.push_back({it->second, copied.id});
  }
  std::sort(ids.begin(), ids.end());

  const Sec &sec = ctx.copyFile->secs[secIndex];
  const u64 va = ctx.outs[ctx.outOfClass[sec.osec]].addr + offsetOf(ctx, sec);
  text.addSection(va, placedSize(ctx, *ctx.copyFile, sec), 1u << sec.p2align, "<internal>",
                  ctx.copyFile->secName(&sec));
  for (auto [_, id] : ids)
    text.addSymbol(va, elfSym(ctx, id).size, demangleId(ctx, id));
}

// Writes the CIEs and then the FDEs. Pieces that are adjacent in the input are one line.
static void writeEhPieces(Ctx &ctx, Text &text) {
  // As in lld, the addresses start at that of the output section.
  const u64 addr = outOf(ctx, synSec(ctx, SynEhFrame).osec)->addr;
  const ObjFile *file = nullptr;
  const EhSec *section = nullptr;
  EhPiece line{};
  auto flush = [&] {
    if (section)
      text.addSection(addr + line.out, line.size, 1, file->name(), file->secName(section->sec) + "+" + hex(line.off));
  };

  for (auto pieces : {&EhSec::cies, &EhSec::fdes})
    for (const ObjFile *obj : ctx.liveObjs)
      for (const EhSec &eh : obj->ehs) {
        if (!(obj->stateOf(eh.sec) & Live))
          continue;
        for (const EhPiece &piece : eh.*pieces) {
          if (piece.out == dead)
            continue;
          if (section == &eh && line.off + line.size == piece.off) {
            line.size += piece.size;
            continue;
          }
          flush();
          file = obj;
          section = &eh;
          line = piece;
        }
      }
  flush();
}

// Writes the lines for a section of the linker.
static void writeSynthetic(Ctx &ctx, Text &text, Synthetic syn, u32 align) {
  auto addSection = [&](u64 offset, u64 size) {
    text.addSection(synAddr(ctx, syn) + offset, size, align, "<internal>", ctx.synFile->names[firstSec + syn]);
  };
  if (syn == SynEhFrame) {
    writeEhPieces(ctx, text);
    return;
  }
  if (syn == SynGotPlt) {
    // lld has a second section for ifuncs.
    const u64 size = 8 * ctx.numGotPlt;
    if (ctx.numGotPlt)
      addSection(0, size);
    if (ctx.ifuncs.size)
      addSection(size, 8 * ctx.ifuncs.size);
    return;
  }
  addSection(0, synSec(ctx, syn).size);

  // Below a PLT are the functions whose address is that of their entry.
  if (syn == SynIplt)
    for (const Ifunc &ifunc : ctx.ifuncs) {
      if (!ifunc.isCanonical)
        continue;
      const string name =
          ifunc.id ? demangleId(ctx, ifunc.id) : symbolName(ctx, fileOfIfunc(ctx, ifunc), ifunc.local.sym);
      text.addSymbol(pltEntryVA(ctx, ifunc.plt), 0, name);
    }
  if (syn == (ctx.arch->pltSec ? SynPltSec : SynPlt))
    for (u32 i = 0; i < ctx.pltSyms.size; ++i) {
      const u32 id = ctx.pltSyms[i];
      if (isOfDso(ctx, id) && kindOf(ctx, id) == KDefined)
        text.addSymbol(pltEntryVA(ctx, i + 1), 0, demangleId(ctx, id));
    }
}

// Returns the symbols of a section and of those that --icf has folded into it, by address, or none if nothing has
// been folded into it.
static std::vector<MapSymbol> symbolsWithFolded(Ctx &ctx, const ObjFile &file, const Sec &sec,
                                                const SymbolsOfFiles &symbols, std::span<const MapSymbol> own) {
  std::vector<MapSymbol> all;
  auto precedes = [&](const Ctx::FoldedSec &folded, const Sec *kept) {
    const u32 pos = ctx.objs[folded.kept->file]->pos;
    return pos != file.pos ? pos < file.pos : folded.kept < kept;
  };
  auto folded = std::lower_bound(ctx.folded.begin(), ctx.folded.end(), &sec, precedes);
  for (; folded != ctx.folded.end() && folded->kept == &sec; ++folded) {
    if (all.empty())
      all.assign(own.begin(), own.end());
    const ObjFile &foldedFile = *ctx.objs[folded->sec->file];
    const std::span<const MapSymbol> more = symbolsOf(symbols[foldedFile.pos], foldedFile.indexOf(folded->sec));
    all.insert(all.end(), more.begin(), more.end());
  }
  std::sort(all.begin(), all.end(), [](const MapSymbol &a, const MapSymbol &b) {
    return std::tuple(a.va, a.file->pos, a.symIndex) < std::tuple(b.va, b.file->pos, b.symIndex);
  });
  return all;
}

// Writes the sections of a run, and their symbols.
static void writeRun(Ctx &ctx, Text &text, const OutSec &out, const RunRef &run, const SymbolsOfFiles &symbols,
                     const CopyOrder &order) {
  const ObjFile &file = *run.file;
  if (&file == ctx.copyFile) {
    writeCopy(ctx, text, run.first, order);
    return;
  }
  if (&file == ctx.synFile) {
    writeSynthetic(ctx, text, Synthetic(run.first - firstSec), 1u << file.secs[run.first].p2align);
    return;
  }

  for (u32 i = run.first; i <= run.last; ++i) {
    const Sec &sec = file.secs[i];
    if (sec.osec != out.cls || !hasPlace(ctx, file, i))
      continue;
    const u64 va = out.addr + file.secOff[i];
    const u64 size = placedSize(ctx, file, sec);
    if (&file == ctx.commonFile) {
      const u32 id = ctx.commonSyms[i - firstSec];
      text.addSection(va, size, 1u << sec.p2align, fileOf(ctx, id), "COMMON");
      text.addSymbol(va, size, demangleId(ctx, id));
      continue;
    }

    // Merged sections belong to no file.
    const string name = sec.flags & SPieces || &sec == ctx.attributes ? "<internal>" : file.name();
    text.addSection(va, size, 1u << placedAlign(ctx, file, sec), name, file.secName(&sec));
    std::span<const MapSymbol> own = symbolsOf(symbols[file.pos], i);
    const std::vector<MapSymbol> all = symbolsWithFolded(ctx, file, sec, symbols, own);
    if (!all.empty())
      own = all;
    for (const MapSymbol &symbol : own)
      text.addSymbol(symbol.va, sizeOf(ctx, *symbol.file, symbol.symIndex),
                     symbolName(ctx, *symbol.file, symbol.symIndex));
  }
}

// -Map (lld: writeMapFile)
static void writeMap(Ctx &ctx, FILE *file) {
  SymbolsOfFiles symbols(ctx.liveObjs.size);
  parallelFor(ctx, ctx.liveObjs.size, [&](size_t pos) { symbols[pos] = collectSymbols(ctx, *ctx.liveObjs[pos]); });

  CopyOrder order;
  if (ctx.copiedSyms.size)
    for (const ObjFile *obj : ctx.liveObjs)
      for (u32 i = obj->firstGlobal; i < obj->numSyms; ++i) {
        const u32 id = obj->symId[i - obj->firstGlobal];
        if (isOfDso(ctx, id))
          order.try_emplace(id, order.size());
      }

  // The lines, in order
  struct Part {
    const OutSec *out;
    // Null if the part is not about input sections: then the text is complete.
    const RunRef *run;
    Text text;
  };
  std::vector<Part> parts;
  auto addPart = [&](const OutSec &out, const RunRef *run) -> Text & {
    parts.push_back({&out, run, {"", loadAddress(ctx, out) - out.addr}});
    return parts.back().text;
  };
  const OutSec *lastOut = nullptr;
  auto addAssignment = [&](const Assignment &assignment, const char *indent) {
    // A PROVIDE that defines nothing
    if (assignment.provide && !assignment.id)
      return;
    // The load address is that of the last output section, or 0 before the first one.
    if (!lastOut)
      parts.push_back({nullptr, nullptr, {"", -assignment.addr}});
    Text &text = lastOut ? addPart(*lastOut, nullptr) : parts.back().text;
    text.addLine(assignment.addr, assignment.size, 1, indent, assignment.text);
  };

  for (Command command : ctx.script->commands) {
    if (auto *assignment = getAs<Assignment>(command)) {
      addAssignment(*assignment, "");
      continue;
    }
    const OutputDesc &desc = *std::get<OutputDesc *>(command);
    const OutSec &out = *outOf(ctx, desc.cls);
    lastOut = &out;
    addPart(out, nullptr).addLine(out.addr, out.size, out.align, "", out.name);
    for (const auto &inner : desc.commands) {
      if (auto *input = getAs<InputDesc>(inner)) {
        for (u32 i = 0; i < input->num; ++i)
          addPart(out, &ctx.classRuns[out.cls][input->first + i]);
      } else if (auto *assignment = getAs<Assignment>(inner)) {
        addAssignment(*assignment, "        ");
      } else if (auto *data = getAs<DataCommand>(inner)) {
        addPart(out, nullptr).addLine(out.addr + data->offset, data->size, 1, "        ", data->text);
      }
    }
  }

  auto writePart = [&](size_t i) {
    Part &part = parts[i];
    if (part.run)
      writeRun(ctx, part.text, *part.out, *part.run, symbols, order);
  };
  parallelFor(ctx, parts.size(), writePart, 16);
  fputs("             VMA              LMA     Size Align Out     In      Symbol\n", file);
  for (const Part &part : parts)
    fwrite(part.text.text.data(), 1, part.text.text.size(), file);
}

// Writes for each global symbol the file that defines it, and the others that refer to it.
static void writeCref(Ctx &ctx, FILE *file) {
  struct Entry {
    u32 id;
    std::vector<const ObjFile *> references;
  };
  std::vector<Entry> table;
  std::unordered_map<u32, u32> indices; // by symbol id
  for (const ObjFile *obj : ctx.liveObjs) {
    if (!obj->isObject())
      continue;
    for (u32 i = obj->firstGlobal; i < obj->numSyms; ++i) {
      const u32 id = obj->symId[i - obj->firstGlobal];
      const u32 kind = kindOf(ctx, id);
      const bool isListed = kind == KShared || (kind == KDefined && unfilteredPart(ctx, id) != Localized);
      if (!isListed)
        continue;

      auto [it, isNew] = indices.try_emplace(id, table.size());
      if (isNew)
        table.push_back({id, {}});
      std::vector<const ObjFile *> &references = table[it->second].references;
      if (obj->id != ctx.symDef[id].file && (references.empty() || references.back() != obj))
        references.push_back(obj);
    }
  }

  fprintf(file, "\nCross Reference Table\n\n%-49s %s\n", "Symbol", "File");
  for (const Entry &entry : table) {
    fprintf(file, "%-49s %s\n", demangleId(ctx, entry.id).c_str(), fileOf(ctx, entry.id).c_str());
    for (const ObjFile *obj : entry.references)
      fprintf(file, "%-49s %s\n", "", obj->name().c_str());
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
