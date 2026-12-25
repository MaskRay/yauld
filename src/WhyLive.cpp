//===- WhyLive.cpp - --why-live -------------------------------------------===//

// markLive() visits sections in parallel, so what refers to a section first varies. This repeats its walk on one
// thread, in the order of lld, and remembers why each section and symbol is live.

#include "WhyLive.h"
#include "Diagnostics.h"
#include "Digest.h"
#include "LinkerScript.h"
#include "MarkLive.h"
#include "MergeSections.h"
#include "Names.h"
#include "SymbolTables.h"
#include <algorithm>
#include <unordered_map>

using namespace yauld;

namespace {
// Something that is live
struct Item {
  enum Kind : u8 { None, Section, Global, Local } kind = None;
  u32 file = 0;  // of a section or a local symbol: index in Ctx::objs
  u32 index = 0; // in ObjFile::secs, of all symbols, or in ObjFile::syms
  bool operator==(const Item &) const = default;
};
struct ItemHash {
  size_t operator()(const Item &item) const {
    return std::hash<u64>()((u64(item.file) << 32 | item.index) * 4 + item.kind);
  }
};

struct Reason {
  const char *text;
  Item by = {}; // what keeps the item, or None
  // If `by` is a section with a relocation: where. The symbol there takes the place of the section.
  std::optional<u64> offset = {};
};

// lld: MarkLive<true>
class LiveTracer {
public:
  LiveTracer(Ctx &ctx) : ctx(ctx), isLive(ctx.objs.size()) {}
  void run();
  void explain(Item symbol);

private:
  Item sectionItem(const Sec *sec) { return {Item::Section, sec->file, ctx.objs[sec->file]->indexOf(sec)}; }
  // Returns what a symbol table entry of a file stands for.
  Item symbolItem(const ObjFile &file, u32 symIndex);
  Item symbolAt(const Sec *sec, u64 offset);
  const Sec *sectionOf(Item symbol);
  bool isDead(Item symbol);
  string describe(Item item);

  bool setLive(const Sec *sec);
  void markSection(Sec *sec, Item symbol, Reason reason);
  void markSymbol(u32 id, const char *text);
  void markNamed(const string &name, const char *text) { markSymbol(findSymbol(ctx, name), text); }
  void follow(ObjFile &file, const Sec *from, const Rela &rel, bool fromFde);
  void followEhFrame(ObjFile &file, const EhSec &eh);
  void markRoot(ObjFile &file, Sec *sec);
  void visit(Sec *sec);

  Ctx &ctx;
  std::vector<std::vector<bool>> isLive; // by file and index in ObjFile::secs
  std::unordered_map<Item, Reason, ItemHash> reasons;
  std::vector<Sec *> stack;
};
} // namespace

// Items

Item LiveTracer::symbolItem(const ObjFile &file, u32 symIndex) {
  if (symIndex < file.firstGlobal)
    return {Item::Local, file.id, symIndex};
  return {Item::Global, 0, file.symId[symIndex - file.firstGlobal]};
}

// Returns the symbol whose range has the offset in the section, or None.
Item LiveTracer::symbolAt(const Sec *sec, u64 offset) {
  const ObjFile &file = *ctx.objs[sec->file];
  const u32 symIndex = enclosingSymbol(ctx, file, sec, offset, STT_NOTYPE);
  return symIndex ? symbolItem(file, symIndex) : Item{};
}

// Returns the section that defines the symbol, or null.
const Sec *LiveTracer::sectionOf(Item symbol) {
  if (symbol.kind == Item::Global)
    return ctx.symSec[symbol.index];
  const ObjFile &file = *ctx.objs[symbol.file];
  const u32 secIndex = file.secOf(file.syms[symbol.index]);
  return secIndex >= firstSec ? &file.secs[secIndex] : nullptr;
}

bool LiveTracer::isDead(Item symbol) {
  const Sec *sec = sectionOf(symbol);
  if (!sec)
    return false;
  const ObjFile &file = *ctx.objs[sec->file];
  if (!(file.stateOf(sec) & Live))
    return true;
  if (!(sec->flags & SPieces))
    return false;
  const ElfSym &sym = symbol.kind == Item::Global ? elfSym(ctx, symbol.index) : file.syms[symbol.index];
  const Merge &merge = file.merges[sec->relOff];
  return !(merge.hash[pieceAt(merge, sym.value)].load(relaxed) & 1);
}

string LiveTracer::describe(Item item) {
  if (item.kind == Item::Global)
    return fileOf(ctx, item.index) + ":(" + demangleId(ctx, wrappedOf(ctx, item.index)) + ")";
  const ObjFile &file = *ctx.objs[item.file];
  if (item.kind == Item::Local)
    return file.name() + ":(" + symbolName(ctx, file, item.index) + ")";
  if (&file == ctx.commonFile)
    return fileOf(ctx, ctx.commonSyms[item.index - firstSec]) + ":(COMMON)";
  return file.place(&file.secs[item.index]);
}

// The walk

// Returns false if the section is live already.
bool LiveTracer::setLive(const Sec *sec) {
  const ObjFile &file = *ctx.objs[sec->file];
  std::vector<bool> &live = isLive[sec->file];
  live.resize(file.numSecs);
  const u32 secIndex = file.indexOf(sec);
  if (live[secIndex])
    return false;
  live[secIndex] = true;
  return true;
}

// symbol: what the reference is to, or None
void LiveTracer::markSection(Sec *sec, Item symbol, Reason reason) {
  if (!setLive(sec))
    return;
  if (symbol.kind) {
    reasons.try_emplace(symbol, reason);
    reasons.try_emplace(sectionItem(sec), Reason{"contained live symbol", symbol});
  } else {
    reasons.try_emplace(sectionItem(sec), reason);
  }
  if (!(sec->flags & (SPieces | SEh)))
    stack.push_back(sec);
}

void LiveTracer::markSymbol(u32 id, const char *text) {
  if (Sec *sec = id ? ctx.symSec[id] : nullptr)
    markSection(sec, {Item::Global, 0, id}, {text});
}

// Marks what a relocation refers to. (lld: resolveReloc)
void LiveTracer::follow(ObjFile &file, const Sec *from, const Rela &rel, bool fromFde) {
  const Reason reason{"referenced by", sectionItem(from), rel.offset};
  Item symbol = symbolItem(file, rel.sym);
  Sec *sec = const_cast<Sec *>(sectionOf(symbol));
  if (!sec) {
    const u32 id = symbol.kind == Item::Global ? symbol.index : 0;
    if (!id || kindOf(ctx, id) == KDefined)
      return;
    if (kindOf(ctx, id) == KShared && !(ctx.symState[id] & Weak))
      reasons.try_emplace(symbol, reason);
    if (auto it = ctx.startStop.find(id); it != ctx.startStop.end())
      for (Sec *named : it->second)
        markSection(named, {}, reason);
    return;
  }

  if (fromFde && isKeptByCode(*sec))
    return;
  if (symbol.kind == Item::Local && file.syms[rel.sym].type() == STT_SECTION) {
    const u64 offset = file.syms[rel.sym].value + rel.addend;
    if (sec->flags & SPieces && offset >= sec->size)
      return;
    symbol = symbolAt(sec, offset);
  }
  markSection(sec, symbol, reason);
}

void LiveTracer::followEhFrame(ObjFile &file, const EhSec &eh) {
  reasons.try_emplace(sectionItem(eh.sec), Reason{"exception handling frame"});
  const Rela *rels = file.rels(eh.sec);
  for (const EhPiece &cie : eh.cies)
    if (cie.rel != noRel)
      follow(file, eh.sec, rels[cie.rel], /*fromFde=*/false);
  for (const EhPiece &fde : eh.fdes)
    for (u32 i = fde.rel; i < eh.sec->numRel && rels[i].offset < fde.off + fde.size; ++i)
      follow(file, eh.sec, rels[i], /*fromFde=*/true);
}

// Marks the section if nothing has to refer to it.
void LiveTracer::markRoot(ObjFile &file, Sec *sec) {
  if (sec->flags & SRetain) {
    markSection(sec, {}, {"retained"});
    return;
  }
  if (sec->flags & SLinkOrder)
    return;
  if (!(sec->flags & SAlloc) && !sec->group && !sec->isRelocs()) {
    setLive(sec);
    for (Dependent dependent : dependentsOf(file, file.indexOf(sec)))
      setLive(&file.secs[dependent.sec]);
  }
  if (!(sec->flags & SRoot))
    return;
  const bool isReserved = (sec->type >= SHT_INIT_ARRAY && sec->type <= SHT_PREINIT_ARRAY) ||
                          (sec->type == SHT_NOTE && !sec->group) || hasReservedName(file.secName(sec).c_str());
  markSection(sec, {}, {isReserved ? "reserved" : "KEEP in linker script"});
}

void LiveTracer::visit(Sec *sec) {
  ObjFile &file = *ctx.objs[sec->file];
  for (const Rela &rel : std::span(file.rels(sec), sec->numRel))
    follow(file, sec, rel, /*fromFde=*/false);
  if (sec->flags & SHasDependents)
    for (Dependent dependent : dependentsOf(file, file.indexOf(sec)))
      markSection(&file.secs[dependent.sec], {}, {"depended on by section", sectionItem(sec)});
  if (sec->group)
    markSection(&file.secs[sec->group], {}, {"in section group with", sectionItem(sec)});
}

void LiveTracer::run() {
  for (u32 id : ctx.symVector)
    if (ctx.symState[id] & Exported)
      markSymbol(id, "externally visible symbol");
  markNamed(ctx.arg.entry, "entry point");
  markNamed(ctx.arg.init, "initializer function");
  markNamed(ctx.arg.fini, "finalizer function");
  for (const string &name : ctx.arg.undefined)
    markNamed(name, "undefined command line flag");
  for (string_view name : ctx.script->referencedSymbols)
    markNamed(str(name), "referenced by linker script");

  for (ObjFile *file : ctx.liveObjs)
    for (const EhSec &eh : file->ehs)
      followEhFrame(*file, eh);
  auto markRoots = [&](ObjFile &file) {
    for (u32 i = firstSec; i < file.numSecs; ++i)
      if (!(file.state[i].load(relaxed) & Discarded))
        markRoot(file, &file.secs[i]);
  };
  if (ctx.commonFile)
    markRoots(*ctx.commonFile);
  for (ObjFile *file : ctx.liveObjs)
    if (file != ctx.commonFile)
      markRoots(*file);

  while (!stack.empty()) {
    Sec *sec = stack.back();
    stack.pop_back();
    visit(sec);
  }
}

// Prints the chain of reasons for a symbol that is live. (lld: printWhyLive)
void LiveTracer::explain(Item symbol) {
  if (isDead(symbol))
    return;
  string text = "live symbol: " + describe(symbol);
  Item item = symbol;
  for (;;) {
    Reason reason{"no section"};
    if (const auto it = reasons.find(item); it != reasons.end()) {
      reason = it->second;
    } else if (item.kind == Item::Section) {
      // Nothing has to keep a section without SHF_ALLOC.
      reason = {"not allocated"};
    } else if (const Sec *sec = sectionOf(item)) {
      reason = {"in live section", sectionItem(sec)};
    }

    if (!reason.by.kind) {
      text += " (" + string(reason.text) + ")";
      break;
    }
    item = reason.by;
    if (reason.offset)
      if (const Item user = symbolAt(&ctx.objs[item.file]->secs[item.index], *reason.offset); user.kind)
        item = user;
    text += "\n>>> " + string(reason.text) + ": " + describe(item);
  }
  puts(text.c_str());
}

void yauld::printWhyLive(Ctx &ctx) {
  LiveTracer tracer(ctx);
  tracer.run();

  auto isWanted = [&](string_view name) {
    return std::any_of(ctx.arg.whyLive.begin(), ctx.arg.whyLive.end(),
                       [&](const GlobPattern &pattern) { return pattern.match(name); });
  };
  for (u32 id : ctx.symVector)
    if (isWanted(symName(ctx, wrappedOf(ctx, id))))
      tracer.explain({Item::Global, 0, id});
  for (const ObjFile *file : ctx.liveObjs) {
    if (!file->isObject())
      continue;
    for (u32 i = 1; i < file->firstGlobal; ++i) {
      const ElfSym &sym = file->syms[i];
      const bool isDefined = sym.shndx != SHN_UNDEF && !(file->state[file->secOf(sym)].load(relaxed) & Discarded);
      if (isDefined && sym.type() != STT_SECTION && isWanted(file->strtab + sym.name))
        tracer.explain({Item::Local, file->id, i});
    }
  }
}
