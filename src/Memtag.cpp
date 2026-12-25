//===- Memtag.cpp - Tagged global variables -------------------------------===//

// AArch64 programs may tag the memory of global variables (-fsanitize=memtag-globals). The relocations of a section of
// type SHT_AARCH64_MEMTAG_GLOBALS_STATIC name the symbols that its file accesses with a tag. The dynamic loader sets
// the tags according to .memtag.globals.dynamic.
// https://github.com/ARM-software/abi-aa/blob/main/memtagabielf64/memtagabielf64.rst

#include "Memtag.h"
#include "Arch.h"
#include "Crel.h"
#include "DWARF.h"
#include "DynamicSections.h"
#include "Layout.h"
#include "OutputSections.h"
#include "SymbolTables.h"
#include <algorithm>
#include <unordered_map>

using namespace yauld;
using dwarf::appendULEB;

bool yauld::hasMemtag(Ctx &ctx) { return ctx.arg.memtagMode && ctx.arch->machine == EM_AARCH64; }

// Returns the key of a symbol in Ctx::taggedSyms.
static u64 keyOf(const ObjFile &file, u32 symIndex) {
  if (symIndex >= file.firstGlobal)
    return file.symId[symIndex - file.firstGlobal];
  return u64(file.pos + 1) << 32 | symIndex;
}

bool yauld::isTagged(Ctx &ctx, const ObjFile &file, u32 symIndex) {
  return !ctx.taggedSyms.empty() && ctx.taggedSyms.contains(keyOf(file, symIndex));
}

bool yauld::isTagged(Ctx &ctx, const GotEntry &entry) {
  if (ctx.taggedSyms.empty())
    return false;
  return ctx.taggedSyms.contains(entry.id ? entry.id : keyOf(*ctx.liveObjs[entry.local.file], entry.local.sym));
}

// Counts the references of the relocations for a section. (lld: addTaggedSymbolReferences)
static void addReferences(Ctx &ctx, const ObjFile &file, const Shdr &relocs,
                          std::unordered_map<u32, u32> &numReferences) {
  if (relocs.type == SHT_REL) {
    error(ctx, "non-RELA relocations are not allowed with memtag globals");
    return;
  }
  for (const Rela &rel : readRelocs(ctx, file, relocs)) {
    if (rel.sym >= file.numSyms)
      fatal(ctx, file.name() + ": invalid symbol index");
    // Symbols of the linker, functions and TLS symbols have no tags.
    if (rel.sym < file.firstGlobal) {
      if (file.syms[rel.sym].type() == STT_OBJECT)
        ctx.taggedSyms.insert(keyOf(file, rel.sym));
      continue;
    }
    const u32 id = file.symId[rel.sym - file.firstGlobal];
    if (typeOf(ctx, id) == STT_OBJECT)
      ++numReferences[id];
  }
}

// A symbol is tagged if each file that has it says so: an access without the tag would fault. (lld:
// createTaggedSymbols)
void yauld::findTaggedSymbols(Ctx &ctx) {
  const bool isStatic = !ctx.arg.relocatable && !ctx.arg.shared && !synSec(ctx, SynInterp).type;
  if (!hasMemtag(ctx) || isStatic)
    return;
  std::unordered_map<u32, u32> numReferences;
  for (const ObjFile *file : ctx.liveObjs)
    for (u32 i = 1; i < file->numShdrs; ++i) {
      const Shdr &shdr = file->shdrs[i];
      const bool isRelocs = shdr.type == SHT_RELA || shdr.type == SHT_REL || shdr.type == SHT_CREL;
      if (isRelocs && shdr.info < file->numShdrs && file->shdrs[shdr.info].type == SHT_AARCH64_MEMTAG_GLOBALS_STATIC)
        addReferences(ctx, *file, shdr, numReferences);
    }

  if (!numReferences.empty())
    for (const ObjFile *file : ctx.liveObjs)
      for (u32 id : std::span(file->symId, file->numSyms - file->firstGlobal)) {
        const auto it = numReferences.find(id);
        if (it != numReferences.end() && !it->second--)
          numReferences.erase(it);
      }
  if (!numReferences.empty() && ctx.arg.applyDynamicRelocs)
    error(ctx, "--apply-dynamic-relocs cannot be used with MTE globals");
  for (const auto &[id, left] : numReferences)
    ctx.taggedSyms.insert(id);
  if (ctx.arg.relocatable || ctx.taggedSyms.empty())
    return;

  auto isLive = [&](const Sec *sec) { return !sec || ctx.objs[sec->file]->stateOf(sec) & Live; };
  for (u32 id : ctx.symVector)
    if (ctx.taggedSyms.contains(id) && kindOf(ctx, id) == KDefined && isLive(ctx.symSec[id]))
      ctx.taggedGlobals.push_back({&ctx.symVA[id], symName(ctx, id), elfSym(ctx, id).size});
  for (const ObjFile *file : ctx.liveObjs)
    for (u32 i = 1; i < file->firstGlobal; ++i) {
      const ElfSym &sym = file->syms[i];
      const u32 secIndex = file->secOf(sym);
      if (sym.type() == STT_OBJECT && isTagged(ctx, *file, i) && secIndex != noSec && isLive(&file->secs[secIndex]))
        ctx.taggedGlobals.push_back({&file->localVA[i], {file->strtab + sym.name, file->localLen[i]}, sym.size});
    }
}

// Encodes .memtag.globals.dynamic: for each global the distance to the one before, and the size.
static string encodeGlobals(Ctx &ctx) {
  constexpr u64 granuleSize = 16;
  constexpr u32 numSizeBits = 3; // of a size next to the distance
  string encoded;
  u64 end = 0; // of the last global
  for (const TaggedGlobal &global : ctx.taggedGlobals) {
    const u64 addr = addressOf(*global.va);
    const u64 distance = (addr - end) / granuleSize << numSizeBits;
    const u64 size = global.size / granuleSize;
    if (size < 1 << numSizeBits) {
      appendULEB(encoded, distance | size);
    } else {
      appendULEB(encoded, distance);
      appendULEB(encoded, size - 1);
    }
    end = addr + global.size;
  }
  return encoded;
}

bool yauld::layoutTaggedGlobals(Ctx &ctx) {
  if (!synOut(ctx, SynMemtagGlobals))
    return false;
  assignValues(ctx);
  std::stable_sort(ctx.taggedGlobals.begin(), ctx.taggedGlobals.end(),
                   [](const TaggedGlobal &a, const TaggedGlobal &b) { return addressOf(*a.va) < addressOf(*b.va); });
  const u64 size = encodeGlobals(ctx).size();
  if (size == synSec(ctx, SynMemtagGlobals).size)
    return false;
  resizeSynthetic(ctx, SynMemtagGlobals, size);
  // It has the size.
  if (synOut(ctx, SynDynamic))
    layoutDynamic(ctx);
  return true;
}

// lld: createMemtagGlobalDescriptors
static void checkTaggedGlobals(Ctx &ctx) {
  for (const TaggedGlobal &global : ctx.taggedGlobals) {
    const string prefix = "of the tagged symbol \"" + str(global.name) + "\" ";
    const u64 addr = addressOf(*global.va);
    if (addr <= 16)
      errorOrWarn(ctx, "address " + prefix + "falls in the ELF header. This is indicative of a compiler/linker bug");
    if (addr % 16)
      errorOrWarn(ctx, "address " + prefix + "at " + hex(addr) + "\" is not granule (16-byte) aligned");
    if (!global.size)
      errorOrWarn(ctx, "size " + prefix + "is not allowed to be zero");
    if (global.size % 16)
      errorOrWarn(ctx, "size " + prefix + "(size " + hex(global.size) + ") is not granule (16-byte) aligned");
  }
}

void yauld::writeTaggedGlobals(Ctx &ctx) {
  if (ctx.taggedGlobals.empty())
    return;
  checkTaggedGlobals(ctx);
  const string encoded = encodeGlobals(ctx);
  memcpy(synAt(ctx, SynMemtagGlobals), encoded.data(), encoded.size());

  // Their relative relocations are in .rela.dyn, and the words are 0 even if the other ones are in .relr.dyn. The
  // dynamic loader takes the tag from the start of the symbol: if the address is outside of the symbol, the word has
  // the distance to the start. (lld: addRelativeReloc)
  for (const RelativeWords &words : ctx.relativeWords) {
    const u64 secOff = ctx.outs[ctx.outOfClass[words.sec->osec]].off + offsetOf(ctx, *words.sec);
    if (words.sec == &synSec(ctx, SynGot)) {
      for (u32 i : words.rela)
        write<u64>(ctx.out.buf + secOff + 8 * i, 0);
      continue;
    }
    const ObjFile &file = *ctx.objs[words.sec->file];
    for (u32 i : words.rela) {
      const Rela &rel = file.rels(words.sec)[i];
      if (!isTagged(ctx, file, rel.sym))
        continue;
      const bool isOutside = u64(rel.addend) >= sizeOf(ctx, file, rel.sym);
      write<u64>(ctx.out.buf + secOff + rel.offset, isOutside ? -rel.addend : 0);
    }
  }
}
