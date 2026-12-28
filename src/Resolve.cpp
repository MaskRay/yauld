//===- Resolve.cpp - Symbol resolution ------------------------------------===//

// The main thread resolves the symbols of one file after another, exactly in the order of lld, while other threads
// digest the files. An undefined symbol may extract a member of an archive at once, in the middle of a file. A stack
// of the files that are being read takes the place of recursion.

#include "Resolve.h"
#include "Diagnostics.h"
#include "Digest.h"
#include "InputFiles.h"
#include "LinkerScript.h"
#include "Names.h"
#include "ScriptSections.h"
#include <algorithm>
#include <span>
#include <utility>

using namespace yauld;

// How many symbols ahead symState is prefetched
constexpr u32 prefetchDistance = 8;

// Insertion

static u32 insertId(Ctx &ctx, u32 id) {
  if (!(ctx.symState[id] & Inserted)) {
    ctx.symState[id] |= Inserted;
    ctx.symVector.push(id);
  }
  return id;
}

u32 yauld::insertSymbol(Ctx &ctx, string_view name) {
  const size_t at = name.find('@');
  if (likely(at == string_view::npos))
    return insertId(ctx, intern(ctx, name));
  // foo@@v is a definition of foo.
  const bool isDefault = name.substr(at).starts_with("@@");
  const u32 id = insertId(ctx, intern(ctx, isDefault ? name.substr(0, at) : name));
  ctx.symState[id] |= Versioned;
  ctx.versionedNames[id] = name;
  return id;
}

// index: that of the symbol among the global ones. Names with '@' have no ids yet.
static u32 insertGlobal(Ctx &ctx, ObjFile &file, u32 index) {
  u32 &id = file.symId[index];
  if (likely(id))
    return insertId(ctx, id);
  id = insertSymbol(ctx, file.strtab + file.syms[file.firstGlobal + index].name);
  return id;
}

// Returns whether the file is for the target. (lld: isCompatible)
template <class T> static bool waitDigest(Ctx &ctx, T &file) {
  auto isDigested = [&] { return file.digestState.load(acquire) >= DigestDone; };
  // Help with other files if another thread works on this one.
  while (!isDigested())
    if (!digestNow(ctx, file) && !digestNext(ctx))
      spinUntil(isDigested);
  if (likely(file.digestState.load(relaxed) == DigestDone))
    return true;

  string other = ctx.arg.bfdName.empty() ? ctx.arg.emulation : ctx.arg.bfdName;
  if (other.empty() && ctx.liveObjs.size)
    other = ctx.liveObjs[0]->name();
  else if (other.empty() && ctx.liveDsos.size)
    other = ctx.liveDsos[0]->name();
  errorOrWarn(ctx, file.name() + " is incompatible" + (other.empty() ? "" : " with " + other));
  return false;
}

// Definitions and references of objects

// Returns Weak, Unique or 0 for an element of ObjFile::symInfo.
static u32 bindingOf(u8 info) {
  if (info & IWeak)
    return Weak;
  return info & IUnique ? Unique : 0;
}

// lld: Symbol::resolve(CommonSymbol)
static void resolveCommon(Ctx &ctx, const ObjFile &file, u32 index) {
  const u32 symIndex = file.firstGlobal + index;
  const ElfSym &sym = file.syms[symIndex];
  const u8 info = file.symInfo[index];
  const u32 id = file.symId[index];
  u32 state = mergeVisibility(ctx.symState[id], info & IVis) | UsedInObj;
  const u32 kind = state & KindMask;
  if (!sym.value || sym.value >= UINT32_MAX)
    errorOrWarn(ctx, file.name() + ": common symbol '" + str(symName(ctx, id)) +
                         "' has invalid alignment: " + std::to_string(sym.value));

  if (state & IsCommon) {
    if (ctx.arg.warnCommon)
      warn(ctx, "multiple common of " + str(symName(ctx, id)));
    Common &common = ctx.commons[id];
    common.align = std::max(common.align, sym.value);
    if (common.size < sym.size) {
      common.size = sym.size;
      ctx.symDef[id] = {file.id, symIndex};
    }
  } else if (kind == KDefined && !(state & Weak)) {
    if (ctx.arg.warnCommon)
      warn(ctx, "common " + str(symName(ctx, id)) + " is overridden");
  } else {
    const u64 sharedSize = kind == KShared ? u64(elfSym(ctx, id).size) : 0;
    ctx.commons[id] = {sym.value, std::max(u64(sym.size), sharedSize), sym.type()};
    state = (state & ~(KindMask | BindingMask)) | KDefined | IsCommon | bindingOf(info);
    ctx.symDef[id] = {file.id, symIndex};
    traceSymbol(ctx, id, state, file.id, "common definition of");
  }
  ctx.symState[id] = state;
}

// Whether a definition replaces what a symbol is so far. (lld: Symbol::shouldReplace)
static bool replaces(u8 info, u32 state) {
  if ((state & KindMask) != KDefined)
    return true;
  // A common symbol gives way to every definition that is not weak, and a weak one to a global one.
  if (state & IsCommon)
    return !(info & IWeak);
  return state & BindingMask && !(info & (IWeak | IUnique));
}

// lld: Symbol::resolve(Defined)
static void resolveDefined(Ctx &ctx, const ObjFile &file, u32 index) {
  const u8 info = file.symInfo[index];
  const u32 id = file.symId[index];
  u32 state = mergeVisibility(ctx.symState[id], info & IVis) | UsedInObj;
  if (unlikely(state & IsCommon && ctx.arg.warnCommon))
    warn(ctx, "common " + str(symName(ctx, id)) + " is overridden");
  if (replaces(info, state)) {
    state = (state & ~(KindMask | BindingMask | IsCommon)) | KDefined | bindingOf(info);
    ctx.symDef[id] = {file.id, file.firstGlobal + index};
    traceSymbol(ctx, id, state, file.id, "definition of");
  }
  ctx.symState[id] = state;
}

// Reports what digest() has found about an object that becomes part of the link.
static void checkObject(Ctx &ctx, const ObjFile &file) {
  if (file.problem)
    failFile(ctx, file, file.problem);
  if (file.needsExecStack)
    errorOrWarn(ctx, file.name() + ": requires an executable stack, but -z execstack is not specified");
  if (ctx.arg.icf == Config::FoldSafe && file.addrsig && !file.shdrs[file.addrsig].link)
    warn(ctx, file.name() + ": --icf=safe conservatively ignores SHT_LLVM_ADDRSIG [index " +
                  std::to_string(file.addrsig) + "] with sh_link=0 (likely created using objcopy or ld -r)");
  for (const Dependent &dependent : file.dependents) {
    const Sec &sec = file.secs[dependent.sec];
    const Sec &linked = file.secs[dependent.on];
    if (sec.flags & SLinkOrder && linked.flags & (SPieces | SEh))
      error(ctx, "a section " + file.secName(&sec) + " with SHF_LINK_ORDER should not refer a non-regular section: " +
                     file.name() + ":(" + file.secName(&linked) + ")");
  }
}

// lld: ObjFile::parse up to the undefined symbols, which resolveStack() handles because they may extract other files.
// cause, from: ResolveFrame::cause and from
static void beginObject(Ctx &ctx, ObjFile &file, u32 cause = 0, u32 from = 0) {
  file.extracted = true;
  // Sorting by the call graph works on descriptions.
  if (file.callGraph && ctx.arg.callGraphSort)
    ctx.script->hasDescriptions = true;
  if (ctx.arg.trace)
    puts(file.name().c_str());
  checkObject(ctx, file);
  if (file.hasDependentLibraries)
    findDependentLibraries(ctx, file);
  for (Group &group : file.groups) {
    if (!group.signature)
      continue;
    group.kept = !(ctx.symState[group.signature] & ComdatKept);
    ctx.symState[group.signature] |= ComdatKept;
  }
  file.pos = ctx.liveObjs.size;
  ctx.liveObjs.push(&file);

  // The order of insertion is that of the symbol table.
  const u32 numGlobals = file.numSyms - file.firstGlobal;
  for (u32 i = 0; i < numGlobals; ++i) {
    if (i + prefetchDistance < numGlobals)
      prefetch(&ctx.symState[file.symId[i + prefetchDistance]]);
    insertGlobal(ctx, file, i);
  }
  for (u32 i = 0; i < numGlobals; ++i) {
    const u8 info = file.symInfo[i];
    if (!(info & IDefined))
      continue;
    if (unlikely(info & ICommon))
      resolveCommon(ctx, file, i);
    else
      resolveDefined(ctx, file, i);
  }
  ctx.resolveStack.push({&file, 0, false, cause, from});
}

// lld: Symbol::resolve(Undefined). Returns the file to extract, or null. ref: the reference, whose file is 0 if an
// option refers to the symbol
static ObjFile *resolveUndefined(Ctx &ctx, u32 id, u8 info, SymDef ref) {
  u32 state = mergeVisibility(ctx.symState[id], info & IVis);
  const u32 kind = state & KindMask;
  const u32 binding = bindingOf(info);
  const bool isFromDso = ref.file & dsoBit;
  ObjFile *extracted = nullptr;
  traceSymbol(ctx, id, state, ref.file, "reference to");
  if (kind == KNone || (kind == KShared && info & IVis)) {
    state = (state & ~(KindMask | BindingMask)) | KUndef | binding;
    ctx.symDef[id] = ref;
  } else if (kind == KLazy) {
    if (binding == Weak)
      state = withType((state & ~BindingMask) | Weak, ref.file ? elfSym(ctx, ref).type() : 0);
    else
      extracted = ctx.objs[ctx.symDef[id].file];
  } else if (kind != KDefined && !isFromDso) {
    // The symbol is weak if all references are.
    if (binding != Weak || !(state & Referenced))
      state = (state & ~BindingMask) | binding;
    // A reference from a file is better in messages than one from an option.
    if (!ctx.symDef[id].file)
      ctx.symDef[id] = ref;
  }
  ctx.symState[id] = state;
  return extracted;
}

// Extraction

// frame: that of an object that has been extracted, together with those that it needs
static void recordExtraction(Ctx &ctx, const ResolveFrame &frame) {
  const u32 file = ctx.symDef[frame.cause].file;
  if (!ctx.arg.whyExtract.empty())
    ctx.extractions.push_back({fileName(ctx, frame.from), file, frame.cause});
  const bool isBackward = frame.file->order < orderOf(ctx, frame.from);
  if (ctx.arg.warnBackrefs && isBackward && !(ctx.symState[frame.cause] & Weak))
    ctx.backrefs.try_emplace(frame.cause, Backref{frame.from, file, ctx.nextBackref++});
}

// A definition in a later archive, too, makes the extraction of the earlier one harmless.
static void dismissBackref(Ctx &ctx, u32 id) {
  if (kindOf(ctx, id) == KDefined && !(ctx.symState[id] & IsCommon))
    ctx.backrefs.erase(id);
}

namespace {
// An object that is to be extracted, and what for. See ResolveFrame.
struct Extract {
  ObjFile *file = nullptr; // or null
  u32 cause = 0;
  u32 from = 0;
};
} // namespace

// Inserts the definitions of a lazy object, up to the first one that a file has referred to. (lld: ObjFile::parseLazy)
static Extract resolveLazy(Ctx &ctx, ResolveFrame &frame) {
  ObjFile &file = *frame.file;
  const u32 numGlobals = file.numSyms - file.firstGlobal;
  while (frame.next < numGlobals && !file.extracted) {
    const u32 i = frame.next++;
    if (i + prefetchDistance < numGlobals)
      prefetch(&ctx.symState[file.symId[i + prefetchDistance]]);
    if (!(file.symInfo[i] & IDefined))
      continue;
    const u32 id = insertGlobal(ctx, file, i);
    const u32 state = ctx.symState[id];
    const u32 kind = state & KindMask;
    if (kind == KUndef && !(state & Weak))
      return {&file, id, ctx.symDef[id].file};
    if (kind == KNone || kind == KUndef) {
      const u32 type = kind == KUndef ? typeOf(ctx, id) : 0;
      ctx.symState[id] = withType((state & ~KindMask) | KLazy, type);
      ctx.symDef[id] = {file.id, file.firstGlobal + i};
      traceSymbol(ctx, id, state, file.id, "lazy definition of");
    } else if (unlikely(!ctx.backrefs.empty())) {
      dismissBackref(ctx, id);
    }
  }
  return {};
}

// Resolves the undefined symbols of an object, up to the first one that extracts another one.
static Extract resolveReferences(Ctx &ctx, ResolveFrame &frame) {
  const ObjFile &file = *frame.file;
  const u32 numGlobals = file.numSyms - file.firstGlobal;
  while (frame.next < numGlobals) {
    const u32 i = frame.next++;
    if (file.symInfo[i] & IDefined)
      continue;
    const u32 id = file.symId[i];
    ObjFile *extracted = resolveUndefined(ctx, id, file.symInfo[i], {file.id, file.firstGlobal + i});
    ctx.symState[id] |= UsedInObj | Referenced;
    if (extracted)
      return {extracted, id, file.id};
  }
  return {};
}

// Works until all files on the stack are done.
static void resolveStack(Ctx &ctx) {
  while (ctx.resolveStack.size) {
    ResolveFrame &frame = ctx.resolveStack.back();
    const Extract extract = frame.isLazy ? resolveLazy(ctx, frame) : resolveReferences(ctx, frame);
    if (extract.file) {
      // This may move the frame.
      beginObject(ctx, *extract.file, extract.cause, extract.from);
      continue;
    }
    if (frame.cause)
      recordExtraction(ctx, frame);
    ctx.resolveStack.pop();
  }
}

// Shared libraries

// lld: Symbol::resolve(SharedSymbol)
static void resolveShared(Ctx &ctx, const DsoFile &file, u32 symIndex, u32 id) {
  const ElfSym &sym = file.syms[symIndex];
  const u32 fileId = file.id | dsoBit;
  insertId(ctx, id);
  u32 state = ctx.symState[id] | Exported | DsoDefined;
  if (unlikely(state & IsCommon)) {
    Common &common = ctx.commons[id];
    common.size = std::max(common.size, u64(sym.size));
    ctx.symState[id] = state;
    return;
  }
  traceSymbol(ctx, id, state, fileId, "shared definition of");
  const u32 kind = state & KindMask;
  const bool isReference = kind == KUndef || kind == KLazy;
  if (kind == KNone || (isReference && !(state & VisMask))) {
    if (kind == KNone) {
      u32 binding = 0;
      if (sym.binding() == STB_WEAK)
        binding = Weak;
      else if (sym.binding() == STB_GNU_UNIQUE)
        binding = Unique;
      state = (state & ~BindingMask) | binding;
    }
    state = (state & ~KindMask) | KShared;
    ctx.symDef[id] = {fileId, symIndex};
  }
  ctx.symState[id] = state;
}

static void resolveSharedReference(Ctx &ctx, const DsoFile &file, u32 symIndex, u32 id) {
  const ElfSym &sym = file.syms[symIndex];
  const u32 fileId = file.id | dsoBit;
  insertId(ctx, id);
  if (file.versionOf(symIndex) > VER_NDX_GLOBAL)
    ctx.symState[id] |= Versioned;
  u8 info = sym.other & IVis;
  if (sym.binding() == STB_WEAK)
    info |= IWeak;
  ObjFile *extracted = resolveUndefined(ctx, id, info, {fileId, symIndex});
  ctx.symState[id] |= Exported;
  if (extracted) {
    beginObject(ctx, *extracted, id, fileId);
    resolveStack(ctx);
  }
}

// lld: SharedFile::parse
static void addShared(Ctx &ctx, DsoFile &file) {
  if (ctx.arg.trace)
    puts(str(file.path).c_str());
  const auto [it, isNew] = ctx.sonames.try_emplace(file.soname, &file);
  if (!isNew) {
    if (!file.asNeeded)
      it->second->needed.store(true, relaxed);
    return;
  }
  file.needed.store(!file.asNeeded, relaxed);
  ctx.liveDsos.push(&file);
  for (u32 i = file.firstGlobal; i < file.numSyms; ++i) {
    const ElfSym &sym = file.syms[i];
    const u32 id = file.symId[i - file.firstGlobal];
    const u32 versionedId = file.versionedId[i - file.firstGlobal];
    const bool isUndefined = sym.shndx == SHN_UNDEF;
    if (!id && !versionedId) {
      error(ctx, string("corrupt input file: version ") + (isUndefined ? "need" : "definition") + " index " +
                     std::to_string(file.versionOf(i) & versionMask) + " for symbol " + (file.strtab + sym.name) +
                     " is out of bounds\n>>> defined in " + file.name());
      continue;
    }
    if (isUndefined) {
      resolveSharedReference(ctx, file, i, id);
      continue;
    }
    if (id)
      resolveShared(ctx, file, i, id);
    if (versionedId) {
      resolveShared(ctx, file, i, versionedId);
      ctx.symState[versionedId] |= Versioned;
    }
  }
}

// Files of the linker

// The sections of files for --format=binary follow those of all other files.
static void moveBinaryFiles(Ctx &ctx) {
  std::stable_partition(ctx.liveObjs.begin(), ctx.liveObjs.end(), [](const ObjFile *file) { return !file->isBinary; });
  for (u32 i = 0; i < ctx.liveObjs.size; ++i)
    ctx.liveObjs[i]->pos = i;
}

ObjFile *yauld::addInternalObj(Ctx &ctx, u32 numSections) {
  ObjFile *file = new (alloc<ObjFile>()) ObjFile{};
  file->path = "<internal>";
  file->id = ctx.objs.size();
  file->numSecs = firstSec + numSections;
  file->secs = alloc<Sec>(file->numSecs);
  file->names = alloc<string_view>(file->numSecs);
  file->state = alloc<atomic<u8>>(file->numSecs);
  file->secOff = alloc<u64>(file->numSecs);
  ctx.objs.push_back(file);
  return file;
}

// lld's version string is the last input of .comment.
static void addVersionString(Ctx &ctx) {
  if (ctx.arg.relocatable)
    return;
  const char *env = getenv("LLD_VERSION");
  const string_view version = save(env && *env ? env : "Linker: LLD 24.0.0");
  ObjFile *file = addInternalObj(ctx, 1);
  file->data = (const u8 *)version.data();
  file->pos = ctx.liveObjs.size;
  file->names[firstSec] = ".comment";
  Sec &sec = file->secs[firstSec];
  sec.size = version.size() + 1;
  sec.file = file->id;
  sec.osec = OComment;
  sec.entsizeCode = 1;
  sec.flags = SMerge | SStrings | SPieces;
  sec.type = SHT_PROGBITS;
  file->merges.push({&sec, file->data, 0, 0, nullptr, nullptr, 0, 0});
  ctx.liveObjs.push(file);
}

// Common symbols

// Fills in commonSyms, in the order of the symbol tables.
static void collectCommonSyms(Ctx &ctx) {
  for (const ObjFile *file : ctx.liveObjs) {
    const u32 numGlobals = file->numSyms - file->firstGlobal;
    if (std::none_of(file->symInfo, file->symInfo + numGlobals, [](u8 info) { return info & ICommon; }))
      continue;
    for (u32 id : std::span(file->symId, numGlobals)) {
      if (!(ctx.symState[id] & IsCommon))
        continue;
      ctx.symState[id] &= ~IsCommon;
      ctx.commonSyms.push(id);
    }
  }
}

// Makes the symbol table entry of a common symbol one of a definition at the start of a section.
static void defineCommon(Ctx &ctx, u32 id, const Common &common) {
  const ElfSym &sym = elfSym(ctx, id);
  overwrite(&sym.info, u8((sym.info & 0xf0) | common.type));
  overwrite(&sym.value, u64(0));
  overwrite(&sym.size, common.size);
}

void yauld::addCommonSections(Ctx &ctx) {
  collectCommonSyms(ctx);
  ObjFile *file = addInternalObj(ctx, ctx.commonSyms.size);
  ctx.commonFile = file;
  for (u32 i = 0; i < ctx.commonSyms.size; ++i) {
    const u32 id = ctx.commonSyms[i];
    const Common &common = ctx.commons[id];
    const bool isPowerOf2 = !(common.align & (common.align - 1));
    if (!isPowerOf2)
      errorOrWarn(ctx, fileOf(ctx, id) + ":(COMMON): sh_addralign is not a power of 2");
    Sec &sec = file->secs[firstSec + i];
    file->names[firstSec + i] = "COMMON";
    setSize(ctx, sec, common.size);
    sec.file = file->id;
    sec.osec = OBss;
    sec.flags = SAlloc | SWrite | SNobits;
    if (ctx.script->keeps && isKept(ctx, *ctx.objs[ctx.symDef[id].file], "COMMON", SHF_ALLOC | SHF_WRITE))
      sec.flags |= SRoot;
    sec.type = SHT_NOBITS;
    sec.p2align = isPowerOf2 ? __builtin_ctzll(common.align | 1ull << 32) : 0;
    ctx.symSec[id] = &sec;
    ctx.symFlags[id].store(Plain, relaxed);
    traceSymbol(ctx, id, ctx.symState[id], ctx.symDef[id].file, "definition of");
    defineCommon(ctx, id, common);
  }

  // The file precedes all others.
  ctx.liveObjs.push(nullptr);
  for (u32 i = ctx.liveObjs.size - 1; i; --i) {
    ctx.liveObjs[i] = ctx.liveObjs[i - 1];
    ctx.liveObjs[i]->pos = i;
  }
  ctx.liveObjs[0] = file;
}

// Symbols that options refer to

// lld: handleUndefined
static void require(Ctx &ctx, u32 id, const char *option) {
  ctx.symState[id] |= UsedInObj;
  if (kindOf(ctx, id) != KLazy)
    return;
  beginObject(ctx, *ctx.objs[ctx.symDef[id].file]);
  resolveStack(ctx);
  if (!ctx.arg.whyExtract.empty())
    ctx.extractions.push_back({option, ctx.symDef[id].file, id});
}

u32 yauld::addUndefined(Ctx &ctx, string_view name, u8 info) {
  const u32 id = insertSymbol(ctx, save(str(name)));
  if (ObjFile *extracted = resolveUndefined(ctx, id, info, {0, 0})) {
    beginObject(ctx, *extracted, id);
    resolveStack(ctx);
  }
  return id;
}

// lld: handleUndefinedGlob
static void requireGlob(Ctx &ctx, const string &pattern) {
  GlobPattern glob;
  const string invalid = glob.parse(pattern);
  if (!invalid.empty()) {
    error(ctx, "--undefined-glob: " + invalid + ": " + pattern);
    return;
  }
  // Extraction changes symVector.
  Vec<u32> matched;
  for (u32 id : ctx.symVector) {
    const Kind kind = kindOf(ctx, id);
    const bool isUnused = kind == KLazy || (kind != KNone && !(ctx.symState[id] & UsedInObj));
    if (isUnused && glob.match(symName(ctx, id)))
      matched.push(id);
  }
  for (u32 id : matched)
    require(ctx, id, "--undefined-glob");
}

// --wrap and versions

// lld: addWrappedSymbols
static void addWrappedSymbols(Ctx &ctx) {
  DenseSet<string_view> seen;
  for (const string &name : ctx.arg.wrap) {
    const u32 sym = findSymbol(ctx, name);
    const bool isNew = seen.insert(name);
    if (!isNew || !sym || kindOf(ctx, sym) == KNone)
      continue;
    // The new references have the binding of the symbol.
    auto infoOf = [&](u32 state) -> u8 {
      if (state & Weak)
        return IWeak;
      return state & Unique ? IUnique : 0;
    };
    const u32 wrap = addUndefined(ctx, "__wrap_" + name, infoOf(ctx.symState[sym]));
    const u32 existingReal = findSymbol(ctx, "__real_" + name);
    if (existingReal && kindOf(ctx, existingReal) != KNone) {
      addUndefined(ctx, name, infoOf(ctx.symState[sym]));
      ctx.symState[sym] = (ctx.symState[sym] & ~BindingMask) | (ctx.symState[existingReal] & BindingMask);
    }
    const u32 real = addUndefined(ctx, "__real_" + name);
    ctx.wrapped.push({sym, real, wrap});
  }
}

namespace {
// lld: combineVersionedSymbol. Merges foo@v with foo@@v, or with foo of the same version or place.
class VersionCombiner {
public:
  // replacements: by symbol id. This adds the symbols that are merged.
  VersionCombiner(Ctx &ctx, DenseMap<u32, u32> &replacements) : ctx(ctx), replacements(replacements) {}
  void combine(u32 id);

private:
  bool isDefined(u32 id) const { return (ctx.symState[id] & (KindMask | IsCommon)) == KDefined && ctx.symDef[id].file; }
  void replace(u32 id, u32 by) {
    replacements.try_emplace(id, by);
    ctx.symState[id] &= ~(KindMask | UsedInObj | Exported);
  }
  void mergeDefinitions(u32 id, u32 defaultId);
  bool isSameVersionOrPlace(u32 id, u32 unversioned, string_view version) const;

  Ctx &ctx;
  DenseMap<u32, u32> &replacements;
};
} // namespace

// id: foo@v; defaultId: foo@@v
void VersionCombiner::mergeDefinitions(u32 id, u32 defaultId) {
  const u32 state = ctx.symState[id];
  const SymDef def = ctx.symDef[id];
  u32 &defaultState = ctx.symState[defaultId];
  if (state & Weak)
    return;
  if (!(defaultState & Weak)) {
    error(ctx, duplicateSymbol(ctx, defaultId, *ctx.objs[def.file], def.sym));
    return;
  }
  defaultState = (defaultState & ~BindingMask) | (state & BindingMask);
  ctx.symDef[defaultId] = def;
  ctx.symSec[defaultId] = ctx.symSec[id];
  ctx.symFlags[defaultId].store(ctx.symFlags[id].load(relaxed), relaxed);
}

// Whether a version script gives foo the version, or, if it gives none, foo is at the address of foo@v.
bool VersionCombiner::isSameVersionOrPlace(u32 id, u32 unversioned, string_view version) const {
  const bool isLocal = ctx.symState[unversioned] & VersionLocal;
  const u16 assigned = isLocal ? 0 : ctx.symVersion[unversioned] & versionMask;
  if (assigned > VER_NDX_GLOBAL)
    return ctx.arg.versions[assigned].name == version;
  return ctx.symSec[id] == ctx.symSec[unversioned] && elfSym(ctx, id).value == elfSym(ctx, unversioned).value;
}

void VersionCombiner::combine(u32 id) {
  if (!(ctx.symState[id] & Versioned))
    return;
  const string_view name = fullName(ctx, id);
  const string_view stem = symName(ctx, id);
  const string_view version = name.substr(stem.size() + 1);
  if (version.starts_with('@'))
    return;
  const u32 other = findSymbol(ctx, stem);
  if (!other || !isDefined(other))
    return;
  if (fullName(ctx, other).substr(stem.size()) == "@@" + str(version)) {
    if (isDefined(id))
      mergeDefinitions(id, other);
    ctx.symState[other] = mergeVisibility(ctx.symState[other], visOf(ctx, id));
    replace(id, other);
  } else if (isDefined(id) && isSameVersionOrPlace(id, other, version)) {
    replace(other, id);
  }
}

// lld: redirectSymbols
void yauld::redirectSymbols(Ctx &ctx) {
  DenseMap<u32, u32> redirected;
  DenseMap<u32, u32> replacements;
  for (const auto &[sym, real, wrap] : ctx.wrapped) {
    replacements[sym] = redirected[sym] = wrap;
    replacements[real] = redirected[real] = sym;
  }
  if (ctx.arg.versions.size() > 2 && !ctx.arg.relocatable) {
    VersionCombiner combiner(ctx, replacements);
    for (u32 id : ctx.symVector)
      combiner.combine(id);
  }
  // findSymbol() follows --wrap from here on.
  ctx.redirected = std::move(redirected);
  if (replacements.empty())
    return;

  parallelFor(ctx, ctx.liveObjs.size, [&](size_t pos) {
    ObjFile &file = *ctx.liveObjs[pos];
    for (u32 &id : std::span(file.symId, file.numSyms - file.firstGlobal)) {
      const auto it = replacements.find(id);
      if (it != replacements.end())
        id = it->second;
    }
  });
  for (const auto &[sym, real, wrap] : ctx.wrapped) {
    u32 state = ctx.symState[sym];
    ctx.symState[wrap] |= state & UsedInObj;
    const bool isDefined = (state & KindMask) == KDefined && !(state & IsCommon);
    if (ctx.symState[real] & UsedInObj)
      state |= UsedInObj;
    else if (!isDefined)
      state &= ~UsedInObj;
    ctx.symState[sym] = state;
    // Nothing refers to __real_ any more.
    ctx.symState[real] = state & ~UsedInObj;
    ctx.symDef[real] = ctx.symDef[sym];
    ctx.symSec[real] = ctx.symSec[sym];
    ctx.symFlags[real].store(ctx.symFlags[sym].load(relaxed), relaxed);
  }
}

// All files

static void resolveItem(Ctx &ctx, const InputItem &item) {
  if (item.kind == InputItem::Dso) {
    DsoFile &file = *ctx.dsos[item.id];
    if (waitDigest(ctx, file))
      addShared(ctx, file);
    return;
  }
  ObjFile &file = *ctx.objs[item.id];
  if (!waitDigest(ctx, file))
    return;
  if (item.kind == InputItem::Obj) {
    beginObject(ctx, file);
  } else if (!file.extracted) {
    ctx.resolveStack.push({&file, 0, /*isLazy=*/true, 0, 0});
  } else if (!ctx.backrefs.empty()) {
    // The archive is listed again.
    for (u32 i = 0; i < file.numSyms - file.firstGlobal; ++i)
      if (file.symInfo[i] & IDefined)
        dismissBackref(ctx, file.symId[i]);
  }
  resolveStack(ctx);
}

// Resolves the files up to those that dependent libraries add.
static void resolveItems(Ctx &ctx, size_t first, size_t last) {
  // The object of a large LTO unit would be the last to finish if its turn came late. The size of a member of a thin
  // archive is not known yet.
  auto isSmaller = [](const ObjFile *a, const ObjFile *b) { return a->thin || (!b->thin && a->size < b->size); };
  parallelRun(ctx, [&] {
    const bool isMainThread = !threadId;
    if (isMainThread) {
      for (size_t i = first; i < last; ++i)
        resolveItem(ctx, ctx.items[i]);
      return;
    }
    if (threadId == 1 && ctx.objs.size() > 1)
      digestNow(ctx, **std::max_element(ctx.objs.begin() + 1, ctx.objs.end(), isSmaller));
    while (digestNext(ctx))
      ;
  });
}

// Reports sections of unknown types and with invalid alignments, unless their groups are discarded. (lld:
// ObjFile::initializeSections)
static void checkSectionHeaders(Ctx &ctx) {
  for (const ObjFile *file : ctx.objs) {
    if (!file || !file->extracted || !file->hasBadHeader)
      continue;
    for (u32 header = 1; header < file->numShdrs; ++header) {
      const Shdr &shdr = file->shdrs[header];
      const u32 sec = file->secIdx[header];
      if (sec < firstSec || file->state[sec] & Discarded)
        continue;
      const string place = file->place(&file->secs[sec]);
      const u32 align = shdr.addralign;
      if (align & (align - 1))
        errorOrWarn(ctx, place + ": sh_addralign is not a power of 2");
      if (shdr.addralign > UINT32_MAX)
        errorOrWarn(ctx, file->name() + ": section sh_addralign is too large");
      if (ctx.arg.rejectMismatch && !isKnownType(shdr.type, shdr.flags))
        errorOrWarn(ctx, place + ": unknown section type " + hex(shdr.type));
    }
  }
}

void yauld::resolveSymbols(Ctx &ctx) {
  ctx.symVector = {allocBound<u32>(ctx.symBound), 0, ctx.symBound};
  for (const string &name : ctx.arg.tracedSymbols)
    ctx.symState[insertSymbol(ctx, name)] |= Traced;
  for (const string &name : ctx.arg.undefined) {
    const u32 id = insertSymbol(ctx, name);
    resolveUndefined(ctx, id, 0, {0, 0});
    ctx.symState[id] |= Referenced;
  }
  for (size_t numResolved = 0; numResolved < ctx.items.size();) {
    const size_t numItems = ctx.items.size();
    resolveItems(ctx, numResolved, numItems);
    numResolved = numItems;
    addDependentLibraries(ctx);
  }

  const u32 entry = findSymbol(ctx, ctx.arg.entry);
  if (entry && ctx.symState[entry] & Inserted)
    require(ctx, entry, "--entry");
  for (const string &pattern : ctx.arg.undefinedGlobs)
    requireGlob(ctx, pattern);
  checkSectionHeaders(ctx);
  addReferencedSymbols(ctx);
  addWrappedSymbols(ctx);
  if (ctx.hasBinary)
    moveBinaryFiles(ctx);
  addVersionString(ctx);
  // --trace and --trace-symbol print to it.
  if (ctx.arg.trace || !ctx.arg.tracedSymbols.empty())
    fflush(stdout);
}

// --no-allow-shlib-undefined

// Reports a reference of a shared library that nothing satisfies.
static void checkSharedReference(Ctx &ctx, const DsoFile &file, u32 symIndex, DiagKey key) {
  const bool isWarning = ctx.arg.unresolvedInShlib == Unresolved::Warn;
  const ElfSym &sym = file.syms[symIndex];
  if (sym.shndx != SHN_UNDEF || sym.binding() == STB_WEAK)
    return;
  const u32 id = file.symId[symIndex - file.firstGlobal];
  const u32 state = ctx.symState[id];
  if (state & DsoDefined)
    return;
  const u32 kind = state & KindMask;
  if (kind == KUndef && !(state & Weak))
    diag(ctx, key,
         "undefined reference: " + demangleId(ctx, id) + "\n>>> referenced by " + str(file.path) +
             " (disallowed by --no-allow-shlib-undefined)",
         isWarning);
  else if (kind == KDefined && isLocalized(state))
    diag(ctx, key,
         "non-exported symbol '" + demangleId(ctx, id) + "' in '" + fileOf(ctx, id) + "' is referenced by DSO '" +
             str(file.path) + "'",
         isWarning);
}

void yauld::checkSharedReferences(Ctx &ctx) {
  if (ctx.arg.unresolvedInShlib == Unresolved::Ignore)
    return;
  auto isLinked = [&](string_view soname) {
    return std::any_of(ctx.liveDsos.begin(), ctx.liveDsos.end(),
                       [&](const DsoFile *file) { return file->soname == soname; });
  };
  parallelFor(ctx, ctx.liveDsos.size, [&](size_t pos) {
    const DsoFile &file = *ctx.liveDsos[pos];
    // If the link does not have all of its libraries, one of the others may define the symbol.
    if (!std::all_of(file.dtNeeded.begin(), file.dtNeeded.end(), isLinked))
      return;
    for (u32 i = file.firstGlobal; i < file.numSyms; ++i)
      checkSharedReference(ctx, file, i, {pos, i});
  });
  reportDiags(ctx);
}
