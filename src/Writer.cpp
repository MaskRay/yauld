//===- Writer.cpp - Write the output file ---------------------------------===//

// writeOutput() splits the contents of the output file into tasks that run in parallel: parts of output sections,
// shards of merged sections, .eh_frame, the symbol table and dynamic relocations. One task, writeSmall(), writes the
// headers and all small sections of the linker. A task writes only bytes that belong to it, and the gaps between them.

#include "Compress.h"
#include "Crel.h"
#include "Layout.h"
#include "LinkerScript.h"
#include "OutputFile.h"
#include "Thunks.h"
#include <algorithm>
#include <cerrno>
#include <span>
#include <sys/mman.h>
#include <unordered_map>

using namespace yauld;

// --dependency-file

// Removes "." and ".." components and repeated slashes. (LLVM: sys::path::remove_dots)
static string removeDots(const string &path) {
  const bool isAbsolute = path[0] == '/';
  std::vector<string_view> components;
  for (size_t i = 0; i < path.size();) {
    const size_t end = std::min(path.find('/', i), path.size());
    const string_view component = string_view(path).substr(i, end - i);
    i = end + 1;
    if (component.empty() || component == ".")
      continue;
    if (component == ".." && !components.empty() && components.back() != "..")
      components.pop_back();
    else if (component != ".." || !isAbsolute)
      components.push_back(component);
  }

  string result = isAbsolute ? "/" : "";
  for (size_t i = 0; i < components.size(); ++i) {
    if (i)
      result += "/";
    result += components[i];
  }
  return result;
}

// Quotes a file name for make. (lld: writeDependencyFile)
static string quoteForMake(string path) {
  // As in lld, a backslash becomes a slash, unless there are two. (LLVM: path::native)
  for (size_t i = 0; i < path.size(); ++i)
    if (path[i] == '\\') {
      if (i + 1 < path.size() && path[i + 1] == '\\')
        ++i;
      else
        path[i] = '/';
    }
  path = removeDots(path);

  string result;
  for (size_t i = 0; i < path.size(); ++i) {
    if (path[i] == '#' || path[i] == ' ')
      result += '\\';
    // Backslashes before a space need to be doubled.
    if (path[i] == ' ')
      for (size_t j = i; j > 0 && path[j - 1] == '\\'; --j)
        result += '\\';
    if (path[i] == '$')
      result += '$';
    result += path[i];
  }
  return result;
}

void yauld::writeDependencyFile(Ctx &ctx) {
  FILE *file = ctx.dependencyFile;
  if (!file)
    return;
  string rule = ctx.arg.output + ":";
  // An empty rule for each input, so that make does not fail if one is removed.
  string emptyRules;
  for (const string &path : ctx.dependencies) {
    const string quoted = quoteForMake(path);
    rule += " \\\n " + quoted;
    emptyRules += "\n" + quoted + ":\n";
  }
  fputs((rule + "\n" + emptyRules).c_str(), file);
  if (!isWritten(file))
    diag(ctx, {}, "cannot write " + ctx.arg.dependencyFile + ": " + strerror(errno), /*isWarning=*/false,
         /*always=*/true);
}

// Relocations

LocalNeed *yauld::findLocalNeed(Ctx &ctx, LocalSym local) {
  auto it = std::lower_bound(ctx.localNeeds.begin(), ctx.localNeeds.end(), local,
                             [](const LocalNeed &need, LocalSym local) { return need.local < local; });
  return it != ctx.localNeeds.end() && it->local == local ? &*it : nullptr;
}

bool yauld::isCanonical(Ctx &ctx, const ObjFile &file, u32 symIndex) {
  if (file.syms[symIndex].type() != STT_GNU_IFUNC)
    return false;
  if (symIndex >= file.firstGlobal)
    return ctx.symFlags[file.symId[symIndex - file.firstGlobal]].load(relaxed) & NeedAddress;
  const LocalNeed *need = findLocalNeed(ctx, {file.pos, symIndex});
  return need && need->flags & NeedAddress;
}

u64 yauld::sizeOf(Ctx &ctx, const ObjFile &file, u32 symIndex) {
  if (symIndex < file.firstGlobal)
    return isCanonical(ctx, file, symIndex) ? 0 : file.syms[symIndex].size;
  const u32 id = file.symId[symIndex - file.firstGlobal];
  return ctx.symFlags[id].load(relaxed) & NeedAddress ? 0 : elfSym(ctx, id).size;
}

// Returns the place of a relocation for messages. (lld: getErrorPlace, which takes .eh_frame for one section)
static string placeOfReloc(Ctx &ctx, const Sec &sec, const Rela &rel, const u8 *loc) {
  if (sec.flags & SEh)
    return "<internal>:(.eh_frame+" + hex(loc - synAt(ctx, SynEhFrame)) + ")";
  return locationOf(ctx, *ctx.objs[sec.file], &sec, rel.offset);
}

void yauld::alignmentError(Ctx &ctx, const ObjFile &file, const Sec &sec, const Rela &rel, const u8 *loc, u64 value,
                           u32 align, u32 numErrors) {
  char msg[100];
  snprintf(msg, sizeof msg, ": 0x%lX is not aligned to %u bytes", value, align);
  diag(ctx, {u64(loc - ctx.out.buf), numErrors},
       placeOfReloc(ctx, sec, rel, loc) + ": improper alignment for relocation " + ctx.arch->relocName(rel.type) + msg);
}

// lld: reportRangeError
void yauld::rangeError(Ctx &ctx, const ObjFile &file, const Sec &sec, const Rela &rel, const u8 *loc, i64 value,
                       i64 min, u64 max, u32 numErrors) {
  const bool isEh = sec.flags & SEh;
  string msg = placeOfReloc(ctx, sec, rel, loc);
  const bool isSigned = min != 0;
  msg += ": relocation " + ctx.arch->relocName(rel.type) + " out of range: ";
  msg += isSigned ? std::to_string(value) : std::to_string(u64(value));
  msg += " is not in [" + std::to_string(min) + ", " + std::to_string(max) + "]";

  const ElfSym &sym = file.syms[rel.sym];
  const bool isSection = sym.type() == STT_SECTION;
  const bool isAlloc = sec.flags & SAlloc;
  if (isAlloc && isSection)
    msg += "; references section '" + file.secName(&file.secs[file.secOf(sym)]) + "'";
  else if (isAlloc)
    msg += "; references '" + symbolName(ctx, file, rel.sym) + "'";
  const Sec *target = nullptr;
  if (rel.sym >= file.firstGlobal)
    target = ctx.symSec[file.symId[rel.sym - file.firstGlobal]];
  else if (file.secOf(sym) >= firstSec)
    target = &file.secs[file.secOf(sym)];
  if (isAlloc && target && ctx.outOfClass[target->osec] >= 0)
    msg += ctx.arch->rangeNote(rel.type, ctx.outs[ctx.outOfClass[target->osec]].flags);
  // With --branch-to-branch, file is the one of the symbol.
  const ObjFile &owner = *ctx.objs[sec.file];
  const string source = isEh ? "" : sourceOf(ctx, owner, &sec, rel.offset, "");
  if (!source.empty())
    msg += "\n>>> referenced by " + source;
  if (isAlloc && !isSection) {
    const bool isLocal = rel.sym < file.firstGlobal;
    msg += "\n>>> defined in " + (isLocal ? file.name() : fileOf(ctx, file.symId[rel.sym - file.firstGlobal]));
  }
  if (owner.secName(&sec).starts_with(".debug"))
    msg += "; consider recompiling with -fdebug-types-section to reduce size of debug sections";
  diag(ctx, {u64(loc - ctx.out.buf), numErrors}, msg);
}

// Input sections

// Returns the value that a section without SHF_ALLOC gets in place of an address that is not in the output.
// (lld: getTombstone)
static std::optional<u64> tombstoneIn(Ctx &ctx, const ObjFile &file, const Sec &sec) {
  const string_view name = className(ctx, sec.osec);
  std::optional<u64> tombstone;
  // 0 would end a list in .debug_loc and .debug_ranges.
  if (name == ".debug_loc" || name == ".debug_ranges")
    tombstone = 1;
  else if (name == ".debug_names")
    tombstone = ~0ull;
  else if (name.starts_with(".debug"))
    tombstone = 0;
  // -z dead-reloc-in-nonalloc=: the last one that matches wins.
  for (const auto &[glob, value] : ctx.arg.deadRelocValues)
    if (glob.match(file.secName(&sec)))
      tombstone = value;
  return tombstone;
}

static bool isAbsolute(RelClass relClass) {
  return relClass == CAbs || relClass == CWord || relClass == CTlsOff || relClass == CTlsDebug;
}

static bool isDefined(Ctx &ctx, const Target &target) {
  return !target.undef && (!target.id || kindOf(ctx, target.id) == KDefined);
}

// Returns the class of a relocation in a section without SHF_ALLOC. CUnknown: is an error there
static RelClass classInNonAlloc(const Arch &arch, u32 type) {
  const RelClass cls = arch.classOf(type);
  if (cls == CNone || !arch.isDebugRel(type))
    return cls == CNone ? CNone : CUnknown;
  const bool isKnown = isAbsolute(cls) || cls == CSize || cls == CPc || cls == CGotBasePc || cls == CGotBaseRel ||
                       cls == CDiff || cls == CUlebSub;
  return isKnown ? cls : CUnknown;
}

static void reportUnknown(Ctx &ctx, const ObjFile &file, const Sec &sec, const Rela &rel, const u8 *loc) {
  diag(ctx, {u64(loc - ctx.out.buf)},
       locationOf(ctx, file, &sec, rel.offset) + ": unknown relocation (" + std::to_string(rel.type) +
           ") against symbol " + symbolName(ctx, file, rel.sym));
}

void yauld::storeUleb128(Ctx &ctx, const ObjFile &file, const Sec &sec, const Rela &rel, u8 *loc, u64 value) {
  u8 *at = loc;
  const u8 *end = loc - rel.offset + sec.size;
  u64 rest = value;
  for (; at < end && *at & 0x80; rest >>= 7)
    *at++ = 0x80 | (rest & 0x7f);
  if (at >= end)
    unsupported(ctx, locationOf(ctx, file, &sec, rel.offset) + ": a relocation past the end of the section");
  *at = rest;
  if (rest >= 0x80)
    diag(ctx, {u64(loc - ctx.out.buf)},
         locationOf(ctx, file, &sec, rel.offset) + ": ULEB128 value " + std::to_string(value) +
             " exceeds available space; references '" + symbolName(ctx, file, rel.sym) + "'");
}

void yauld::reportUnpaired(Ctx &ctx, const ObjFile &file, const Sec &sec, const Rela &rel, const u8 *loc) {
  diag(ctx, {u64(loc - ctx.out.buf)},
       locationOf(ctx, file, &sec, rel.offset) + ": R_RISCV_SET_ULEB128 not paired with R_RISCV_SUB_ULEB128");
}

namespace {
// Relocates a section without SHF_ALLOC, most of which have debug information. (lld: InputSection::relocateNonAlloc)
class NonAllocRelocator {
public:
  NonAllocRelocator(Ctx &ctx, const ObjFile &file, const Sec &sec, u8 *at)
      : ctx(ctx), arch(*ctx.arch), file(file), sec(sec), at(at), tombstone(tombstoneIn(ctx, file, sec)) {}
  void run();
  // The same for -r, where most relocations only go to the output
  void runRelocatable();

private:
  bool isFolded(u32 symIndex) const;
  bool relocateToString(const Rela &rel, u8 *loc);
  u64 symVAOf(const Rela &rel) const;
  bool relocateUleb128(const Rela *rel);
  void relocateSlowly(const Rela &rel, u8 *loc, u64 symVA, bool isDead);

  Ctx &ctx;
  const Arch &arch;
  const ObjFile &file;
  const Sec &sec;
  u8 *at;
  const std::optional<u64> tombstone;

  // The merged section of the last reference to a string, its address and the index of the piece.
  const Merge *lastMerge = nullptr;
  u64 lastVA = 0;
  u32 lastPiece = 0;
};
} // namespace

// Whether --icf has folded the section of the symbol into another one.
bool NonAllocRelocator::isFolded(u32 symIndex) const {
  if (symIndex < file.firstGlobal) {
    const Sec *target = &file.secs[file.secOf(file.syms[symIndex])];
    return file.stateOf(target) & Folded;
  }
  const Sec *target = ctx.symSec[file.symId[symIndex - file.firstGlobal]];
  return target && ctx.objs[target->file]->stateOf(target) & Folded;
}

// Relocates a 32-bit reference to a piece of a merged section. Returns false if this is none, or if it is not in range.
bool NonAllocRelocator::relocateToString(const Rela &rel, u8 *loc) {
  const ElfSym &sym = file.syms[rel.sym];
  const Sec &target = file.secs[file.secOf(sym)];
  const u64 offset = sym.value + rel.addend;
  if (offset >= target.size)
    return false;

  const Merge &merge = file.merges[target.relOff];
  if (&merge != lastMerge) {
    lastMerge = &merge;
    lastVA = ctx.outs[ctx.outOfClass[target.osec]].addr + offsetOf(ctx, *mergedOf(ctx, file, target).leader);
    lastPiece = 0;
  }
  // Most references go to the same piece as the last one, or to the next.
  auto isInPiece = [&] { return merge.off[lastPiece] <= offset && offset < merge.off[lastPiece + 1]; };
  if (!isInPiece()) {
    ++lastPiece;
    if (lastPiece >= merge.numPieces || !isInPiece())
      lastPiece = pieceAt(merge, offset);
  }
  const u64 value = lastVA + merge.out[lastPiece] + (offset - merge.off[lastPiece]);
  if (value > UINT32_MAX)
    return false;
  write<u32>(loc, value);
  return true;
}

u64 NonAllocRelocator::symVAOf(const Rela &rel) const {
  if (unlikely(rel.sym >= file.numSyms))
    failFile(ctx, file, "invalid symbol index");
  return rel.sym < file.firstGlobal ? file.localVA[rel.sym] : ctx.symVA[file.symId[rel.sym - file.firstGlobal]];
}

// Stores the difference of two addresses, or the tombstone if the first one is not in the output. rel: an
// R_RISCV_SET_ULEB128. Returns false after an error if no R_RISCV_SUB_ULEB128 follows.
bool NonAllocRelocator::relocateUleb128(const Rela *rel) {
  u8 *loc = at + rel->offset;
  const Rela *end = file.rels(&sec) + sec.numRel;
  if (rel + 1 == end || arch.classOf(rel[1].type) != CUlebSub || rel[1].offset != rel->offset) {
    reportUnpaired(ctx, file, sec, *rel, loc);
    return false;
  }
  u64 values[2];
  bool isInOutput[2];
  for (u32 i = 0; i < 2; ++i) {
    isInOutput[i] = isDefined(ctx, targetOf(ctx, file, rel[i].sym));
    values[i] = isInOutput[i] ? targetVA(ctx, file, rel[i], symVAOf(rel[i])) : u64(rel[i].addend);
  }
  storeUleb128(ctx, file, sec, *rel, loc, tombstone && !isInOutput[0] ? *tombstone : values[0] - values[1]);
  return true;
}

// Handles all relocations. isDead: the target is in the output, but absolute references to it get the tombstone.
void NonAllocRelocator::relocateSlowly(const Rela &rel, u8 *loc, u64 symVA, bool isDead) {
  const RelClass relClass = classInNonAlloc(arch, rel.type);
  if (relClass == CNone)
    return;
  if (relClass == CUnknown) {
    reportUnknown(ctx, file, sec, rel, loc);
    return;
  }
  const Target target = targetOf(ctx, file, rel.sym);
  const bool hasAddress = isDefined(ctx, target) && !(isDead && isAbsolute(relClass));
  const DiagKey key{u64(loc - ctx.out.buf)};
  u64 value = rel.addend;
  if (hasAddress) {
    value = targetVA(ctx, file, rel, symVA);
    if (target.tls && !target.absolute)
      value -= ctx.tlsBase;
  }

  if (isAbsolute(relClass)) {
    if (tombstone && !hasAddress)
      value = rel.type == arch.abs32Rel ? u32(*tombstone) : *tombstone;
  } else if (relClass == CSize) {
    // lld reads a stale field for a symbol that is not in the output.
    if (target.undef)
      unsupported(ctx, locationOf(ctx, file, &sec, rel.offset) + ": the size of a symbol that is not in the output");
    value = rel.addend + sizeOf(ctx, file, rel.sym);
  } else if (relClass == CPc || relClass == CGotBasePc || relClass == CUlebSub) {
    diag(ctx, key,
         locationOf(ctx, file, &sec, rel.offset) + ": has non-ABS relocation " + arch.relocName(rel.type) +
             " against symbol '" + symbolName(ctx, file, rel.sym) + "'",
         /*isWarning=*/relClass == CPc);
    if (relClass != CPc)
      return;
    value -= offsetOf(ctx, sec) + rel.offset;
  }
  arch.store(ctx, file, sec, rel, loc, value);
}

void NonAllocRelocator::run() {
  // The address of a folded function is that of another one, but breakpoints on it should work.
  const bool seesFolding = ctx.folded.size && tombstone && className(ctx, sec.osec) != ".debug_line";
  const Rela *rels = file.rels(&sec);
  for (u32 i = 0; i < sec.numRel; ++i) {
    const Rela &rel = rels[i];
    u8 *loc = at + rel.offset;
    const u64 symVA = symVAOf(rel);
    const u64 value = symVA + rel.addend;
    const bool isDead = unlikely(seesFolding) && isFolded(rel.sym);

    // Almost all relocations are absolute, and their symbols need nothing special.
    const bool hasFlags = symVA >> 62;
    if (likely(!hasFlags && rel.offset + 8 <= sec.size && !isDead)) {
      if (rel.type == arch.symbolicRel) {
        write<u64>(loc, value);
        continue;
      }
      if (rel.type == arch.abs32Rel && value <= UINT32_MAX) {
        write<u32>(loc, value);
        continue;
      }
    }
    if (symVA == slowVA && rel.type == arch.abs32Rel && rel.offset + 4 <= sec.size && relocateToString(rel, loc))
      continue;
    if (arch.classOf(rel.type) == CUlebSet) {
      // As in lld, the rest of the section stays as it is after an error.
      if (!relocateUleb128(&rel))
        return;
      ++i;
      continue;
    }
    relocateSlowly(rel, loc, symVA, isDead);
  }
}

void NonAllocRelocator::runRelocatable() {
  const Rela *rels = file.rels(&sec);
  for (u32 i = 0; i < sec.numRel; ++i) {
    const Rela &rel = rels[i];
    if (unlikely(rel.sym >= file.numSyms))
      failFile(ctx, file, "invalid symbol index");
    if (arch.classOf(rel.type) == CUlebSet) {
      if (!relocateUleb128(&rel))
        return;
      ++i;
      continue;
    }
    if (classInNonAlloc(arch, rel.type) == CUnknown) {
      reportUnknown(ctx, file, sec, rel, at + rel.offset);
      continue;
    }
    if (!tombstone || !isAbsolute(arch.classOf(rel.type)) || isDefined(ctx, targetOf(ctx, file, rel.sym)))
      continue;
    const bool is32Bit = rel.type == arch.abs32Rel;
    arch.store(ctx, file, sec, rel, at + rel.offset, is32Bit ? u32(*tombstone) : *tombstone);
  }
}

// Calls fn(rel, discarded) for relocations of an input section as -r and --emit-relocs write them. discarded: null, or
// the section symbol of a section that is not in the output, which the relocation refers to. isSilent: report no
// errors, because another call does.
template <class F>
static void forEachCopiedRel(Ctx &ctx, const ObjFile &file, const Sec &sec, std::span<const Rela> rels, bool isSilent,
                             F fn) {
  const u64 addr = ctx.outs[ctx.outOfClass[sec.osec]].addr;
  for (const Rela &input : rels) {
    Rela rel = input;
    rel.offset = addr + offsetInOutput(ctx, file, sec, rel.offset);
    if (unlikely(rel.sym >= file.numSyms))
      failFile(ctx, file, "invalid symbol index");

    // Section symbols are not copied: the addend is relative to the output section.
    const ElfSym &sym = file.syms[rel.sym];
    const ElfSym *discarded = nullptr;
    if (rel.sym < file.firstGlobal && sym.type() == STT_SECTION) {
      const u32 secIndex = file.secOf(sym);
      const Sec &target = file.secs[secIndex];
      const u64 off = sym.value + rel.addend;
      if (!(file.state[secIndex].load(relaxed) & Live)) {
        discarded = &sym;
      } else if (target.flags & SPieces && off >= target.size) {
        // As in lld, the end is not in a piece, and the addend alone is the address.
        rel.addend -= ctx.outs[ctx.outOfClass[target.osec]].addr;
        if (off > target.size && !isSilent)
          reportOutside(ctx, file, target, input, off);
      } else {
        rel.addend = offsetInOutput(ctx, file, target, off);
      }
    }
    rel.sym = symtabIndex(ctx, file, rel.sym);
    fn(rel, discarded);
  }
}

// Returns the relocations of a section for -r and --emit-relocs.
static std::span<const Rela> relsToCopy(Ctx &ctx, const ObjFile &file, const Sec &sec) {
  if (const auto it = ctx.extendedRels.find(&sec); it != ctx.extendedRels.end())
    return it->second;
  return {file.rels(&sec), sec.numRel};
}

// Writes a relocation section for -r and --emit-relocs. (lld: InputSection::copyRelocations)
static void copyRelocs(Ctx &ctx, const ObjFile &file, const Sec &relSec, u8 *at) {
  // The section that the relocations apply to
  const Sec &sec = file.secs[relSec.relOff];
  forEachCopiedRel(ctx, file, sec, relsToCopy(ctx, file, sec), /*isSilent=*/false,
                   [&](Rela rel, const ElfSym *discarded) {
                     if (discarded) {
                       rel.type = 0;
                       const string name = file.secName(&sec);
                       const bool isDebug = !(sec.flags & SAlloc) && name.starts_with(".debug");
                       if (!isDebug && name != ".eh_frame" && name != ".gcc_except_table") {
                         const string target = str(file.shstrtab + file.shdrs[file.headerOf(*discarded)].name);
                         diag(ctx, {u64(at - ctx.out.buf)},
                              "relocation refers to a discarded section: " + target + "\n>>> referenced by " +
                                  placeOf(ctx, file, &relSec, rel.offset),
                              /*isWarning=*/true);
                       }
                     }
                     write<Rela>(at, rel);
                     at += sizeof(Rela);
                   });
}

// Encodes the relocations of the SHT_CREL sections for -r and --emit-relocs, whose sizes depend on them.
// (lld: OutputSection::finalizeNonAllocCrel)
void yauld::encodeCrels(Ctx &ctx) {
  for (OutSec &out : ctx.outs) {
    if (out.type != SHT_CREL)
      continue;
    if (out.desc->commands.size() != 1)
      unsupported(ctx, "commands in the output section " + str(out.name));

    // The relocations of an input section, and the one before the first
    struct Part {
      const ObjFile *file;
      const Sec *sec;
      std::span<const Rela> rels;
      Rela previous;
    };
    // Calls fn(rel) for relocations as they are written.
    auto forEach = [&](const Part &part, std::span<const Rela> rels, bool isSilent, auto fn) {
      forEachCopiedRel(ctx, *part.file, *part.sec, rels, isSilent, [&](const Rela &rel, const ElfSym *discarded) {
        fn(discarded ? Rela{rel.offset, 0, 0, 0} : rel);
      });
    };
    std::vector<Part> parts;
    u64 count = 0;
    Rela previous{};
    for (const RunRef &run : ctx.classRuns[out.cls]) {
      const Sec &sec = run.file->secs[run.file->secs[run.first].relOff];
      if (!sec.numRel)
        continue;
      const Part part{run.file, &sec, relsToCopy(ctx, *run.file, sec), previous};
      parts.push_back(part);
      count += part.rels.size();
      forEach(part, part.rels.last(1), /*isSilent=*/true, [&](const Rela &rel) { previous = rel; });
    }

    out.encoded.resize(parts.size() + 1);
    out.encoded[0] = save(crelHeader(count));
    parallelFor(ctx, parts.size(), [&](size_t i) {
      CrelEncoder encoder(parts[i].previous);
      forEach(parts[i], parts[i].rels, /*isSilent=*/false, [&](const Rela &rel) { encoder.add(rel); });
      out.encoded[i + 1] = save(encoder.contents);
    });
    out.size = 0;
    for (string_view part : out.encoded)
      out.size += part.size();
  }
}

// Writes a section that is not just copied and relocated.
[[gnu::noinline]] static void writeUnusual(Ctx &ctx, const ObjFile &file, const Sec &sec, u8 *at, u64 va) {
  if (sec.flags & SNobits) {
    memset(at, 0, placedSize(ctx, file, sec));
    return;
  }
  if (&sec == ctx.attributes) {
    memcpy(at, ctx.attributeContents.data(), sec.size);
    return;
  }
  if (sec.type == SHT_RELA) {
    copyRelocs(ctx, file, sec, at);
    return;
  }
  if (sec.type == SHT_GROUP) {
    memcpy(at, file.data + sec.off, 4); // GRP_COMDAT
    for (u32 member : membersInOutput(ctx, file, sec)) {
      at += 4;
      write<u32>(at, member);
    }
    return;
  }

  if (!(sec.flags & SCompressed)) {
    memcpy(at, file.data + sec.off, sec.size);
  } else if (const char *problem = decompress(file, file.headerOf(&sec), at)) {
    // Decompress it again over zeros, so that no old contents of the output file stay.
    memset(at, 0, sec.size);
    decompress(file, file.headerOf(&sec), at);
    diag(ctx, {u64(at - ctx.out.buf)}, file.place(&sec) + ": decompress failed: " + problem);
  }

  const bool isAlloc = sec.flags & SAlloc;
  if (ctx.arg.relocatable) {
    if (!isAlloc)
      NonAllocRelocator(ctx, file, sec, at).runRelocatable();
  } else if (!isAlloc) {
    NonAllocRelocator(ctx, file, sec, at).run();
  } else if (sec.flags & SRedirected) {
    ctx.arch->relocateRedirected(ctx, file, sec, at, va);
  } else {
    const Rela *rels = file.rels(&sec);
    ctx.arch->relocate(ctx, file, sec, rels, rels + sec.numRel, at, va);
  }
}

// unusualFlags: SAlloc and the flags that need writeUnusual()
static void writeSection(Ctx &ctx, const ObjFile &file, const Sec &sec, u16 unusualFlags, u8 *at, u64 va) {
  if (unlikely((sec.flags & unusualFlags) != SAlloc)) {
    writeUnusual(ctx, file, sec, at, va);
    return;
  }
  memcpy(at, file.data + sec.off, sec.size);
  const Rela *rels = file.rels(&sec);
  ctx.arch->relocate(ctx, file, sec, rels, rels + sec.numRel, at, va);
}

// Fills [begin, end) of the output file with the pattern of a =fillexp.
static void fillWith(Ctx &ctx, u64 begin, u64 end, const std::array<u8, 4> &filler) {
  if (begin >= end)
    return;
  ctx.out.prepare(begin, end - begin);
  for (u64 i = begin; i < end; ++i)
    ctx.out.buf[i] = filler[(i - begin) % 4];
}

// Writes the input sections that start in [begin, end) of an output section, and the gaps after them. Other tasks write
// merged sections and those of the linker.
static void writeRange(Ctx &ctx, const OutSec &out, u64 begin, u64 end) {
  const int trap = out.flags & SHF_EXECINSTR ? ctx.arch->trap : 0;
  auto fillGap = [&](u64 from, u64 to) {
    if (out.desc->filler)
      fillWith(ctx, out.off + from, out.off + to, *out.desc->filler);
    else
      ctx.out.fillGap(out.off + from, out.off + to, trap);
  };

  // With -r, every section takes the slow way.
  const u16 unusualFlags = ctx.arg.relocatable ? 0 : SAlloc | SNobits | SCompressed | SRedirected;
  Vec<RunRef> &runs = ctx.classRuns[out.cls];
  // Sections of the run before may be empty and start where it ends.
  const RunRef *run =
      std::partition_point(runs.begin(), runs.end(), [&](const RunRef &run) { return run.end < begin; });
  // The gap before the first section belongs to the task before.
  bool isStarted = begin == 0;
  // The end of the last section
  u64 pos = 0;
  for (; run != runs.end(); ++run) {
    const ObjFile &file = *run->file;
    for (u32 i = run->first; i <= run->last; ++i) {
      const Sec &sec = file.secs[i];
      if (sec.osec != out.cls || !hasPlace(ctx, file, i))
        continue;
      const u64 offset = file.secOff[i];
      if (offset < begin)
        continue;
      if (isStarted)
        fillGap(pos, offset);
      if (offset >= end)
        return;
      isStarted = true;
      if (!(sec.flags & SPieces) && &file != ctx.synFile) {
        ctx.out.prepare(out.off + offset, sec.size);
        writeSection(ctx, file, sec, unusualFlags, ctx.out.buf + out.off + offset, out.addr + offset);
      }
      pos = offset + placedSize(ctx, file, sec);
    }
  }
  if (isStarted)
    fillGap(pos, out.size);
}

// Writes the pieces of a shard of a merged section and the gaps after them.
static void writeShard(Ctx &ctx, const Merged &merged, const Shard &shard) {
  const u64 shardOff = fileOffset(ctx, merged) + shard.off;
  const u64 nextShard = std::min(alignTo(shard.off + shard.size, 1ull << merged.p2align), merged.size);
  ctx.out.prepare(shardOff, shard.size);
  u8 *at = ctx.out.buf + shardOff;
  u64 pos = 0;
  for (const Shard::Piece &piece : shard.pieces) {
    ctx.out.fillGap(shardOff + pos, shardOff + piece.off);
    memcpy(at + piece.off, piece.data, piece.len);
    pos = piece.off + piece.len;
  }
  ctx.out.fillGap(shardOff + pos, fileOffset(ctx, merged) + nextShard);
}

// .eh_frame and .eh_frame_hdr

// Copies a CIE or FDE and relocates it.
static void copyEhPiece(Ctx &ctx, const ObjFile &file, const Sec &sec, const EhPiece &piece) {
  u8 *at = synAt(ctx, SynEhFrame) + piece.out;
  ctx.out.prepare(at - ctx.out.buf, piece.size);
  memcpy(at, file.data + sec.off + piece.off, piece.size);
  // The size may include padding.
  write<u32>(at, piece.size - 4);
  if (piece.rel == noRel)
    return;

  const Rela *rels = file.rels(&sec);
  const Rela *begin = rels + piece.rel;
  const Rela *end = begin;
  while (end != rels + sec.numRel && end->offset < piece.off + piece.size)
    ++end;
  ctx.arch->relocate(ctx, file, sec, begin, end, at - piece.off, synAddr(ctx, SynEhFrame) + piece.out - piece.off);
}

namespace {
// An FdeEntry before it is known whether 32 bits are enough
struct WideFdeEntry {
  i64 pc; // INT64_MAX if the FDE covers nothing
  i64 fde;
};
} // namespace

// Whether relocations change the size of the range of an FDE, which is 0 in the input. offset: of the field in the
// section (lld: hasZeroPcRange)
static bool isRangeRelocated(Ctx &ctx, const ObjFile &file, const Sec &sec, const EhPiece &fde, u64 offset, u32 size) {
  if (ctx.arch->machine != EM_RISCV || fde.rel == noRel)
    return false;
  const Rela *rels = file.rels(&sec);
  std::vector<u64> values;
  for (u32 i = fde.rel; i < sec.numRel && rels[i].offset < offset + size; ++i) {
    if (rels[i].offset < offset)
      continue;
    const u32 symIndex = rels[i].sym;
    const u64 symVA =
        symIndex < file.firstGlobal ? file.localVA[symIndex] : ctx.symVA[file.symId[symIndex - file.firstGlobal]];
    values.push_back(targetVA(ctx, file, rels[i], symVA));
  }
  return !values.empty() && !(values.size() == 2 && values[0] == values[1]);
}

// Calls fn(eh, fde, entry) for the live FDEs of a file. (lld: EhFrameHeader::forEachFde)
static void forEachFde(Ctx &ctx, const ObjFile &file, auto fn) {
  const u64 headerVA = synAddr(ctx, SynEhFrameHdr);
  const bool hasHeader = synOut(ctx, SynEhFrameHdr);
  for (const EhSec &eh : file.ehs) {
    const Sec &sec = *eh.sec;
    const u8 *data = file.data + sec.off;
    const Rela *rels = file.rels(&sec);
    // The size of the addresses in the FDEs of the last CIE, or 0 if it is not known
    u32 pointerSize = 0;
    u32 lastCie = ~0u;
    for (const EhPiece &fde : eh.fdes) {
      if (fde.out == dead)
        continue;
      if (!hasHeader) {
        fn(eh, fde, WideFdeEntry{});
        continue;
      }

      if (fde.cie != lastCie) {
        lastCie = fde.cie;
        pointerSize = ehPointerSize(ctx.fdeEncodings.find(eh.cies[fde.cie].cie)->second);
      }
      const u8 *rangeSize = data + fde.off + 8 + pointerSize;
      const bool hasRange = pointerSize && fde.size >= 8 + 2 * pointerSize;
      const bool isZero =
          hasRange && std::all_of(rangeSize, rangeSize + pointerSize, [](u8 byte) { return byte == 0; });
      if (isZero && !isRangeRelocated(ctx, file, sec, fde, rangeSize - data, pointerSize)) {
        fn(eh, fde, WideFdeEntry{INT64_MAX, 0});
        continue;
      }
      const Rela &rel = rels[fde.rel];
      const bool isLocal = rel.sym < file.firstGlobal;
      const u64 symVA = isLocal ? file.localVA[rel.sym] : ctx.symVA[file.symId[rel.sym - file.firstGlobal]];
      const i64 pc = addressOf(symVA) + rel.addend - headerVA;
      const i64 fdeOff = synOut(ctx, SynEhFrame)->addr + fde.out - headerVA;
      fn(eh, fde, WideFdeEntry{pc, fdeOff});
    }
  }
}

// Writes the CIEs and FDEs of a file, and its entries for .eh_frame_hdr to ctx.fdeEntries.
static void writeEhFrame(Ctx &ctx, u32 pos) {
  const ObjFile &file = *ctx.liveObjs[pos];
  for (const EhSec &eh : file.ehs)
    for (const EhPiece &cie : eh.cies)
      if (cie.out != dead)
        copyEhPiece(ctx, file, *eh.sec, cie);

  u8 *ehFrame = synAt(ctx, SynEhFrame);
  FdeEntry *entry = ctx.fdeEntries + ctx.firstFde[pos];
  forEachFde(ctx, file, [&](const EhSec &eh, const EhPiece &fde, const WideFdeEntry &wide) {
    copyEhPiece(ctx, file, *eh.sec, fde);
    write<u32>(ehFrame + fde.out + 4, fde.out + 4 - eh.cies[fde.cie].cie);
    if (ctx.isEhFrameHdrWide)
      return;
    if (unlikely(wide.pc != i32(wide.pc) && wide.pc != INT64_MAX))
      unsupported(ctx, file.name() + ": an FDE for an address that is not in the image");
    // writeEhFrameHdr() drops the entries of FDEs that cover nothing.
    *entry++ = {i32(std::min<i64>(wide.pc, INT32_MAX)), i32(wide.fde)};
  });
}

bool yauld::updateEhFrameHdr(Ctx &ctx) {
  if (!synOut(ctx, SynEhFrameHdr))
    return false;
  ctx.isEhFrameHdrWide = false;
  if (isSmallImage(ctx))
    return false;
  assignValues(ctx);
  const i64 ehFrame = synOut(ctx, SynEhFrame)->addr - synAddr(ctx, SynEhFrameHdr) - 4;
  atomic<bool> isWide = ehFrame != i32(ehFrame);
  parallelFor(ctx, ctx.liveObjs.size, [&](size_t i) {
    forEachFde(ctx, *ctx.liveObjs[i], [&](const EhSec &, const EhPiece &, const WideFdeEntry &entry) {
      if (entry.pc != INT64_MAX && (entry.pc != i32(entry.pc) || entry.fde != i32(entry.fde)))
        isWide.store(true, relaxed);
    });
  });
  ctx.isEhFrameHdrWide = isWide;
  // It never shrinks, as the addresses could alternate otherwise.
  const u64 size = 16 + sizeof(WideFdeEntry) * u64(ctx.numFdes);
  if (!isWide || synSec(ctx, SynEhFrameHdr).size >= size)
    return false;
  resizeSynthetic(ctx, SynEhFrameHdr, size);
  return true;
}

// Sorts the entries by address. They consist of a few sorted runs, because the files are mostly in the order of the
// output. Returns the sorted array, which is ctx.fdeEntries or a new one.
static FdeEntry *sortFdeEntries(Ctx &ctx) {
  auto isLess = [](const FdeEntry &a, const FdeEntry &b) { return a.pc < b.pc; };
  std::vector<u32> runs{0}; // where each run starts, and then the end
  for (u32 i = 1; i < ctx.numFdes; ++i)
    if (isLess(ctx.fdeEntries[i], ctx.fdeEntries[i - 1]))
      runs.push_back(i);
  runs.push_back(ctx.numFdes);

  FdeEntry *from = ctx.fdeEntries;
  FdeEntry *to = alloc<FdeEntry>(ctx.numFdes);
  while (runs.size() > 2) {
    // Merge each two runs.
    std::vector<u32> merged;
    for (size_t i = 0; i + 1 < runs.size(); i += 2) {
      const u32 begin = runs[i];
      const u32 middle = runs[i + 1];
      const u32 end = i + 2 < runs.size() ? runs[i + 2] : middle;
      std::merge(from + begin, from + middle, from + middle, from + end, to + begin, isLess);
      merged.push_back(begin);
    }
    merged.push_back(ctx.numFdes);
    runs.swap(merged);
    std::swap(from, to);
  }
  return from;
}

// Writes .eh_frame_hdr with fields of 64 bits.
static void writeWideEhFrameHdr(Ctx &ctx) {
  std::vector<WideFdeEntry> entries;
  for (const ObjFile *file : ctx.liveObjs)
    forEachFde(ctx, *file, [&](const EhSec &, const EhPiece &, const WideFdeEntry &entry) {
      if (entry.pc != INT64_MAX)
        entries.push_back(entry);
    });
  std::stable_sort(entries.begin(), entries.end(),
                   [](const WideFdeEntry &a, const WideFdeEntry &b) { return a.pc < b.pc; });
  auto hasSamePc = [](const WideFdeEntry &a, const WideFdeEntry &b) { return a.pc == b.pc; };
  entries.erase(std::unique(entries.begin(), entries.end(), hasSamePc), entries.end());

  const u64 off = ctx.syn[SynEhFrameHdr].off;
  const u64 size = synSec(ctx, SynEhFrameHdr).size;
  const u64 entriesSize = entries.size() * sizeof(WideFdeEntry);
  u8 *at = ctx.out.buf + off;
  ctx.out.prepare(off, size);
  write<u32>(at, 0x3c031c01); // version 1; DW_EH_PE_pcrel | sdata8, udata4, datarel | sdata8
  write<u64>(at + 4, synOut(ctx, SynEhFrame)->addr - synAddr(ctx, SynEhFrameHdr) - 4);
  write<u32>(at + 12, entries.size());
  memcpy(at + 16, entries.data(), entriesSize);
  ctx.out.fillGap(off + 16 + entriesSize, off + size);
}

// lld: EhFrameHeader::writeTo
static void writeEhFrameHdr(Ctx &ctx) {
  if (ctx.isEhFrameHdrWide) {
    writeWideEhFrameHdr(ctx);
    return;
  }
  FdeEntry *begin = sortFdeEntries(ctx);
  FdeEntry *end =
      std::unique(begin, begin + ctx.numFdes, [](const FdeEntry &a, const FdeEntry &b) { return a.pc == b.pc; });
  // writeEhFrame() has given this address to all FDEs that cover nothing.
  if (end != begin && end[-1].pc == INT32_MAX)
    --end;

  const u64 off = ctx.syn[SynEhFrameHdr].off;
  const u64 size = synSec(ctx, SynEhFrameHdr).size;
  const u64 entriesSize = (end - begin) * sizeof(FdeEntry);
  u8 *at = ctx.out.buf + off;
  ctx.out.prepare(off, size);
  write<u32>(at, 0x3b031b01); // version 1; DW_EH_PE_pcrel | sdata4, udata4, datarel | sdata4
  write<u32>(at + 4, synOut(ctx, SynEhFrame)->addr - synAddr(ctx, SynEhFrameHdr) - 4);
  write<u32>(at + 8, end - begin);
  memcpy(at + 12, begin, entriesSize);
  ctx.out.fillGap(off + 12 + entriesSize, off + size);
}

// Symbol tables

// Returns the address that the value of a TLS symbol is relative to.
static u64 tlsBaseFor(Ctx &ctx, const ObjFile &file) {
  if (!ctx.hasTlsSegment && !ctx.arg.relocatable)
    diag(ctx, {file.pos}, file.name() + " has an STT_TLS symbol but doesn't have a PT_TLS segment");
  return ctx.tlsBase;
}

// Sets st_shndx for a section index or reservedShndx(). Returns whether it can hold that.
static inline bool setShndx(ElfSym &sym, u32 shndx) {
  sym.shndx = shndx;
  if (likely(shndx < SHN_LORESERVE || shndx >= reservedShndx(SHN_LORESERVE)))
    return true;
  sym.shndx = SHN_XINDEX;
  return false;
}

// Does this for an entry of .symtab.
static inline void setSymtabShndx(Ctx &ctx, ElfSym &sym, u32 shndx) {
  if (!setShndx(sym, shndx) && !ctx.symtabShndx.empty())
    ctx.symtabShndx[&sym - (ElfSym *)synAt(ctx, SynSymtab)] = shndx;
}

// The address of the ifunc is its PLT entry. The dynamic linker must not call that as a resolver.
// Returns the section index.
static u32 setCanonical(Ctx &ctx, ElfSym &sym) {
  sym.info = (sym.info & 0xf0) | STT_FUNC;
  sym.size = 0;
  return ctx.syn[SynIplt].out + 1;
}

// Appends a name to .strtab at `pos` and returns its offset, 0 for an empty one.
static u32 addName(char *strtab, auto &pos, string_view name) {
  if (name.empty())
    return 0;
  const u32 off = pos;
  memcpy(strtab + off, name.data(), name.size());
  strtab[off + name.size()] = 0;
  pos += name.size() + 1;
  return off;
}

// Writes the local symbols of a file to .symtab and their names to .strtab.
static void writeLocals(Ctx &ctx, const ObjFile &file) {
  ElfSym *at = (ElfSym *)synAt(ctx, SynSymtab) + file.localStart;
  char *strtab = (char *)synAt(ctx, SynStrtab);
  u32 namePos = file.localName;
  ctx.out.prepare((u8 *)at - ctx.out.buf, file.numLocals * sizeof(ElfSym));
  ctx.out.prepare((u8 *)strtab + namePos - ctx.out.buf, file.localNameSize);
  if (!file.fileSym.empty())
    *at++ = {addName(strtab, namePos, file.fileSym), STT_FILE, 0, SHN_ABS, 0, 0};

  for (u32 i = 1; i < file.firstGlobal; ++i) {
    if (!localInSymtab(file, i))
      continue;
    ElfSym sym = file.syms[i];
    u32 shndx = reservedShndx(SHN_ABS);
    sym.name = addName(strtab, namePos, {file.strtab + sym.name, file.localLen[i]});
    const u32 secIndex = file.secOf(file.syms[i]);
    if (secIndex != noSec) {
      if (secIndex >= firstSec)
        shndx = ctx.shndxOfClass[file.secs[secIndex].osec];
      sym.value = addressOf(file.localVA[i]);
      if (sym.type() == STT_TLS)
        sym.value -= tlsBaseFor(ctx, file);
      if (isCanonical(ctx, file, i))
        shndx = setCanonical(ctx, sym);
    }
    *at = sym;
    setSymtabShndx(ctx, *at++, shndx);
  }
}

static u32 bindingOf(Ctx &ctx, u32 id, bool isLocal) {
  const u32 state = ctx.symState[id];
  if (isLocal)
    return STB_LOCAL;
  if (state & Weak)
    return STB_WEAK;
  return state & Unique && ctx.arg.gnuUnique ? STB_GNU_UNIQUE : STB_GLOBAL;
}

// The next two functions fill all of an entry but st_shndx, and return the section index or reservedShndx().

// The symbol is one that the linker defines or that only options and scripts refer to.
static u32 fillLinkerSymbol(Ctx &ctx, u32 id, ElfSym &entry) {
  const u32 type = typeOf(ctx, id);
  entry.info |= type;
  if (kindOf(ctx, id) != KDefined)
    return SHN_UNDEF;
  const LinkerSym &sym = ctx.linkerSyms[ctx.symDef[id].sym];
  if (sym.kind != LinkerSym::TlsBase) {
    entry.value = addressOf(ctx.symVA[id]);
    if (type == STT_TLS)
      entry.value -= ctx.tlsBase;
  }
  return shndxOfBase(ctx, sym.cls);
}

// The symbol is a global one in .symtab or .dynsym.
static u32 fillSymbol(Ctx &ctx, u32 id, u32 name, bool isLocal, ElfSym &entry) {
  entry = {name, u8(bindingOf(ctx, id, isLocal) << 4), u8(visOf(ctx, id)), 0, 0, 0};
  const u32 defFile = ctx.symDef[id].file;
  if (!defFile)
    return fillLinkerSymbol(ctx, id, entry);

  const ElfSym &def = elfSym(ctx, id);
  const bool isInDso = defFile & dsoBit;
  // The dynamic linker resolves an ifunc of a shared library; here it is a function.
  entry.info |= isInDso && def.type() == STT_GNU_IFUNC ? STT_FUNC : def.type();
  entry.other |= otherBits(ctx, id);
  if (kindOf(ctx, id) != KDefined)
    return SHN_UNDEF;

  const Sec *sec = ctx.symSec[id];
  if (isOfDso(ctx, id)) {
    // The dynamic linker takes an undefined function with a value for the address of the function.
    entry.value = addressOf(ctx.symVA[id]);
    const bool isCopied = !slotsOf(ctx, id).plt;
    if (!isCopied)
      return SHN_UNDEF;
    entry.size = def.size;
    return ctx.shndxOfClass[sec->osec];
  }

  entry.size = def.size;
  if (ctx.arg.relocatable && sec && ctx.objs[sec->file] == ctx.commonFile) {
    entry.value = 1ull << sec->p2align;
    return reservedShndx(SHN_COMMON);
  }
  entry.value = addressOf(ctx.symVA[id]);
  if (def.type() == STT_TLS && sec)
    entry.value -= tlsBaseFor(ctx, *ctx.objs[sec->file]);
  if (def.type() == STT_GNU_IFUNC && ctx.symFlags[id].load(relaxed) & NeedAddress)
    return setCanonical(ctx, entry);
  return sec ? ctx.shndxOfClass[sec->osec] : reservedShndx(SHN_ABS);
}

// Writes the global symbols of a chunk to .symtab and their names to .strtab. Those that a version script or their
// visibility makes local are among the local ones.
static void writeGlobals(Ctx &ctx, u32 chunkIndex) {
  ElfSym *symtab = (ElfSym *)synAt(ctx, SynSymtab);
  char *strtab = (char *)synAt(ctx, SynStrtab);
  SymChunk pos = ctx.symChunks[chunkIndex];
  SymChunk end{ctx.numLocalSyms, ctx.numSymtab, synSec(ctx, SynStrtab).size};
  // The symbols of thunks come last among the local ones, and their names after all others.
  if (ctx.thunkFile) {
    end.localized = ctx.thunkFile->localStart;
    end.name = ctx.thunkFile->localName;
  }
  if (chunkIndex + 1 < ctx.symChunks.size)
    end = ctx.symChunks[chunkIndex + 1];
  ctx.out.prepare((u8 *)(symtab + pos.localized) - ctx.out.buf, (end.localized - pos.localized) * sizeof(ElfSym));
  ctx.out.prepare((u8 *)(symtab + pos.global) - ctx.out.buf, (end.global - pos.global) * sizeof(ElfSym));
  ctx.out.prepare((u8 *)strtab + pos.name - ctx.out.buf, end.name - pos.name);

  const size_t first = size_t(chunkIndex) * symChunkSize;
  const size_t last = std::min<size_t>(ctx.symVector.size, first + symChunkSize);
  for (size_t i = first; i < last; ++i) {
    const u32 id = ctx.symVector[i];
    const SymtabPart part = symtabPart(ctx, id);
    if (part == NotInSymtab)
      continue;
    const u32 name = addName(strtab, pos.name, nameInSymtab(ctx, id));
    auto &index = part == Global ? pos.global : pos.localized;
    ElfSym &entry = symtab[index++];
    setSymtabShndx(ctx, entry, fillSymbol(ctx, id, name, /*isLocal=*/part == Localized, entry));
  }
}

// Headers

static void writeElfHeader(Ctx &ctx) {
  // OutputFile::close() writes the magic number.
  const u8 ident[16] = {0, 0, 0, 0, ELFCLASS64, ELFDATA2LSB, EV_CURRENT};
  Ehdr header{};
  memcpy(header.ident, ident, sizeof ident);
  header.ident[EI_OSABI] = ctx.osabi;
  header.type = ctx.arg.pic ? ET_DYN : ET_EXEC;
  header.machine = ctx.arch->machine;
  header.version = EV_CURRENT;
  header.flags = ctx.elfFlags;
  header.entry = ctx.entryVA;
  header.ehsize = sizeof(Ehdr);
  header.phnum = ctx.phdrs.size();
  header.shentsize = sizeof(Shdr);
  if (ctx.arg.relocatable) {
    header.type = ET_REL;
  } else {
    header.phoff = sizeof(Ehdr);
    header.phentsize = sizeof(Phdr);
  }
  if (ctx.arg.sectionHeader) {
    header.shoff = ctx.shdrOff;
    // The first section header has what is too large for these.
    Shdr &first = *(Shdr *)(ctx.out.buf + ctx.shdrOff);
    const u32 shnum = ctx.outs.size() + 1;
    const u32 shstrndx = ctx.syn[SynShstrtab].out + 1;
    if (shnum < SHN_LORESERVE)
      header.shnum = shnum;
    else
      first.size = shnum;
    if (shstrndx < SHN_LORESERVE) {
      header.shstrndx = shstrndx;
    } else {
      header.shstrndx = SHN_XINDEX;
      first.link = shstrndx;
    }
  }
  write<Ehdr>(ctx.out.buf, header);
}

// Computes the offsets, addresses and sizes of a segment. headerLoad: the index of the PT_LOAD with the headers, or -1
static Phdr programHeader(Ctx &ctx, const OutPhdr &out, int headerLoad) {
  Phdr phdr{out.type, out.flags, 0, 0, 0, 0, 0, out.align};
  const bool isEmpty = out.first == OutPhdr::Empty;
  if (!isEmpty) {
    if (out.first >= 0) {
      phdr.offset = ctx.outs[out.first].off;
      phdr.vaddr = ctx.outs[out.first].addr;
    } else {
      phdr.offset = out.first == OutPhdr::FileHeader ? 0 : sizeof(Ehdr);
      phdr.vaddr = ctx.imageBase + phdr.offset;
    }
    if (out.last >= 0) {
      const OutSec &last = ctx.outs[out.last];
      phdr.filesz = last.off - phdr.offset + (last.type == SHT_NOBITS ? 0 : last.size);
      phdr.memsz = last.addr + last.size - phdr.vaddr;
    } else {
      phdr.filesz = (out.last == OutPhdr::FileHeader ? sizeof(Ehdr) : ctx.headerSize) - phdr.offset;
      phdr.memsz = phdr.filesz;
    }
  }
  if (out.type == PT_GNU_STACK && ctx.script->phdrs.empty())
    phdr.memsz = ctx.arg.stackSize;

  // The load address follows from that of the PT_LOAD that the segment is in.
  int load = headerLoad;
  if (out.type == PT_LOAD)
    load = &out - ctx.phdrs.data();
  else if (out.first >= 0)
    load = ctx.outs[out.first].load;
  const u64 lmaOffset = load < 0 || isEmpty ? 0 : ctx.phdrs[load].lmaOffset;
  phdr.paddr = out.lma.value_or(phdr.vaddr + lmaOffset);
  return phdr;
}

// Writes the ELF header, the program headers and the section headers.
static void writeHeaders(Ctx &ctx) {
  writeElfHeader(ctx);

  int headerLoad = -1;
  for (const OutPhdr &out : ctx.phdrs)
    if (out.type == PT_LOAD && (out.first == OutPhdr::FileHeader || out.first == OutPhdr::ProgramHeaders))
      headerLoad = &out - ctx.phdrs.data();
  Phdr *phdr = (Phdr *)(ctx.out.buf + sizeof(Ehdr));
  Phdr *lastLoad = nullptr;
  for (const OutPhdr &out : ctx.phdrs) {
    *phdr = programHeader(ctx, out, headerLoad);
    if (out.type == PT_LOAD)
      lastLoad = phdr;
    ++phdr;
  }
  // Include the trap instructions after the last segment, so that strip and other tools keep them.
  if (ctx.arg.separate != Config::NoSeparate && lastLoad && lastLoad->flags & PF_X) {
    lastLoad->filesz = alignTo(lastLoad->filesz, ctx.maxPageSize);
    lastLoad->memsz = std::max(lastLoad->memsz, lastLoad->filesz);
  }
  ctx.out.fillGap((u8 *)phdr - ctx.out.buf, ctx.headerSize);

  if (!ctx.arg.sectionHeader)
    return;
  Shdr *shdr = (Shdr *)(ctx.out.buf + ctx.shdrOff) + 1;
  for (const OutSec &out : ctx.outs)
    *shdr++ = {out.shName, out.type, out.flags, out.addr,  out.off,
               out.size,   out.link, out.info,  out.align, out.entsize};
}

// Dynamic relocations and the GOT

// Returns the addend of the dynamic relocation of a GOT entry or, if it has none, its contents.
static u64 gotValue(Ctx &ctx, const GotEntry &entry) {
  const bool isModuleId = entry.use == GotTlsLd || (entry.use == GotTlsGd && !entry.second);
  const bool isPreemptible = ctx.symFlags[entry.id].load(relaxed) & Preempt;
  if (isModuleId && !isPreemptible && !ctx.arg.shared)
    return 1; // that of the executable
  if (isModuleId || isPreemptible)
    return 0;
  u64 va;
  bool isUndefined;
  if (entry.id) {
    va = addressOf(ctx.symVA[entry.id]);
    isUndefined = kindOf(ctx, entry.id) != KDefined;
  } else {
    const ObjFile &file = *ctx.liveObjs[entry.local.file];
    const u32 symIndex = entry.local.sym;
    va = targetVA(ctx, file, {0, 0, symIndex, 0}, file.localVA[symIndex]);
    isUndefined = targetOf(ctx, file, symIndex).undef;
  }
  if (entry.use == GotAddress)
    return va;
  const bool isTpOffset = entry.use == GotTlsIe && !ctx.arg.shared;
  if (!isUndefined)
    va -= isTpOffset ? ctx.threadPointer : ctx.tlsBase;
  return entry.use == GotTlsGd ? va - ctx.arch->dtpBias : va;
}

void yauld::computeRelative(Ctx &ctx, const RelativeWords &words, Rela *out) {
  const u32 type = ctx.arch->relativeRel;
  if (words.sec == &synSec(ctx, SynGot)) {
    for (u32 i : words.rela)
      *out++ = {gotEntryVA(ctx, i + 1), type, 0, i64(gotValue(ctx, ctx.gotEntries[i]))};
    return;
  }

  const ObjFile &file = *ctx.objs[words.sec->file];
  const u64 secVA = ctx.outs[ctx.outOfClass[words.sec->osec]].addr + offsetOf(ctx, *words.sec);
  for (u32 i : words.rela) {
    const Rela &rel = file.rels(words.sec)[i];
    const bool isLocal = rel.sym < file.firstGlobal;
    const u64 symVA = isLocal ? file.localVA[rel.sym] : ctx.symVA[file.symId[rel.sym - file.firstGlobal]];
    *out++ = {secVA + rel.offset, type, 0, i64(targetVA(ctx, file, rel, symVA))};
  }
}

// Writes dynamic relocations, without the addends for -z rel.
static void writeRels(Ctx &ctx, u8 *at, const Vec<Rela> &rels) {
  ctx.out.prepare(at - ctx.out.buf, rels.size * dynRelSize(ctx));
  if (ctx.arg.isRela) {
    memcpy(at, rels.data, rels.size * sizeof(Rela));
    return;
  }
  for (const Rela &rel : rels) {
    memcpy(at, &rel, sizeof(Elf64_Rel));
    at += sizeof(Elf64_Rel);
  }
}

static void writeRelative(Ctx &ctx, const RelativeWords &words) {
  u8 *at = synAt(ctx, SynRelaDyn) + u64(words.firstRela) * dynRelSize(ctx);
  if (ctx.arg.isRela) {
    ctx.out.prepare(at - ctx.out.buf, words.rela.size * sizeof(Rela));
    computeRelative(ctx, words, (Rela *)at);
    return;
  }
  Vec<Rela> rels;
  rels.reserve(words.rela.size);
  rels.size = words.rela.size;
  computeRelative(ctx, words, rels.data);
  writeRels(ctx, at, rels);
}

static Rela irelativeOf(Ctx &ctx, const Ifunc &ifunc) {
  return {gotPltEntryVA(ctx, ifunc.plt), ctx.arch->irelativeRel, 0, i64(ifunc.resolver)};
}

// Writes the second symbols of ifuncs whose symbols have the addresses of PLT entries: those of the resolvers.
static void writeResolverSymbols(Ctx &ctx) {
  if (!synOut(ctx, SynSymtab))
    return;
  ElfSym *entry = (ElfSym *)synAt(ctx, SynSymtab) + ctx.firstResolver;
  char *strtab = (char *)synAt(ctx, SynStrtab);
  u32 namePos = ctx.resolverNames;
  for (const Ifunc &ifunc : ctx.ifuncs) {
    if (!ifunc.isCanonical)
      continue;
    const ObjFile &file = fileOfIfunc(ctx, ifunc);
    const ElfSym &def = ifunc.id ? elfSym(ctx, ifunc.id) : file.syms[ifunc.local.sym];
    const u32 shndx = ctx.shndxOfClass[file.secs[file.secOf(def)].osec];
    const string_view name = nameOfIfunc(ctx, ifunc);
    ctx.out.prepare((u8 *)entry - ctx.out.buf, sizeof(ElfSym));
    ctx.out.prepare((u8 *)strtab + namePos - ctx.out.buf, name.size() + 1);
    *entry = {namePos, STT_GNU_IFUNC, 0, 0, ifunc.resolver, def.size};
    setSymtabShndx(ctx, *entry++, shndx);
    memcpy(strtab + namePos, name.data(), name.size());
    strtab[namePos + name.size()] = 0;
    namePos += name.size() + 1;
  }
}

Vec<Rela> yauld::computeOtherDynRelocs(Ctx &ctx) {
  Vec<Rela> rela;
  for (const DynReloc &rel : ctx.dynRelocs) {
    const u64 secVA = ctx.outs[ctx.outOfClass[rel.sec->osec]].addr + offsetOf(ctx, *rel.sec);
    rela.push({secVA + rel.off, rel.type, slotsOf(ctx, rel.sym).dynsym, rel.addend});
  }
  for (const CopiedSym &copied : ctx.copiedSyms)
    if (!copied.alias)
      rela.push({addressOf(ctx.symVA[copied.id]), ctx.arch->copyRel, slotsOf(ctx, copied.id).dynsym, 0});
  for (u32 i = 0; i < ctx.gotEntries.size; ++i) {
    const GotEntry &entry = ctx.gotEntries[i];
    const u32 type = gotRelType(ctx, entry);
    const bool isPreemptible = ctx.symFlags[entry.id].load(relaxed) & Preempt;
    if (type && type != ctx.arch->relativeRel)
      rela.push(
          {gotEntryVA(ctx, i + 1), type, isPreemptible ? slotsOf(ctx, entry.id).dynsym : 0, i64(gotValue(ctx, entry))});
  }
  return rela;
}

static void writeGot(Ctx &ctx) {
  u8 *header = synAt(ctx, SynGot);
  if (!header)
    return;
  const u32 headerEntries = ctx.arch->gotHeaderEntries;
  if (headerEntries)
    write<u64>(header, synAddr(ctx, SynDynamic));
  u8 *got = header + 8 * headerEntries;
  for (u32 i = 0; i < ctx.gotEntries.size; ++i) {
    const GotEntry &entry = ctx.gotEntries[i];
    const u32 type = gotRelType(ctx, entry);
    const bool isRelative = type == ctx.arch->relativeRel;
    bool hasContents;
    if (entry.use == GotTlsDesc) // The second entry of a TLS descriptor stores the addend.
      hasContents = entry.second && ctx.arg.applyDynamicRelocs;
    else
      hasContents = !type || ctx.arg.applyDynamicRelocs || (isRelative && ctx.arg.relrPack);
    if (hasContents)
      write<u64>(got + 8 * i, gotValue(ctx, entry));
  }
}

// Writes the relocations of .rela.dyn that are not R_*_RELATIVE, or with --pack-dyn-relocs=android all.
static void writeDynRelocs(Ctx &ctx) {
  u8 *at = synAt(ctx, SynRelaDyn);
  if (ctx.arg.androidPack) {
    if (at) {
      ctx.out.prepare(at - ctx.out.buf, ctx.androidRelocs.size());
      memcpy(at, ctx.androidRelocs.data(), ctx.androidRelocs.size());
    }
    return;
  }
  Vec<Rela> rela = computeOtherDynRelocs(ctx);

  std::sort(rela.begin(), rela.end(),
            [](const Rela &a, const Rela &b) { return a.sym != b.sym ? a.sym < b.sym : a.offset < b.offset; });
  for (const Ifunc &ifunc : ctx.ifuncs)
    rela.push(irelativeOf(ctx, ifunc));
  if (rela.size)
    writeRels(ctx, at + u64(dynRelSize(ctx)) * ctx.numRelative, rela);
}

static void writeRelaPlt(Ctx &ctx) {
  Vec<Rela> rela;
  for (u32 i = 0; i < ctx.pltSyms.size; ++i) {
    const i64 addend = ctx.arg.zMarkPlt ? pltEntryVA(ctx, i + 1) : 0;
    rela.push({gotPltEntryVA(ctx, i + 1), ctx.arch->pltRel, slotsOf(ctx, ctx.pltSyms[i]).dynsym, addend});
  }
  if (sectionOfIrelative(ctx) == SynRelaPlt)
    for (const Ifunc &ifunc : ctx.ifuncs)
      rela.push(irelativeOf(ctx, ifunc));
  if (rela.size)
    writeRels(ctx, synAt(ctx, SynRelaPlt), rela);
}

// Gaps and small sections

// Returns the ranges of the file that get trap instructions: those between the sections of an executable segment, and
// after it up to the next page. (lld: Writer::writeTrapInstr)
static std::vector<std::pair<u64, u64>> trapRanges(Ctx &ctx) {
  std::vector<std::pair<u64, u64>> ranges;
  if (ctx.arg.separate == Config::NoSeparate)
    return ranges;
  // lld writes whole instructions of 4 bytes.
  auto add = [&](u64 begin, u64 end) { ranges.push_back({begin & ~3ull, end - (end & 3)}); };

  const OutSec *prev = nullptr;
  for (const OutSec &out : ctx.outs) {
    if (out.load < 0 || !(ctx.phdrs[out.load].flags & PF_X))
      continue;
    if (prev && prev->load == out.load)
      add(prev->off + prev->size, out.off);
    prev = &out;
  }
  for (const OutPhdr &phdr : ctx.phdrs) {
    if (phdr.type != PT_LOAD || !(phdr.flags & PF_X) || phdr.last < 0)
      continue;
    const OutSec &last = ctx.outs[phdr.last];
    const u64 end = last.off + (last.type == SHT_NOBITS ? 0 : last.size);
    add(end, alignTo(end, ctx.maxPageSize));
  }
  return ranges;
}

// Fills the space between output sections, and clears the sections of the linker that writeSmall() writes.
static void fillGaps(Ctx &ctx) {
  const std::vector<std::pair<u64, u64>> traps = trapRanges(ctx);
  auto fillGap = [&](u64 begin, u64 end) {
    ctx.out.fillGap(begin, end);
    for (const auto &[trapBegin, trapEnd] : traps)
      ctx.out.fillGap(std::max(trapBegin, begin), std::min(trapEnd, end), ctx.arch->trap);
  };

  std::vector<const OutSec *> outs;
  for (const OutSec &out : ctx.outs)
    if (out.type != SHT_NOBITS)
      outs.push_back(&out);
  // With SECTIONS, there may be others between sections without SHF_ALLOC.
  std::stable_sort(outs.begin(), outs.end(), [](const OutSec *a, const OutSec *b) { return a->off < b->off; });
  u64 pos = ctx.headerSize;
  for (const OutSec *out : outs) {
    fillGap(pos, out->off);
    pos = std::max(pos, out->off + out->size);
  }
  const bool hasShdrs = ctx.arg.sectionHeader && !ctx.arg.oformatBinary;
  fillGap(pos, hasShdrs ? ctx.shdrOff + sizeof(Shdr) : ctx.fileSize);

  for (int i = 0; i < numSynthetics; ++i) {
    if (ctx.syn[i].out < 0)
      continue;
    const OutSec &out = ctx.outs[ctx.syn[i].out];
    if (out.type == SHT_NOBITS || !out.encoded.empty())
      continue;
    const u64 off = ctx.syn[i].off;
    const u64 size = synSec(ctx, Synthetic(i)).size;
    switch (i) {
    case SynSymtab:
      // The null symbol
      ctx.out.fillGap(off, off + sizeof(ElfSym));
      break;
    case SynStrtab:
      // The empty name
      ctx.out.fillGap(off, off + 1);
      break;
    case SynEhFrame:
      // The terminator
      ctx.out.fillGap(off + size - 4, off + size);
      break;
    case SynEhFrameHdr:
    case SynRelaDyn:
    case SynDebugNames:
    case SynGdbIndex:
      // Other tasks prepare and write all of it.
      break;
    default:
      ctx.out.prepare(off, size);
      ctx.out.fillGap(off, off + size);
    }
  }
}

static void writeNote(Ctx &ctx, Synthetic synthetic, u32 type, u32 name, string_view desc) {
  u8 *at = synAt(ctx, synthetic);
  if (!at)
    return;
  const u32 header[] = {4, u32(desc.size()), type, name};
  static_assert(sizeof header == buildIdOffset);
  memcpy(at, header, sizeof header);
  memcpy(at + sizeof header, desc.data(), desc.size());
}

static void writeNotes(Ctx &ctx) {
  if (u8 *at = synAt(ctx, SynMemtagNote)) {
    const Config &config = ctx.arg;
    const u32 value =
        config.memtagMode | (config.memtagHeap ? NT_MEMTAG_HEAP : 0) | (config.memtagStack ? NT_MEMTAG_STACK : 0);
    constexpr char name[] = "Android";
    const u32 header[] = {sizeof name, sizeof value, NT_ANDROID_TYPE_MEMTAG};
    static_assert(sizeof header + sizeof name + sizeof value == memtagNoteSize);
    memcpy(at, header, sizeof header);
    memcpy(at + sizeof header, name, sizeof name);
    write<u32>(at + sizeof header + sizeof name, value);
  }
  // Names, as little-endian words
  constexpr u32 gnu = 0x554e47;
  constexpr u32 fdo = 0x4f4446;
  constexpr u32 FDO_PACKAGING_METADATA = 0xcafe1a7e;
  const string &package = ctx.arg.packageMetadata;
  const u32 property[] = {ctx.arch->featureAnd, 4, ctx.features, 0};
  writeNote(ctx, SynBuildId, NT_GNU_BUILD_ID, gnu, ctx.arg.buildId.value_or(""));
  writeNote(ctx, SynPackageNote, FDO_PACKAGING_METADATA, fdo, {package.c_str(), package.size() + 1});
  writeNote(ctx, SynGnuProperty, NT_GNU_PROPERTY_TYPE_0, gnu, {(const char *)property, sizeof property});
}

// Writes the section symbols for --emit-relocs and -r, and the STT_FILE symbol before localized symbols.
static void writeSpecialSymbols(Ctx &ctx) {
  if (!synOut(ctx, SynSymtab))
    return;
  const u64 symtabOff = ctx.syn[SynSymtab].off;
  ElfSym *symtab = (ElfSym *)synAt(ctx, SynSymtab);
  u32 index = ctx.firstResolver - ctx.sectionSyms.size();
  ctx.out.prepare(symtabOff + index * sizeof(ElfSym), ctx.sectionSyms.size() * sizeof(ElfSym));
  for (u32 cls : ctx.sectionSyms) {
    symtab[index] = {0, STT_SECTION, 0, 0, ctx.outs[ctx.outOfClass[cls]].addr, 0};
    setSymtabShndx(ctx, symtab[index++], ctx.shndxOfClass[cls]);
  }

  if (ctx.hasFileSym) {
    const u32 fileIndex = ctx.symChunks[0].localized - 1;
    ctx.out.prepare(symtabOff + fileIndex * sizeof(ElfSym), sizeof(ElfSym));
    symtab[fileIndex] = {0, STT_FILE, 0, SHN_ABS, 0, 0};
  }
}

// Writes .dynsym and .gnu.version.
static void writeDynamicSymbols(Ctx &ctx) {
  ElfSym *dynsym = (ElfSym *)synAt(ctx, SynDynsym);
  u8 *versym = synAt(ctx, SynVersym);
  for (u32 i = 0; i < ctx.dynSyms.size; ++i) {
    const u32 id = ctx.dynSyms[i].id;
    setShndx(dynsym[i + 1], fillSymbol(ctx, id, ctx.dynSyms[i].name, /*isLocal=*/false, dynsym[i + 1]));
    if (!versym)
      continue;

    u32 version = std::max<u32>(ctx.symVersion[id], VER_NDX_GLOBAL);
    if (isOfDso(ctx, id)) {
      constexpr u32 hiddenBit = 0x8000;
      const DsoFile &dso = dsoOf(ctx, id);
      const u32 dsoVersion = dso.versionOf(ctx.symDef[id].sym) & ~hiddenBit;
      version = dsoVersion == VER_NDX_GLOBAL ? dsoVersion : dso.vernaux[dsoVersion];
    } else if (kindOf(ctx, id) != KDefined) {
      version = VER_NDX_LOCAL;
    }
    write<u16>(versym + 2 * (i + 1), version);
  }
}

// Writes the headers and all that is too small for tasks of its own.
static void writeSmall(Ctx &ctx) {
  if (ctx.arg.oformatBinary) {
    fillGaps(ctx);
  } else {
    ctx.out.prepare(0, ctx.headerSize);
    ctx.out.prepare(ctx.shdrOff, ctx.fileSize - ctx.shdrOff);
    fillGaps(ctx);
    writeHeaders(ctx);
  }

  auto copy = [&](Synthetic synthetic, const void *data, size_t size) {
    if (size && synOut(ctx, synthetic))
      memcpy(synAt(ctx, synthetic), data, size);
  };
  copy(SynInterp, ctx.arg.interp.c_str(), ctx.arg.interp.size() + 1);
  writeNotes(ctx);
  copy(SynDynstr, ctx.dynstr.data.data(), ctx.dynstr.data.size());
  if (const OutSec *shstrtab = synOut(ctx, SynShstrtab); shstrtab && shstrtab->encoded.empty())
    copy(SynShstrtab, ctx.shstrtab.data.data(), ctx.shstrtab.data.size());
  copy(SynVerdef, ctx.verdef.data, ctx.verdef.size);
  copy(SynVerneed, ctx.verneed.data, ctx.verneed.size);
  copy(SynGnuHash, ctx.gnuHash.data, 4 * ctx.gnuHash.size);
  copy(SynHash, ctx.sysvHash.data, 4 * ctx.sysvHash.size);
  copy(SynRelrDyn, ctx.relr.data, 8 * ctx.relr.size);
  copy(SynDynamic, ctx.dynamicEntries.data, 16 * ctx.dynamicEntries.size);
  writeSpecialSymbols(ctx);
  writeDynamicSymbols(ctx);
  writeGot(ctx);
  writeDynRelocs(ctx);
  writeResolverSymbols(ctx);
  if (ctx.arg.applyDynamicRelocs)
    for (const Ifunc &ifunc : ctx.ifuncs)
      write<u64>(synAt(ctx, SynGotPlt) + (gotPltEntryVA(ctx, ifunc.plt) - synAddr(ctx, SynGotPlt)), ifunc.resolver);

  ctx.arch->writePlt(ctx);
  writeRelaPlt(ctx);
}

// Tasks

namespace {
struct Task {
  enum Kind {
    // Input sections of ctx.outs[index] in [begin, end)
    Range,
    // The shards [begin, end) of ctx.mergedSecs[index]
    Shards,
    // Part `begin` of OutSec::encoded of ctx.outs[index]
    Encoded,
    // .eh_frame of the files [begin, end) of ctx.liveObjs
    Eh,
    // The local symbols of the files [begin, end) of ctx.liveObjs
    Locals,
    // ctx.symChunks[index]
    Globals,
    // [begin, end) of ctx.relativeWords
    Relative,
    // Task `index` of the section
    GdbIndex,
    DebugNames
  };
  // About where in the file it writes: the tasks run in this order.
  u64 off;
  Kind kind;
  u32 index;
  u64 begin;
  u64 end;
};
} // namespace

// Whether the output section consists of one section of the linker, for which there are other tasks.
static bool isSynthetic(Ctx &ctx, const OutSec &out) {
  const Vec<RunRef> &runs = ctx.classRuns[out.cls];
  if (runs.size != 1 || runs[0].file != ctx.synFile)
    return false;
  return placedSize(ctx, *ctx.synFile, ctx.synFile->secs[runs[0].first]) == out.size;
}

// Adds the tasks for output sections with input sections or with an index of the linker. only: null for all sections,
// or the one to write
static void addSectionTasks(Ctx &ctx, Vec<Task> &tasks, const OutSec *only) {
  auto isSkipped = [&](const OutSec &out) { return out.type == SHT_NOBITS || (only && only != &out); };
  for (u32 i = 0; i < ctx.outs.size(); ++i) {
    const OutSec &out = ctx.outs[i];
    if (isSkipped(out) || (out.encoded.empty() && isSynthetic(ctx, out)))
      continue;
    if (!out.encoded.empty()) {
      u64 off = out.off;
      for (u32 part = 0; part < out.encoded.size(); ++part) {
        tasks.push({off, Task::Encoded, i, part, 0});
        off += out.encoded[part].size();
      }
      continue;
    }
    // Ranges end at the blocks of the file, which only one thread prepares. An empty section may have a filler.
    u64 begin = 0;
    do {
      const u64 end = alignTo(out.off + begin + 1, blockSize) - out.off;
      const bool isLast = end >= out.size;
      tasks.push({out.off + begin, Task::Range, i, begin, isLast ? ~0ull : end});
      begin = end;
    } while (begin < out.size);
  }

  for (u32 i = 0; i < ctx.mergedSecs.size; ++i) {
    const Merged &merged = *ctx.mergedSecs[i];
    // With -z nosectionheader, it is SHT_NOBITS if it is not allocated.
    const OutSec &out = ctx.outs[ctx.outOfClass[merged.leader->osec]];
    if (isSkipped(out) || !out.encoded.empty())
      continue;
    // Threads wait for each other if they write to the same block for the first time.
    const u32 numShards = std::size(merged.shards);
    u32 end;
    for (u32 begin = 0; begin < numShards; begin = end) {
      u64 size = 0;
      for (end = begin; end < numShards && (end == begin || size + merged.shards[end].size <= blockSize); ++end)
        size += merged.shards[end].size;
      if (size)
        tasks.push({fileOffset(ctx, merged) + merged.shards[begin].off, Task::Shards, i, begin, end});
    }
  }

  // SECTIONS may have placed an index among other sections.
  auto addIndexTasks = [&](Synthetic index, Task::Kind kind, u32 numTasks) {
    const OutSec &out = *synOut(ctx, index);
    if (isSkipped(out) || !out.encoded.empty())
      return;
    const u64 off = out.off + offsetOf(ctx, synSec(ctx, index));
    for (u32 task = 0; task < numTasks; ++task)
      tasks.push({off, kind, task, 0, 0});
  };
  if (synOut(ctx, SynDebugNames))
    addIndexTasks(SynDebugNames, Task::DebugNames, numDebugNamesTasks());
  if (synOut(ctx, SynGdbIndex))
    addIndexTasks(SynGdbIndex, Task::GdbIndex, numGdbIndexTasks(ctx));
}

// Adds a task for each group of files whose sizes add up to the limit. sizeOf: what a file writes to the section at off
static void addFileTasks(Ctx &ctx, Vec<Task> &tasks, Task::Kind kind, u64 off, u64 limit, auto sizeOf) {
  u64 size = 0;
  u32 first = 0;
  for (u32 pos = 0; pos < ctx.liveObjs.size; ++pos) {
    size += sizeOf(*ctx.liveObjs[pos]);
    if (size < limit && pos + 1 < ctx.liveObjs.size)
      continue;
    tasks.push({off, kind, 0, first, pos + 1});
    first = pos + 1;
    off += size;
    size = 0;
  }
}

// Divides what is to be written into tasks, in the order of the file.
constexpr u64 smallTask = 64 << 10;

// Adds the tasks for .symtab and .strtab.
static void addSymtabTasks(Ctx &ctx, Vec<Task> &tasks) {
  if (!synOut(ctx, SynSymtab))
    return;
  const u64 symtabOff = ctx.syn[SynSymtab].off;
  addFileTasks(ctx, tasks, Task::Locals, symtabOff, smallTask,
               [](const ObjFile &file) { return file.numLocals * sizeof(ElfSym); });
  for (u32 i = 0; i < ctx.symChunks.size; ++i)
    tasks.push({symtabOff + ctx.symChunks[i].global * sizeof(ElfSym), Task::Globals, i, 0, 0});
}

static Vec<Task> makeTasks(Ctx &ctx) {
  Vec<Task> tasks;
  addSectionTasks(ctx, tasks, /*only=*/nullptr);

  if (ctx.syn[SynEhFrame].out >= 0)
    addFileTasks(ctx, tasks, Task::Eh, ctx.syn[SynEhFrame].off, 4 * smallTask, [](const ObjFile &file) {
      u64 size = 0;
      for (const EhSec &eh : file.ehs)
        size += eh.sec->size;
      return size;
    });
  addSymtabTasks(ctx, tasks);

  // Without --pack-dyn-relocs=relr, all relative relocations are in .rela.dyn.
  u32 first = 0;
  while (first < ctx.relativeWords.size && ctx.numRelative && !ctx.arg.androidPack) {
    u32 end = first;
    u32 numRelocs = 0;
    while (end < ctx.relativeWords.size && numRelocs < smallTask / sizeof(Rela))
      numRelocs += ctx.relativeWords[end++].rela.size;
    if (numRelocs)
      tasks.push({ctx.syn[SynRelaDyn].off, Task::Relative, 0, first, end});
    first = end;
  }
  std::sort(tasks.begin(), tasks.end(), [](const Task &a, const Task &b) { return a.off < b.off; });
  return tasks;
}

// Writes the BYTE and similar commands of an output section over the gaps that they are in.
static void writeData(Ctx &ctx, const OutSec &out) {
  if (out.type == SHT_NOBITS || !out.encoded.empty())
    return;
  // An expression may add commands.
  for (size_t i = 0; i < out.desc->commands.size(); ++i) {
    const auto *data = getAs<DataCommand>(out.desc->commands[i]);
    if (!data)
      continue;
    ctx.script->dotBase = absoluteBase; // As in lld, `.` has no value here.
    const u64 value = valueOf(ctx, data->expr());
    memcpy(ctx.out.buf + out.off + data->offset, &value, data->size);
  }
}

// Runs a task of addSectionTasks(), except for those of OutSec::encoded, or of addSymtabTasks().
static void writeContents(Ctx &ctx, const Task &task) {
  switch (task.kind) {
  case Task::Range:
    writeRange(ctx, ctx.outs[task.index], task.begin, task.end);
    break;
  case Task::Shards: {
    const Merged &merged = *ctx.mergedSecs[task.index];
    for (u64 shard = task.begin; shard < task.end; ++shard)
      if (merged.shards[shard].size)
        writeShard(ctx, merged, merged.shards[shard]);
    break;
  }
  case Task::GdbIndex:
    writeGdbIndex(ctx, ctx.out.buf + task.off, task.index);
    break;
  case Task::DebugNames:
    writeDebugNames(ctx, ctx.out.buf + task.off, task.index);
    break;
  case Task::Locals:
    for (u32 pos = task.begin; pos < task.end; ++pos)
      writeLocals(ctx, *ctx.liveObjs[pos]);
    break;
  case Task::Globals:
    writeGlobals(ctx, task.index);
    break;
  default:
    __builtin_unreachable();
  }
}

// --compress-debug-sections and --compress-sections (lld: OutputSection::maybeCompress)

static Compression compressionOf(Ctx &ctx, const OutSec &out) {
  Compression compression{};
  if (!(out.flags & SHF_ALLOC) && out.name.starts_with(".debug_"))
    compression = ctx.arg.debugCompression;
  // The last one that matches wins.
  for (const auto &[glob, value] : ctx.arg.compressSections)
    if (glob.match(out.name))
      compression = value;
  return compression;
}

// Moves local symbols to where the order of lld has them.
static void reorderLocals(Ctx &ctx) {
  if (ctx.localOrder.empty() || !synOut(ctx, SynSymtab))
    return;
  auto reorder = [&](auto *entries) {
    const std::vector old(entries, entries + ctx.localOrder.size());
    for (u32 i = 0; i < old.size(); ++i)
      entries[ctx.localOrder[i]] = old[i];
  };
  reorder((ElfSym *)synAt(ctx, SynSymtab));
  if (!ctx.symtabShndx.empty())
    reorder(ctx.symtabShndx.data());
}

// Lets what follows write to a zeroed buffer instead of the output file.
static void useBuffer(Ctx &ctx, u64 size) {
  ctx.out.buf = (u8 *)mmap(nullptr, size + 1, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (ctx.out.buf == MAP_FAILED)
    fatal(ctx, "cannot allocate memory to compress sections");
}

// Writes .symtab and .strtab to OutSec::encoded. Each task writes to both.
static void encodeSymtab(Ctx &ctx) {
  OutSec &symtab = *synOut(ctx, SynSymtab);
  OutSec &strtab = *synOut(ctx, SynStrtab);
  if (synOut(ctx, SynSymtabShndx) || !isSynthetic(ctx, symtab) || !isSynthetic(ctx, strtab)) {
    unsupported(ctx, "--compress-sections for " + str(symtab.name));
    return;
  }
  useBuffer(ctx, symtab.size + strtab.size);
  ctx.syn[SynSymtab].off = 0;
  ctx.syn[SynStrtab].off = symtab.size;
  Vec<Task> tasks;
  addSymtabTasks(ctx, tasks);
  parallelFor(ctx, tasks.size, [&](size_t i) { writeContents(ctx, tasks[i]); });
  writeSpecialSymbols(ctx);
  writeResolverSymbols(ctx);
  reorderLocals(ctx);
  symtab.encoded = {{(char *)ctx.out.buf, symtab.size}};
  strtab.encoded = {{(char *)ctx.out.buf + symtab.size, strtab.size}};
  // writeOutput() has nothing more to write to them.
  ctx.syn[SynSymtab].out = -1;
  ctx.syn[SynStrtab].out = -1;
}

// Writes a section without SHF_ALLOC to a buffer at Ctx::out.
static void writeToBuffer(Ctx &ctx, OutSec &out) {
  // addSectionTasks() has no tasks for the other sections of the linker. After an error, the contents do not matter.
  for (int i = 0; i < numSynthetics; ++i)
    if (synOut(ctx, Synthetic(i)) == &out && i != SynDebugNames && i != SynGdbIndex && !ctx.e.count)
      unsupported(ctx, "--compress-sections for " + str(out.name));
  useBuffer(ctx, out.size);
  out.off = 0;
  Vec<Task> tasks;
  addSectionTasks(ctx, tasks, &out);
  parallelFor(ctx, tasks.size, [&](size_t i) { writeContents(ctx, tasks[i]); });
  writeData(ctx, out);
}

void yauld::compressSections(Ctx &ctx) {
  for (OutSec &out : ctx.outs) {
    const Compression compression = compressionOf(ctx, out);
    if (!compression.type)
      continue;
    if (out.flags & SHF_ALLOC) {
      errorOrWarn(ctx,
                  "--compress-sections: section '" + str(out.name) + "' with the SHF_ALLOC flag cannot be compressed");
      continue;
    }
    // lld writes the uncompressed contents over the compressed ones, and past their end.
    if (out.type == SHT_CREL)
      unsupported(ctx, "--compress-sections for " + str(out.name));
    if (&out == synOut(ctx, SynSymtab) || &out == synOut(ctx, SynStrtab))
      encodeSymtab(ctx);
    else if (&out == synOut(ctx, SynShstrtab) && isSynthetic(ctx, out))
      out.encoded = {ctx.shstrtab.data};

    out.align = 1;
    std::vector<string_view> compressed;
    if (out.encoded.empty()) {
      writeToBuffer(ctx, out);
      compressed = compress(ctx, {(char *)ctx.out.buf, out.size}, compression);
      munmap(ctx.out.buf, out.size + 1);
    } else {
      compressed = compress(ctx, out.encoded[0], compression);
    }
    // It stays as it is if compression does not make it smaller.
    if (compressed.empty())
      continue;
    out.encoded = std::move(compressed);
    out.size = 0;
    for (string_view part : out.encoded)
      out.size += part.size();
    out.flags |= SHF_COMPRESSED;
    // The symbol at the end moves.
    if (std::any_of(ctx.linkerSyms.begin(), ctx.linkerSyms.end(),
                    [&](const LinkerSym &sym) { return sym.end && sym.cls == out.cls; }))
      assignValues(ctx);
  }
  reportDiags(ctx);
  phase(ctx, "compress");
}

// If SECTIONS moves the location counter back, a size may be below zero.
static void checkFileSize(Ctx &ctx) {
  auto isTooLarge = [&](const OutSec &out) { return out.type != SHT_NOBITS && out.size > ctx.fileSize; };
  if (ctx.fileSize <= INT64_MAX && std::none_of(ctx.outs.begin(), ctx.outs.end(), isTooLarge))
    return;
  string msg = "output file too large: " + std::to_string(ctx.fileSize) + " bytes\nsection sizes:\n";
  for (const OutSec &out : ctx.outs)
    msg += str(out.name) + " " + std::to_string(out.size) + "\n";
  fatal(ctx, msg);
}

void yauld::writeOutput(Ctx &ctx) {
  checkFileSize(ctx);
  ctx.out.open(ctx, ctx.fileSize);
  if (ctx.thunkFile)
    ctx.thunks->writeContents();
  if (synOut(ctx, SynSymtabShndx))
    ctx.symtabShndx.resize(ctx.numSymtab);
  const Vec<Task> tasks = makeTasks(ctx);
  ctx.fdeEntries = alloc<FdeEntry>(ctx.numFdes);

  // The last one of writeSmall() and the tasks for .eh_frame writes .eh_frame_hdr.
  atomic<u32> numEhLeft{1};
  for (const Task &task : tasks)
    if (task.kind == Task::Eh)
      numEhLeft.fetch_add(1, relaxed);
  auto finishEhTask = [&] {
    if (numEhLeft.fetch_sub(1) == 1 && synOut(ctx, SynEhFrameHdr))
      writeEhFrameHdr(ctx);
  };

  parallelFor(ctx, tasks.size + 1, [&](size_t i) {
    if (i == 0) {
      writeSmall(ctx);
      finishEhTask();
      return;
    }
    const Task &task = tasks[i - 1];
    switch (task.kind) {
    case Task::Range:
    case Task::Shards:
    case Task::GdbIndex:
    case Task::DebugNames:
    case Task::Locals:
    case Task::Globals:
      writeContents(ctx, task);
      break;
    case Task::Encoded: {
      const string_view part = ctx.outs[task.index].encoded[task.begin];
      ctx.out.prepare(task.off, part.size());
      std::copy_n(part.data(), part.size(), ctx.out.buf + task.off); // The part is null after an invalid level.
      break;
    }
    case Task::Eh:
      for (u32 pos = task.begin; pos < task.end; ++pos)
        writeEhFrame(ctx, pos);
      finishEhTask();
      break;
    case Task::Relative:
      for (u32 k = task.begin; k < task.end; ++k)
        writeRelative(ctx, ctx.relativeWords[k]);
      break;
    }
  });

  for (const OutSec &out : ctx.outs)
    writeData(ctx, out);
  writeTaggedGlobals(ctx);
  checkErrors(ctx);
  reorderLocals(ctx);
  if (!ctx.symtabShndx.empty())
    memcpy(synAt(ctx, SynSymtabShndx), ctx.symtabShndx.data(), ctx.symtabShndx.size() * sizeof(u32));
  phase(ctx, "write");
  if (ctx.arg.buildIdHash) {
    writeBuildId(ctx);
    phase(ctx, "build ID");
  }
  ctx.out.close(ctx);
  phase(ctx, "close");
}
