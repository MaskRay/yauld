//===- Relocatable.cpp - -r and --emit-relocs -----------------------------===//

// Writes the relocation sections of the input to the output, for other sections and symbols, and links sections with
// the ones that they refer to.

#include "Relocatable.h"
#include "Crel.h"
#include "Diagnostics.h"
#include "Layout.h"
#include "LinkerScript.h"
#include "SymbolTables.h"
#include <algorithm>
#include <span>

using namespace yauld;

std::vector<u32> yauld::membersInOutput(Ctx &ctx, const ObjFile &file, const Sec &group) {
  std::vector<u32> members;
  for (u32 off = 4; off < group.size; off += 4) {
    const u32 secIndex = file.secIdx[read<u32>(file.data + group.off + off)];
    if (secIndex < firstSec || !(file.state[secIndex].load(relaxed) & Live))
      continue;
    // Members may be in the same output section, or in none.
    const u32 shndx = ctx.outOfClass[file.secs[secIndex].osec] + 1;
    if (std::find(members.begin(), members.end(), shndx) == members.end())
      members.push_back(shndx);
  }
  return members;
}

void yauld::linkCopiedSections(Ctx &ctx) {
  for (OutSec &out : ctx.outs) {
    // The first section, if it is from an input file
    const Vec<RunRef> &runs = ctx.classRuns[out.cls];
    const ObjFile *file = nullptr;
    if (ctx.arg.copyRelocs && runs.size && runs[0].file->shdrs)
      file = runs[0].file;

    if (out.type == SHT_GROUP) {
      out.link = ctx.syn[SynSymtab].out + 1;
      if (file) {
        const Sec &group = file->secs[runs[0].first];
        out.info = symtabIndex(ctx, *file, file->shdrs[file->headerOf(&group)].info);
      }
    } else if (isRelocType(out.type) && file) {
      const Sec &target = file->secs[file->secs[runs[0].first].relOff];
      out.link = ctx.syn[SynSymtab].out + 1;
      out.info = ctx.outOfClass[target.osec] + 1;
      out.flags |= SHF_INFO_LINK;
    }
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
void yauld::copyRelocs(Ctx &ctx, const ObjFile &file, const Sec &relSec, u8 *at) {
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
                     write<Rela>(ctx, at, rel);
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
