//===- SyntheticSections.cpp - Sections of the linker -------------------===//

// Creates the sections that have no input, and computes .dynamic.

#include "Layout.h"
#include "LinkerScript.h"
#include <algorithm>
#include <tuple>

using namespace yauld;

// As in lld, these depend on the options only. That a section is not needed turns out later.
void yauld::createSyntheticSections(Ctx &ctx) {
  ObjFile &f = *(ctx.synFile = addInternalObj(ctx, numSynthetics));
  const LinkerScript &script = *ctx.script;
  auto create = [&](bool condition, Synthetic s, string_view name, u32 type, u16 flags, u8 p2align, u16 entsize) {
    Sec &sec = synSec(ctx, s);
    f.names[firstSec + s] = name;
    sec.osec = internClass(ctx, name);
    sec.file = f.id;
    sec.type = condition ? u8(type) : 0;
    sec.flags = flags;
    sec.p2align = p2align;
    sec.entsize = entsize;
  };
  constexpr u16 A = SAlloc, AW = SAlloc | SWrite, AX = SAlloc | SExec;
  const Config &c = ctx.arg;
  const bool dyn = ctx.hasDynsym;
  const bool interpHasPhdr = script.phdrs.empty() || std::any_of(script.phdrs.begin(), script.phdrs.end(),
                                                                 [](auto &p) { return p.type == PT_INTERP; });
  create(!c.shared && !c.interp.empty() && interpHasPhdr, SynInterp, ".interp", SHT_PROGBITS, A, 0, 0);
  create(true, SynBss, ".bss", SHT_NOBITS, AW, 0, 0);
  create(true, SynBssRelRo, ".bss.rel.ro", SHT_NOBITS, AW, 0, 0);
  create(c.buildId.has_value(), SynBuildId, ".note.gnu.build-id", SHT_NOTE, A, 2, 0);
  create(dyn, SynDynsym, ".dynsym", SHT_DYNSYM, A, 3, 24);
  create(dyn, SynVersym, ".gnu.version", SHT_GNU_versym, A, 1, 2);
  create(dyn && c.versions.size() > 2, SynVerdef, ".gnu.version_d", SHT_GNU_verdef, A, 2, 0);
  create(dyn, SynVerneed, ".gnu.version_r", SHT_GNU_verneed, A, 2, 0);
  create(dyn && c.gnuHash, SynGnuHash, ".gnu.hash", SHT_GNU_HASH, A, 3, 0);
  create(dyn && c.sysvHash, SynHash, ".hash", SHT_HASH, A, 2, 4);
  create(dyn, SynDynamic, ".dynamic", SHT_DYNAMIC, c.zRodynamic ? A : AW, 3, 16);
  create(dyn, SynDynstr, ".dynstr", SHT_STRTAB, A, 0, 0);
  create(!c.relocatable, SynRelaDyn, ".rela.dyn", SHT_RELA, A, 3, 24);
  create(c.relrPack, SynRelrDyn, ".relr.dyn", 19 /*SHT_RELR*/, A, 3, 8);
  create(c.ehFrameHdr, SynEhFrameHdr, ".eh_frame_hdr", SHT_PROGBITS, A, 2, 0);
  create(!c.relocatable, SynEhFrame, ".eh_frame", SHT_PROGBITS, A, 0, 0);
  create(!c.packageMetadata.empty(), SynPackageNote, ".note.package", SHT_NOTE, A, 2, 0);
  create(true, SynGot, ".got", SHT_PROGBITS, AW, 3, 0);
  create(true, SynGotPlt, ".got.plt", SHT_PROGBITS, AW, 3, 0);
  create(c.zRelro && ((!script.hasSections && script.phdrs.empty()) || script.seenRelroEnd), SynRelroPadding,
         ".relro_padding", SHT_NOBITS, AW, 0, 0);
  create(true, SynRelaPlt, ".rela.plt", SHT_RELA, A, 3, 24);
  create(true, SynPlt, ".plt", SHT_PROGBITS, AX, 4, 0);
  create(ctx.arch->pltSec, SynPltSec, ".plt.sec", SHT_PROGBITS, AX, 4, 0);
  create(true, SynIplt, ".iplt", SHT_PROGBITS, AX, 4, 0);
  create(ctx.features, SynGnuProperty, ".note.gnu.property", SHT_NOTE, A, 3, 0);
  create(c.debugNames, SynDebugNames, ".debug_names", SHT_PROGBITS, 0, 2, 0);
  create(c.gdbIndex, SynGdbIndex, ".gdb_index", SHT_PROGBITS, 0, 0, 0);
  create(c.relocatable, SynGnuStack, ".note.GNU-stack", SHT_PROGBITS, 0, 0, 0);
  create(!c.stripAll, SynSymtab, ".symtab", SHT_SYMTAB, 0, 3, 24);
  create(c.sectionHeader, SynShstrtab, ".shstrtab", SHT_STRTAB, 0, 0, 0);
  create(!c.stripAll, SynStrtab, ".strtab", SHT_STRTAB, 0, 0, 0);
  if (script.hasSections && script.describedClasses.contains(ODataRelRo)) // It is to be next to .data.rel.ro.
    f.names[firstSec + SynBssRelRo] = ".data.rel.ro.bss";
}

void yauld::computeDynamic(Ctx &ctx) {
  ctx.dynamicEntries.n = 0;
  auto add = [&](i64 tag, u64 v) { ctx.dynamicEntries.push({tag, v}); };
  for (const string &s : ctx.arg.filters)
    add(DT_FILTER, ctx.dynstr.add(s));
  for (const string &s : ctx.arg.auxiliaries)
    add(DT_AUXILIARY, ctx.dynstr.add(s));
  if (!ctx.arg.rpath.empty())
    add(ctx.arg.newDtags ? DT_RUNPATH : DT_RPATH, ctx.dynstr.add(ctx.arg.rpath));
  for (DsoFile *d : ctx.liveDsos)
    if (d->needed.load(relaxed))
      add(DT_NEEDED, ctx.dynstr.add(str(d->soname)));
  if (!ctx.arg.soname.empty())
    add(DT_SONAME, ctx.dynstr.add(ctx.arg.soname));
  if (u32 flags = ctx.arg.dtFlags | (ctx.arg.symbolic == Config::All ? DF_SYMBOLIC : 0) |
                  (ctx.arg.zNow ? DF_BIND_NOW : 0) | (ctx.arg.zText ? 0 : DF_TEXTREL))
    add(DT_FLAGS, flags);
  if (u32 flags = ctx.arg.dtFlags1 | (ctx.arg.pie ? DF_1_PIE : 0) | (ctx.arg.zNow ? DF_1_NOW : 0))
    add(DT_FLAGS_1, flags);
  if (!ctx.arg.shared && !ctx.arg.zRodynamic)
    add(DT_DEBUG, 0);
  auto range = [&](Synthetic s, i64 tag, i64 sizeTag) {
    if ((!synOut(ctx, s) && !ctx.syn[s].discarded) || !synSec(ctx, s).size)
      return false;
    add(tag, synAddr(ctx, s));
    const bool hasPlt = s == SynRelaDyn && synOut(ctx, s) && synOut(ctx, s) == synOut(ctx, SynRelaPlt);
    add(sizeTag, synSec(ctx, s).size + (hasPlt ? synSec(ctx, SynRelaPlt).size : 0));
    return true;
  };
  if (range(SynRelaDyn, DT_RELA, DT_RELASZ)) {
    add(DT_RELAENT, 24);
    if (ctx.arg.zCombreloc && ctx.numRelative && synOut(ctx, SynRelaDyn))
      add(DT_RELACOUNT, ctx.numRelative);
  }
  if (ctx.hasRelr && synOut(ctx, SynRelrDyn)) {
    add(36 /*DT_RELR*/, synAddr(ctx, SynRelrDyn));
    add(35 /*DT_RELRSZ*/, synSec(ctx, SynRelrDyn).size);
    add(37 /*DT_RELRENT*/, 8);
  }
  if (range(SynRelaPlt, DT_JMPREL, DT_PLTRELSZ)) {
    add(DT_PLTGOT, synAddr(ctx, SynGotPlt));
    add(DT_PLTREL, DT_RELA);
  }
  add(DT_SYMTAB, synAddr(ctx, SynDynsym));
  add(DT_SYMENT, 24);
  add(DT_STRTAB, synAddr(ctx, SynDynstr));
  add(DT_STRSZ, synSec(ctx, SynDynstr).size);
  if (!ctx.arg.zText)
    add(DT_TEXTREL, 0);
  if (synOut(ctx, SynGnuHash))
    add(DT_GNU_HASH, synAddr(ctx, SynGnuHash));
  if (synOut(ctx, SynHash))
    add(DT_HASH, synAddr(ctx, SynHash));
  for (auto [cls, tag, sizeTag] :
       {std::tuple(OPreinitArray, DT_PREINIT_ARRAY, DT_PREINIT_ARRAYSZ),
        std::tuple(OInitArray, DT_INIT_ARRAY, DT_INIT_ARRAYSZ), std::tuple(OFiniArray, DT_FINI_ARRAY, DT_FINI_ARRAYSZ)})
    // As in lld, an output section that SECTIONS describes counts even if it is removed.
    if (const OutSec *o = outOf(ctx, cls); o || ctx.script->describedClasses.contains(cls)) {
      add(tag, o ? o->addr : 0);
      add(sizeTag, o ? o->size : 0);
    }
  for (auto [name, tag] : {std::pair(ctx.arg.init, DT_INIT), std::pair(ctx.arg.fini, DT_FINI)})
    if (u32 id = findSymbol(ctx, name); id && kindOf(ctx, id) == KDefined)
      add(tag, addressOf(ctx.symVA[id]));
  if (synOut(ctx, SynVersym))
    add(DT_VERSYM, synAddr(ctx, SynVersym));
  if (OutSec *o = synOut(ctx, SynVerdef)) {
    add(DT_VERDEF, synAddr(ctx, SynVerdef));
    add(DT_VERDEFNUM, o->info);
  }
  if (OutSec *o = synOut(ctx, SynVerneed)) {
    add(DT_VERNEED, synAddr(ctx, SynVerneed));
    add(DT_VERNEEDNUM, o->info);
  }
  add(DT_NULL, 0);
}
